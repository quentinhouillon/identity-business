# WASM API

This package exposes Rust core functionality (`project_core`) to JavaScript and TypeScript through WebAssembly (`vault-wasm`).

It provides:

- Opaque in-memory `Session` keyring and `{ op, args }` dispatcher (shared across Web/WASM, Tauri, and Mobile)
- Password and identifier breach checking (Have I Been Pwned, XposedOrNot)
- Weighted graph blast radius (`blast_radius_wasm`) and vault health score (`vault_health_wasm`)
- Authenticated Vault data encryption for nodes, edges, groups, history, and security events
- Secret field redaction, reuse tags, selective secret reveal, and patch resealing
- Password-based account key derivation (Argon2id + HKDF-SHA256)
- Recovery key generation and derivation
- Vault key generation and authenticated Vault key sharing
- User identity keys (X25519 + ML-KEM-768 + Ed25519 + ML-DSA-65) with a signed user binding
- Peer identity verification, key pinning, fingerprints, and server trust tags
- TOTP generation
- Import and export (Lair JSON, KeePass KDBX, Bitwarden JSON, 1Password CSV)

## Binary Data

Binary cryptographic values exchanged between JavaScript, WASM, and Django use standard Base64.

- JavaScript passes Base64 strings to WASM.
- WASM decodes Base64 before cryptographic operations.
- WASM returns binary results as Base64 strings.
- Django may decode the values before storing them in `BinaryField`.
- Ciphertexts contain their nonce internally.
- UUIDs are passed as strings and converted to their raw 16 bytes inside Rust. Cryptographic bindings always use the raw bytes, never the text form.

The main sizes are:

| Value                             |        Size |
| --------------------------------- | ----------: |
| X25519 / Ed25519 public key       |    32 bytes |
| ML-KEM-768 public key             | 1,184 bytes |
| ML-KEM-768 ciphertext             | 1,088 bytes |
| ML-DSA-65 public key              | 1,952 bytes |
| Hybrid Ed25519 + ML-DSA signature | 3,373 bytes |
| Symmetric and derived keys        |    32 bytes |
| XChaCha20 nonce                   |    24 bytes |
| Poly1305 tag                      |    16 bytes |
| Password salt                     |    32 bytes |
| Recovery key                      |    32 bytes |
| Encrypted identity blob (v1)      |   201 bytes |
| Wrapped Vault key (v1)            | 4,566 bytes |

## Cryptography

The cryptographic layer uses:

- XChaCha20-Poly1305 for authenticated encryption
- X25519 and ML-KEM-768 for hybrid key agreement
- Ed25519 and ML-DSA-65 for hybrid signatures (identity binding and Vault key envelopes)
- HKDF-SHA256 for key separation
- Argon2id for password-based derivation (default: 128 MiB, 4 iterations, 2 lanes; accepted ranges: 64–512 MiB, 2–10 iterations, 1–4 lanes)
- SHA-256 for fingerprints and HMAC-SHA256 for trust and secret-reuse tags
- `zeroize` for sensitive key material where applicable

Identities, encrypted identity blobs, wrapped Vault keys, and Vault data ciphertexts all use protocol / format version `1`.

The Rust core is organized into:

- `crypto::key`: generates, derives, and verifies keys. Never encrypts data.
- `crypto::crypto`: encrypts and decrypts Vault data, identity blobs, and wrapped Vault keys.
- `session`: holds all secret keys inside Rust memory behind opaque UUID handles and enforces secret redaction rules.

## Errors

Every error thrown to JavaScript is an object `{ code, message }`.

```typescript
try {
  // ...
} catch (e) {
  if (e.code === "IDENTITY_KEY_CHANGED") {
    // warn the user
  }
}
```

| Code                       | Meaning                                                                 |
| -------------------------- | ----------------------------------------------------------------------- |
| `INVALID_INPUT`            | Malformed Base64, UUID, JSON arguments, or wrong length                 |
| `KEY_UNKNOWN`              | Unknown, consumed, or wiped key handle                                  |
| `INVALID_KEY`              | Key rejected by the cipher or signature verifier                        |
| `ENCRYPTION_FAILED`        | Encryption failed                                                       |
| `DECRYPTION_FAILED`        | Wrong key, tampered data, or wrong AAD (Vault, object, type, user)      |
| `KEY_DERIVATION_FAILED`    | Invalid KDF parameters or invalid X25519 shared secret                  |
| `KEY_GENERATION_FAILED`    | Secure random generator failure                                         |
| `INVALID_SALT`             | Salt shorter than 32 bytes                                              |
| `UNSUPPORTED_VERSION`      | Unknown protocol or data format version byte                            |
| `UNSUPPORTED_MESSAGE_TYPE` | Message type not allowed for the requested operation                    |
| `SECRET_FIELD_FORBIDDEN`   | Plaintext `openMany` attempted on a type with secret fields (e.g. Node) |
| `INVALID_SIGNATURE`        | Binding or Vault key envelope signature is invalid                      |
| `IDENTITY_MISMATCH`        | Wrong `user_id`, wrong Vault, or keys differ from expected ones         |
| `IDENTITY_KEY_CHANGED`     | Peer signing fingerprint differs from the pinned one                    |
| `UNKNOWN_OPERATION`        | Unknown operation name passed to `Session.call`                         |
| `SERIALIZATION_FAILED`     | JSON serialization error                                                |
| `DESERIALIZATION_FAILED`   | Deserialization error                                                   |
| `NETWORK_ERROR`            | External breach-check request failed                                    |
| `ERROR`                    | Any other error                                                         |

## Session API

All cryptographic secrets (private identity keys, derived `encKey`, and Vault keys) stay inside WASM memory. JavaScript interacts with them through an opaque `Session` instance and UUID handles.

```typescript
import { Session } from "vault-wasm";

const session = new Session();

async function call<T>(op: string, args: unknown[] = []): Promise<T> {
  const raw = await session.call(op, JSON.stringify(args));
  return JSON.parse(raw) as T;
}
```

Network operations (`breached`, `checkIdentifiers`) are async and run without borrowing the `Session` across `.await`. Call `session.call("wipe", "[]")` on lock/logout to wipe every key in memory and rotate the session secret-reuse tag key.

### Account Operations

- `register(masterPassword)` → `{ payload, recoveryKey, privateKey }`
  - Normalizes `masterPassword` with NFKC, generates a client-side UUID v4, salt, default Argon2id parameters, hybrid identity keys, and recovery key.
  - `payload` contains all fields needed by `/auth/register/` (`id`, `auth_key`, `recovery_auth_key`, `public_key`, `mlkem_public_key`, `ed25519_public_key`, `mldsa_public_key`, `key_binding_signature`, `encrypted_private_key`, `recovery_encrypted_private_key`, `salt`, `kdf_memory_kib`, `kdf_iterations`, `kdf_parallelism`).
  - `recoveryKey` is returned once to show the user and must never be sent to the backend.
  - `privateKey` is an opaque handle to the unlocked identity.
- `deriveLogin(masterPassword, saltB64, memoryKib, iterations, lanes)` → `{ authKey, encKey }`
  - Derives `authKey` (for `/auth/login/`) and keeps `encKey` inside Rust behind a handle.
  - Run from a Web Worker in browsers since Argon2id is intentionally expensive.
- `deriveRecovery(recoveryKeyB64)` → `{ authKey, encKey }`
  - Derives recovery `authKey` and an `encKey` handle via HKDF-SHA256.
- `unlockPrivateKey(encKeyHandle, ownPublicIdentity, encryptedPrivateKeyB64)` → `privateKeyHandle`
  - Decrypts the private identity and consumes `encKeyHandle` on success.
  - `ownPublicIdentity` must come from **local storage**, not a fresh server response.
- `rekeyAccount(privateKeyHandle, userId, newPassword)` → `{ new_auth_key, new_salt, new_encrypted_private_key, kdf_memory_kib, kdf_iterations, kdf_parallelism }`
  - Re-encrypts the existing identity under a new master password without rotating identity keys.

### Vault Key Operations

- `createVaultKey()` → `vaultKeyHandle`
  - Generates a random 32-byte Vault key client-side and returns its handle.
- `wrapVaultKey(privateKeyHandle, senderId, recipientOrNull, vaultId, vaultKeyHandle, expectedRecipientId?, pinnedFingerprint?)` → `wrappedVaultKeyB64`
  - Pass `null` for `recipientOrNull` to wrap the Vault key for yourself (e.g. at Vault creation).
  - Encrypts the Vault key with ephemeral X25519 + ML-KEM-768, HKDF-SHA256, and XChaCha20-Poly1305, then signs the envelope with Ed25519 + ML-DSA-65.
- `unwrapVaultKey(privateKeyHandle, recipientId, senderOrNull, expectedSenderId?, vaultId, wrappedVaultKeyB64, pinnedFingerprint?)` → `vaultKeyHandle`
  - Pass `null` for `senderOrNull` to unwrap a Vault key you wrapped for yourself.
  - Verifies the hybrid signature before decapsulation and returns a handle to the Vault key.

Wrapped Vault key format (`4,566` bytes):

```text
[version: 1 byte]
[ephemeral X25519 public key: 32 bytes]
[ML-KEM-768 ciphertext: 1,088 bytes]
[nonce: 24 bytes]
[hybrid Ed25519 + ML-DSA-65 signature: 3,373 bytes]
[ciphertext: 32-byte Vault key + 16-byte tag]
```

Encrypted identity blob format (`201` bytes):

```text
[version: 1 byte][nonce: 24 bytes][ciphertext: 160-byte identity plaintext + 16-byte tag]
```

### Peer Verification & Server Trust Operations

`PublicIdentityDto` shape (camelCase):

```typescript
type PublicIdentityDto = {
  protocolVersion?: number; // defaults to 1
  userId: string;
  x25519Public: string;
  mlkemPublic: string;
  ed25519Public: string;
  mlDsaPublic: string;
  signature: string;
};
```

- `verifyPeerIdentity(received, expectedUserId, pinnedFingerprint?)` → `{ userId, x25519Public, mlkemPublic, ed25519Public, mlDsaPublic, status }`
  - Verifies both Ed25519 and ML-DSA-65 binding signatures.
  - `status` is `"first_use"` on first contact (show and pin `fingerprint(received)`) or `"pinned"` when `pinnedFingerprint` matches.
  - Throws `IDENTITY_MISMATCH`, `INVALID_SIGNATURE`, or `IDENTITY_KEY_CHANGED`.
- `fingerprint(publicIdentity)` → `string`
  - SHA-256 hex fingerprint (groups of 8 characters) covering `user_id` and both signing public keys.
- `ownsPublicKey(privateKeyHandle, expected)` → `boolean`
  - Checks whether a server-provided X25519 Base64 string or 4-key object (`public_key`, `mlkem_public_key`, `ed25519_public_key`, `mldsa_public_key`) matches the unlocked identity.
- `devicePin(privateKeyHandle, vaultIds)` → `{ slot, vaults }`
  - Returns opaque HMAC-SHA256 device-pin tags keyed by the private identity.
- `vaultKeyTag(privateKeyHandle, vaultKeyHandle, vaultId)` → `string`
  - Returns a keyed fingerprint of a Vault key bound to its `vaultId`.

### Vault Data Encryption & Redaction

Vault objects are encrypted with XChaCha20-Poly1305. `vaultId`, `objectId`, and `messageType` are authenticated through AAD and must match during decryption.

Ciphertext format:

```text
[version: 1 byte][nonce: 24 bytes][ciphertext + Poly1305 tag]
```

Supported message types:

| Constant              |  Value | Usage               | Session object ops | Secret fields (redacted) |
| --------------------- | -----: | ------------------- | ------------------ | ------------------------ |
| `TYPE_NODE`           | `0x02` | Node data           | Yes                | `password`, `totp.secret` |
| `TYPE_EDGE`           | `0x03` | Edge data           | Yes                | None                     |
| `TYPE_GROUP`          | `0x04` | Group data          | Yes                | None                     |
| `TYPE_HISTORY`        | `0x05` | History data        | Core crypto only   | —                        |
| `TYPE_SECURITY_EVENT` | `0x06` | Security event data | Core crypto only   | —                        |

> **Note:** `TYPE_GROUP` uses `0x04`, shifting `TYPE_HISTORY` to `0x05` and `TYPE_SECURITY_EVENT` to `0x06`. Any unknown message type is rejected with `UNSUPPORTED_MESSAGE_TYPE`.

`Group` payload shape (references node IDs rather than embedding secrets):

```typescript
type Group = {
  id: string;
  name: string;
  nodes: string[]; // Node UUIDs
};
```

Session object operations:

- `seal(vaultKeyHandle, messageType, vaultId, objectId, value)` → `ciphertextB64`
  - Allowed for `TYPE_NODE` (`0x02`), `TYPE_EDGE` (`0x03`), and `TYPE_GROUP` (`0x04`).
- `openMany(vaultKeyHandle, messageType, vaultId, items)` → `Array<{ id: string, value: unknown | null }>`
  - Batch-decrypts objects **without secret fields** (`TYPE_EDGE`, `TYPE_GROUP`). Unreadable items return `value: null`.
  - Calling `openMany` on `TYPE_NODE` (`0x02`) fails with `SECRET_FIELD_FORBIDDEN`.
- `openManyRedacted(vaultKeyHandle, messageType, vaultId, items)` → `Array<{ id: string, value: unknown | null, secrets: Record<string, { set: boolean, tag: string | null }> }>`
  - Decrypts objects while stripping secret fields (`password`, `totp.secret` for nodes) and returning whether each secret is set plus a per-session reuse tag.
- `revealSecret(vaultKeyHandle, messageType, vaultId, objectId, ciphertextB64, path)` → `string`
  - Returns a single secret field in clear (e.g. `"password"` or `"totp.secret"`) for an explicit user action ("show" / "copy").
- `resealPatch(vaultKeyHandle, messageType, vaultId, objectId, ciphertextOrNull, patch)` → `{ ciphertext, value, secrets }`
  - Decrypts an existing object (or creates a new one when `ciphertextOrNull` is `null`), merges `patch` while preserving omitted secret fields, validates secret lengths, and re-encrypts.

Example with `TYPE_GROUP` (`0x04`):

```typescript
const groupCiphertext = await call<string>("seal", [
  vaultKeyHandle,
  0x04,
  vaultId,
  groupId,
  { id: groupId, name: "Work", nodes: [nodeId] },
]);

const groups = await call<Array<{ id: string; value: Group | null }>>("openMany", [
  vaultKeyHandle,
  0x04,
  vaultId,
  [{ id: groupId, ciphertext: groupCiphertext }],
]);
```

### Breach Checks (Async Operations)

- `breached(passwords)` → checks passwords against Have I Been Pwned (k-anonymity).
- `checkIdentifiers(identifiers)` → checks email/identifier breaches against XposedOrNot.

```typescript
const pwned = await call("breached", [["password123"]]);
const exposed = await call("checkIdentifiers", [["user@example.com"]]);
```

### Lifecycle & Web Session Persistence

- `forget(handle)` → removes a single key handle from the in-memory keyring.
- `wipe()` → clears all key handles and drops the session reuse-tag key.
- `exportIdentityForSession(privateKeyHandle, encKeyB64)` → `{ ownIdentity, blob }` (WASM `session-export` feature only, for browser reload persistence; never sent to the server).
- `importIdentityForSession(encKeyB64, ownIdentity, blobB64)` → `privateKeyHandle` (WASM `session-export` feature only).

## Graph

### `blast_radius_wasm(edgesJson, nodesJson, startId)`

Computes the directed, weighted blast radius from `startId`, combining explicit recovery/SSO edges (`OAuth`, `Email`, `Phone`) with virtual edges from shared `password_reuse_tag` values (opaque session tags from `openManyRedacted`). Independent target TOTP attenuates risk unless its `totp_reuse_tag` matches the hop source or `startId`.

```typescript
type BlastRadiusNode = {
  id: string;
  has_totp?: boolean;
  password_reuse_tag?: string | null;
  totp_reuse_tag?: string | null;
};

const report = blast_radius_wasm(
  JSON.stringify(edges),
  JSON.stringify(nodes),
  startId,
);
```

Returns `{ start_id, impacted, summary }` sorted by highest `risk_score` first (excluding `start_id`).

### `vault_health_wasm(edgesJson, nodesJson, nowTimestamp)`

Computes an overall vault health score (`0–100`) and grade (`"excellent" | "good" | "fair" | "poor" | "critical"`) from graph blast-radius resilience, secret uniqueness, independent TOTP coverage, password freshness, and breach penalty.

```typescript
type VaultHealthNode = {
  id: string;
  has_totp?: boolean;
  password_reuse_tag?: string | null;
  totp_reuse_tag?: string | null;
  password_expires_at?: string | null; // ISO 8601 UTC
  is_breached?: boolean;
};

const health = vault_health_wasm(
  JSON.stringify(edges),
  JSON.stringify(nodes),
  Math.floor(Date.now() / 1000),
);
```

Returns `{ score, grade, breakdown, metrics }`.

## TOTP

### `get_totp_code(node, timestamp)`

Generates a TOTP code from a `Node` value and a Unix timestamp in seconds.

```typescript
const code = get_totp_code(node, Math.floor(Date.now() / 1000));
```

## Import and Export

All export functions return a Base64-encoded payload, and all import functions accept a Base64-encoded payload.

### Lair JSON

- `export_json(vault, nodes, edges, history, groups?)` → `string` (Base64)
  - Serializes a Vault bundle (`format: "Lair-export"`, `version: 1`, `vault`, `nodes`, `edges`, `groups`, `history`).
  - `groups` is optional (`undefined` or `null` defaults to `[]`).
- `import_json(dataBase64)` → `{ format, version, vault, nodes, edges, groups, history }`
  - Legacy v1 JSON exports without a `groups` field default `groups` to `[]`.

```typescript
const data = export_json(vault, nodes, edges, history, groups);
const bundle = import_json(data);
```

### KeePass (KDBX)

- `export_kdbx(vault, nodes, password)` → `string` (Base64)
- `import_kdbx(dataBase64, password)` → `{ vault, nodes }`

### Bitwarden JSON

- `export_bitwarden(nodes)` → `string` (Base64)
- `import_bitwarden(dataBase64)` → `{ vault, nodes }` (unencrypted Bitwarden exports only)

### 1Password CSV

- `export_onepassword_csv(nodes)` → `string` (Base64)
- `import_onepassword_csv(dataBase64)` → `{ vault, nodes }`

## Flows

### Registration

```typescript
const { payload, recoveryKey, privateKey } = await call("register", [password]);
// Show recoveryKey once to the user.
// Send `payload` to `/auth/register/`.
// Keep own public identity locally for future logins.
```

### Login

```typescript
const { authKey, encKey } = await call("deriveLogin", [
  password,
  prelogin.salt,
  prelogin.kdf_memory_kib,
  prelogin.kdf_iterations,
  prelogin.kdf_parallelism,
]);
// Authenticate with `authKey`, then unlock the private identity:
const privateKey = await call("unlockPrivateKey", [
  encKey,
  ownPublicIdentity,
  user.encrypted_private_key,
]);
```

### Sharing a Vault

```typescript
const peer = await call("verifyPeerIdentity", [
  identityFromServer,
  recipientId,
  pinnedFingerprint,
]);
if (peer.status === "first_use") {
  const fp = await call("fingerprint", [identityFromServer]);
  // show and pin `fp`
}
const wrapped = await call("wrapVaultKey", [
  privateKey,
  myUserId,
  identityFromServer,
  vaultId,
  vaultKeyHandle,
  recipientId,
  pinnedFingerprint,
]);
```

### Receiving a Vault

```typescript
const vaultKeyHandle = await call("unwrapVaultKey", [
  privateKey,
  myUserId,
  senderIdentityFromServer,
  senderId,
  vaultId,
  wrapped,
  pinnedSenderFingerprint,
]);
```

## Django Integration

Django may store public and encrypted protocol values, but should never receive:

- The plaintext password
- The Argon2 root key
- `encKey`
- The plaintext X25519, ML-KEM, Ed25519, or ML-DSA private keys
- The plaintext Vault key
- Plaintext Vault objects (nodes, edges, groups, history, security events)

Django may store:

- `authKey` and `recovery_auth_key` according to the authentication protocol
- X25519, ML-KEM, Ed25519, and ML-DSA public keys
- The binding signatures (both Ed25519 and ML-DSA)
- Password salts and KDF parameters
- Encrypted identity blobs (password and recovery copies, 201 bytes each)
- Wrapped Vault keys (4,566 bytes) with `vault_id`, `sender_id`, `recipient_id`
- Ciphertexts and object metadata (nodes, edges, groups, history, security events)

Server-side rules:

- The account `id` is chosen by the client, since the binding signature depends on it.
- Public keys and bindings are immutable after registration, including during password change or reset.
- Expose identities through an endpoint addressed by user `id`, and let the client verify them with `verifyPeerIdentity`.
- The server may verify the binding signature at registration as defense in depth, but clients must never rely on that check.

Field names returned by Django are snake_case. Convert records to
`{ protocolVersion, userId, x25519Public, mlkemPublic, ed25519Public, mlDsaPublic, signature }`
before calling WASM.

## Security Notes

- Generate keys, salts, and nonces with a cryptographically secure random generator.
- Never reuse a nonce with the same encryption key.
- Never hard-code passwords or encryption keys.
- Never log private keys, `encKey`, `authKey`, recovery keys, or plaintext passwords.
- Verify ciphertext authentication before using plaintext.
- Bind ciphertexts to their Vault, message type, and object identifiers through AAD.
- Reject unsupported protocol versions and message types.
- Always verify identities received from the server with `verifyPeerIdentity` before sharing or accepting a Vault key. Pin the combined Ed25519 + ML-DSA fingerprint after first contact and compare it out of band.
- Trust on first use does not protect the very first contact against a malicious server. Compare fingerprints out of band for sensitive sharing.
- There is no key rotation or revocation yet: a changed signing key always raises `IDENTITY_KEY_CHANGED` and needs an explicit re-approval flow in the UI.
- When a peer is addressed by username, the server maps it to a user `id`. Only fingerprint comparison protects against a wrong mapping.
- Call `wipe` on `Session` when locking or logging out.
- WASM is not a secure enclave. A malicious server can replace the JavaScript/WASM application delivered to a browser.
