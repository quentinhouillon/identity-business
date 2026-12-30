# `core-uniffi`

Native UniFFI bindings for `project_core`, intended for React Native (iOS & Android) via [`uniffi-bindgen-react-native`](https://jhugman.github.io/uniffi-bindgen-react-native/) (`ubrn`).

## API Surface

Mirrors `crates/wasm` (`vault-wasm`) using JSON / Base64 strings across the FFI boundary:

- `Session` (`new()`, `async call(op, argsJson)`) — opaque in-memory keyring (`session-export` intentionally disabled on native targets). Sync/CPU operations (including Argon2id) run on Tokio's blocking thread pool; network ops (`breached`, `checkIdentifiers`) run asynchronously without holding the session lock.
- `blastRadius(edgesJson, nodesJson, startId)` / `vaultHealth(edgesJson, nodesJson, nowTimestamp)`
- `getTotpCode(nodeJson, timestamp)`
- `exportJson` / `importJson`
- `exportKdbx` / `importKdbx`
- `exportBitwarden` / `importBitwarden`
- `exportOnepasswordCsv` / `importOnepasswordCsv`

Errors are surfaced as `CoreError.Api { code, message }`, using the same error codes as `vault-wasm`.

## React Native (`ubrn`) Setup

Point `ubrn.config.yaml` in your React Native module to this crate:

```yaml
rust:
  directory: ../path/to/identity-business
  manifestPath: crates/core-uniffi/Cargo.toml
```

Then build native libraries and generate TypeScript + JSI C++ bindings:

```bash
# Android (.so via cargo-ndk)
npx ubrn build android --and-generate

# iOS (.xcframework)
npx ubrn build ios --and-generate
```

### Usage in TypeScript

```typescript
import { Session, getTotpCode } from "your-rn-module";

const session = new Session();

async function call<T>(op: string, args: unknown[] = []): Promise<T> {
  const raw = await session.call(op, JSON.stringify(args));
  return JSON.parse(raw) as T;
}
```
