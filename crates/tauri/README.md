# `core-tauri`

Native Tauri 2 plugin exposing `core-lair` commands over Tauri IPC, mirroring `core-wasm` and `core-uniffi`.

## Commands

All commands live under the `lair` plugin namespace (`plugin:lair|<command>`), and every error is serialized as `{ code, message }` (matching `core-wasm`):

- `session_call({ op, argsJson })` — opaque in-memory `SessionState` keyring (`session-export` intentionally disabled on native targets). Sync/CPU ops (Argon2id, sealing, etc.) run on Tokio's blocking thread pool; network ops (`breached`, `checkIdentifiers`) run asynchronously without holding the session lock.
- `blast_radius({ edgesJson, nodesJson, startId })`
- `vault_health({ edgesJson, nodesJson, nowTimestamp })`
- `get_totp_code({ nodeJson, timestamp })`
- `export_json({ vaultJson, nodesJson, edgesJson, historyJson, groupsJson? })` / `import_json({ data })`
- `export_kdbx({ vaultJson, nodesJson, password })` / `import_kdbx({ data, password })`
- `export_bitwarden({ nodesJson })` / `import_bitwarden({ data })`
- `export_onepassword_csv({ nodesJson })` / `import_onepassword_csv({ data })`

## Integration in a Tauri 2 App

### 1. `src-tauri/Cargo.toml`

```toml
[dependencies]
core-tauri = { path = "../../identity-business/crates/tauri" }
```

### 2. `src-tauri/src/lib.rs`

```rust
pub fn run() {
    tauri::Builder::default()
        .plugin(core_tauri::init())
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
```

### 3. `src-tauri/build.rs` (Tauri 2 ACL permissions)

Declare the plugin's commands in `tauri_build` so Tauri generates the `lair:default` permission:

```rust
fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new().plugin(
            "lair",
            tauri_build::InlinedPlugin::new().commands(&[
                "session_call",
                "blast_radius",
                "vault_health",
                "get_totp_code",
                "export_json",
                "import_json",
                "export_kdbx",
                "import_kdbx",
                "export_bitwarden",
                "import_bitwarden",
                "export_onepassword_csv",
                "import_onepassword_csv",
            ]),
        ),
    )
    .expect("failed to run tauri-build");
}
```

### 4. `src-tauri/capabilities/default.json`

```json
{
  "permissions": ["core:default", "lair:default"]
}
```

### 5. Frontend TypeScript

```typescript
import { invoke } from "@tauri-apps/api/core";

async function call<T>(op: string, args: unknown[] = []): Promise<T> {
  const raw = await invoke<string>("plugin:lair|session_call", {
    op,
    argsJson: JSON.stringify(args),
  });
  return JSON.parse(raw) as T;
}
```
