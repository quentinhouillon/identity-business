pub mod commands;
pub mod helper;

use std::sync::{Arc, Mutex};

use core_lair::session::{
    Session as CoreSession,
    dispatch::{dispatch_async, dispatch_sync, is_async_op},
};
use helper::CoreError;
use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

/// Plugin namespace used by Tauri IPC (`plugin:lair|<command>`).
pub const PLUGIN_NAME: &str = "lair";

/// Command list exposed by this plugin (pass to `tauri_build::InlinedPlugin::new().commands(...)`).
pub const COMMANDS: &[&str] = &[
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
];

/* -------------------------------------------------------------------------- */
/* Session state (opaque keyring + dispatcher)                                */
/* -------------------------------------------------------------------------- */

/// Opaque session holding all secret keys inside native Rust memory.
/// Frontend callers only exchange JSON payloads and opaque UUID key handles.
#[derive(Default, Clone)]
pub struct SessionState {
    inner: Arc<Mutex<CoreSession>>,
}

impl SessionState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs one `{ op, args }` operation; `args_json` is a JSON array.
    ///
    /// - Network ops (`checkIdentifiers`, `breached`) run asynchronously without
    ///   locking the session across `.await`.
    /// - CPU-bound / keyring ops (including Argon2id derivation) run on Tokio's
    ///   blocking thread pool so the Tauri async runtime stays responsive.
    pub async fn call(&self, op: String, args_json: String) -> Result<String, CoreError> {
        let args: serde_json::Value = serde_json::from_str(&args_json)
            .map_err(|e| CoreError::invalid_input(e.to_string()))?;

        let result = if is_async_op(&op) {
            dispatch_async(&op, args)
                .await
                .map_err(CoreError::from_session)?
        } else {
            let inner = Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let mut session = inner
                    .lock()
                    .map_err(|_| CoreError::generic("Session lock poisoned"))?;
                dispatch_sync(&mut session, &op, args).map_err(CoreError::from_session)
            })
            .await
            .map_err(CoreError::generic)??
        };

        serde_json::to_string(&result).map_err(CoreError::generic)
    }
}

/* -------------------------------------------------------------------------- */
/* Tauri 2 plugin entrypoint                                                  */
/* -------------------------------------------------------------------------- */

/// Registers the `lair` plugin, its managed [`SessionState`], and all commands.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new(PLUGIN_NAME)
        .invoke_handler(tauri::generate_handler![
            commands::session_call,
            commands::blast_radius,
            commands::vault_health,
            commands::get_totp_code,
            commands::export_json,
            commands::import_json,
            commands::export_kdbx,
            commands::import_kdbx,
            commands::export_bitwarden,
            commands::import_bitwarden,
            commands::export_onepassword_csv,
            commands::import_onepassword_csv,
        ])
        .setup(|app, _api| {
            app.manage(SessionState::new());
            Ok(())
        })
        .build()
}
