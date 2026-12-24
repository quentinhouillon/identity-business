use project_core::session::{Session, dispatch::dispatch_sync};
use serde_json::{Value, json};
use uuid::Uuid;

fn call(s: &mut Session, op: &str, args: Value) -> Value {
    dispatch_sync(s, op, args).unwrap_or_else(|e| panic!("'{op}' failed: {e} ({})", e.code()))
}

fn pub_id(p: &Value) -> Value {
    json!({
        "userId": p["id"],
        "x25519Public": p["public_key"],
        "mlkemPublic": p["mlkem_public_key"],
        "ed25519Public": p["ed25519_public_key"],
        "mlDsaPublic": p["mldsa_public_key"],
        "signature": p["key_binding_signature"],
    })
}

#[test]
fn account_login_recovery_rekey_and_vault_sharing() {
    let mut alice = Session::new();
    let reg = call(&mut alice, "register", json!(["Cafe\u{0301}Pass2026!"]));
    let p = &reg["payload"];
    let alice_id = p["id"].as_str().unwrap();
    let alice_priv = reg["privateKey"].as_str().unwrap();
    let alice_pub = pub_id(p);

    // ownsPublicKey (single X25519 key + full 4-key object)
    assert_eq!(call(&mut alice, "ownsPublicKey", json!([alice_priv, p["public_key"]])), true);
    assert_eq!(call(&mut alice, "ownsPublicKey", json!([alice_priv, {
        "public_key": p["public_key"],
        "mlkem_public_key": p["mlkem_public_key"],
        "ed25519_public_key": p["ed25519_public_key"],
        "mldsa_public_key": p["mldsa_public_key"],
    }])), true);
    assert_eq!(call(&mut alice, "ownsPublicKey", json!([alice_priv, "wrong"])), false);

    // Login with NFKC-equivalent password consumes encKey
    let mut login = Session::new();
    let d = call(&mut login, "deriveLogin", json!([
        "Caf\u{00e9}Pass2026!", p["salt"], p["kdf_memory_kib"], p["kdf_iterations"], p["kdf_parallelism"]
    ]));
    assert_eq!(d["authKey"], p["auth_key"]);
    let unlocked = call(&mut login, "unlockPrivateKey", json!([d["encKey"], alice_pub, p["encrypted_private_key"]]));
    let unlocked = unlocked.as_str().unwrap();
    assert_eq!(
        dispatch_sync(&mut login, "unlockPrivateKey", json!([d["encKey"], alice_pub, p["encrypted_private_key"]]))
            .unwrap_err().code(),
        "KEY_UNKNOWN"
    );

    // Recovery + rekey
    let rec = call(&mut login, "deriveRecovery", json!([reg["recoveryKey"]]));
    assert_eq!(rec["authKey"], p["recovery_auth_key"]);
    let _ = call(&mut login, "unlockPrivateKey", json!([rec["encKey"], alice_pub, p["recovery_encrypted_private_key"]]));

    let rekey = call(&mut login, "rekeyAccount", json!([unlocked, alice_id, "NewMaster2026!"]));
    let d2 = call(&mut login, "deriveLogin", json!([
        "NewMaster2026!", rekey["new_salt"], rekey["kdf_memory_kib"], rekey["kdf_iterations"], rekey["kdf_parallelism"]
    ]));
    let _ = call(&mut login, "unlockPrivateKey", json!([d2["encKey"], alice_pub, rekey["new_encrypted_private_key"]]));

    // Self-wrap, devicePin & vaultKeyTag stability
    let vid = Uuid::new_v4().to_string();
    let vk = call(&mut alice, "createVaultKey", json!([]));
    let self_wrap = call(&mut alice, "wrapVaultKey", json!([alice_priv, alice_id, null, vid, vk]));
    let vk2 = call(&mut login, "unwrapVaultKey", json!([unlocked, alice_id, null, null, vid, self_wrap]));
    assert_eq!(
        call(&mut alice, "devicePin", json!([alice_priv, [vid]])),
        call(&mut login, "devicePin", json!([unlocked, [vid]]))
    );
    assert_eq!(
        call(&mut alice, "vaultKeyTag", json!([alice_priv, vk, vid])),
        call(&mut login, "vaultKeyTag", json!([unlocked, vk2, vid]))
    );

    // Peer sharing Alice -> Bob
    let mut bob = Session::new();
    let reg_b = call(&mut bob, "register", json!(["BobMaster2026!"]));
    let bob_id = reg_b["payload"]["id"].as_str().unwrap();
    let bob_priv = reg_b["privateKey"].as_str().unwrap();
    let bob_pub = pub_id(&reg_b["payload"]);
    let bob_fp = call(&mut alice, "fingerprint", json!([bob_pub]));
    assert_eq!(call(&mut alice, "verifyPeerIdentity", json!([bob_pub, bob_id]))["status"], "first_use");
    assert_eq!(call(&mut alice, "verifyPeerIdentity", json!([bob_pub, bob_id, bob_fp]))["status"], "pinned");

    let wrapped = call(&mut alice, "wrapVaultKey", json!([alice_priv, alice_id, bob_pub, vid, vk, bob_id, bob_fp]));
    let bob_vk = call(&mut bob, "unwrapVaultKey", json!([bob_priv, bob_id, alice_pub, alice_id, vid, wrapped]));

    // Edge round-trip across Alice -> Bob
    let eid = Uuid::new_v4().to_string();
    let ct = call(&mut alice, "seal", json!([vk, 0x03, vid, eid, {"from": "a", "to": "b"}]));
    let edges = call(&mut bob, "openMany", json!([bob_vk, 0x03, vid, [
        {"id": eid, "ciphertext": ct},
        {"id": Uuid::new_v4().to_string(), "ciphertext": "AAAA"}
    ]]));
    assert_eq!(edges[0]["value"], json!({"from": "a", "to": "b"}));
    assert!(edges[1]["value"].is_null());

    // Group round-trip across Alice -> Bob
    let gid = Uuid::new_v4().to_string();
    let nid = Uuid::new_v4().to_string();
    let group_ct = call(&mut alice, "seal", json!([vk, 0x04, vid, gid, {"name": "Work", "nodes": [nid]}]));
    let groups = call(&mut bob, "openMany", json!([bob_vk, 0x04, vid, [
        {"id": gid, "ciphertext": group_ct},
        {"id": Uuid::new_v4().to_string(), "ciphertext": "AAAA"}
    ]]));
    assert_eq!(groups[0]["value"], json!({"name": "Work", "nodes": [nid]}));
    assert!(groups[1]["value"].is_null());
}

#[test]
fn redaction_reseal_and_lifecycle_rules() {
    let mut s = Session::new();
    let vk = call(&mut s, "createVaultKey", json!([]));
    let vid = Uuid::new_v4().to_string();
    let n1 = Uuid::new_v4().to_string();
    let n2 = Uuid::new_v4().to_string();

    let ct1 = call(&mut s, "seal", json!([vk, 0x02, vid, n1, {
        "platform": "GitHub", "password": "same-password", "totp": { "secret": "JBSWY3DPEHPK3PXP", "digits": 6 }
    }]));
    let ct2 = call(&mut s, "seal", json!([vk, 0x02, vid, n2, {
        "platform": "GitLab", "password": "same-password", "totp": { "secret": "", "digits": 6 }
    }]));

    // Plain openMany on Node (0x02) and disallowed types (0x05 history, 0x06 security event) are rejected
    assert_eq!(
        dispatch_sync(&mut s, "openMany", json!([vk, 0x02, vid, [{"id": n1, "ciphertext": ct1}]]))
            .unwrap_err().code(),
        "SECRET_FIELD_FORBIDDEN"
    );
    assert_eq!(
        dispatch_sync(&mut s, "seal", json!([vk, 0x05, vid, n1, {}])).unwrap_err().code(),
        "UNSUPPORTED_MESSAGE_TYPE"
    );
    assert_eq!(
        dispatch_sync(&mut s, "seal", json!([vk, 0x06, vid, n1, {}])).unwrap_err().code(),
        "UNSUPPORTED_MESSAGE_TYPE"
    );

    // Group (0x04) supports seal, openMany, and resealPatch (no secret fields)
    let gid = Uuid::new_v4().to_string();
    let group_ct = call(&mut s, "seal", json!([vk, 0x04, vid, gid, {"name": "Personal", "nodes": [n1]}]));
    let opened_groups = call(&mut s, "openMany", json!([vk, 0x04, vid, [{"id": gid, "ciphertext": group_ct}]]));
    assert_eq!(opened_groups[0]["value"], json!({"name": "Personal", "nodes": [n1]}));
    let patched_group = call(&mut s, "resealPatch", json!([vk, 0x04, vid, gid, group_ct, {"name": "Personal + Work", "nodes": [n1, n2]}]));
    assert_eq!(patched_group["value"], json!({"name": "Personal + Work", "nodes": [n1, n2]}));
    assert_eq!(patched_group["secrets"], json!({}));

    // Redaction + reuse tags
    let red = call(&mut s, "openManyRedacted", json!([vk, 0x02, vid, [
        {"id": n1, "ciphertext": ct1}, {"id": n2, "ciphertext": ct2}
    ]]));
    assert!(red[0]["value"].get("password").is_none());
    assert!(red[0]["value"]["totp"].get("secret").is_none());
    assert_eq!(red[0]["secrets"]["password"]["tag"], red[1]["secrets"]["password"]["tag"]);
    assert_eq!(red[1]["secrets"]["totp.secret"]["set"], false);

    // revealSecret & resealPatch preserve omitted secrets
    assert_eq!(call(&mut s, "revealSecret", json!([vk, 0x02, vid, n1, ct1, "password"])), "same-password");
    assert_eq!(
        dispatch_sync(&mut s, "revealSecret", json!([vk, 0x02, vid, n1, ct1, "platform"])).unwrap_err().code(),
        "INVALID_INPUT"
    );
    let patched = call(&mut s, "resealPatch", json!([vk, 0x02, vid, n1, ct1, {
        "platform": "GitHub Pro", "totp": { "digits": 8 }
    }]));
    assert_eq!(patched["value"]["platform"], "GitHub Pro");
    assert_eq!(call(&mut s, "revealSecret", json!([vk, 0x02, vid, n1, patched["ciphertext"], "password"])), "same-password");
    assert_eq!(call(&mut s, "revealSecret", json!([vk, 0x02, vid, n1, patched["ciphertext"], "totp.secret"])), "JBSWY3DPEHPK3PXP");

    // New node via resealPatch(ciphertext: null)
    let created = call(&mut s, "resealPatch", json!([vk, 0x02, vid, Uuid::new_v4().to_string(), null, {"platform": "Proton"}]));
    assert_eq!(created["secrets"]["password"]["set"], false);

    // forget & wipe drop keys
    call(&mut s, "forget", json!([vk]));
    assert_eq!(dispatch_sync(&mut s, "seal", json!([vk, 0x03, vid, n1, {}])).unwrap_err().code(), "KEY_UNKNOWN");
    let vk2 = call(&mut s, "createVaultKey", json!([]));
    call(&mut s, "wipe", json!([]));
    assert_eq!(dispatch_sync(&mut s, "seal", json!([vk2, 0x03, vid, n1, {}])).unwrap_err().code(), "KEY_UNKNOWN");
}

#[cfg(feature = "session-export")]
#[test]
fn session_export_and_import_round_trip() {
    let mut s1 = Session::new();
    let reg = call(&mut s1, "register", json!(["SessionExport2026!"]));
    let enc_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let exp = call(&mut s1, "exportIdentityForSession", json!([reg["privateKey"], enc_key]));

    let mut s2 = Session::new();
    let imp = call(&mut s2, "importIdentityForSession", json!([enc_key, exp["ownIdentity"], exp["blob"]]));
    assert_eq!(call(&mut s2, "ownsPublicKey", json!([imp, reg["payload"]["public_key"]])), true);
}

#[cfg(not(feature = "session-export"))]
#[test]
fn session_export_is_disabled_by_default() {
    let mut s = Session::new();
    assert_eq!(
        dispatch_sync(&mut s, "exportIdentityForSession", json!(["h", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]))
            .unwrap_err().code(),
        "UNKNOWN_OPERATION"
    );
}
