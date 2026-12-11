use project_core::crypto::{
    crypto::{
        IDENTITY_BLOB_SIZE, WRAPPED_VAULT_KEY_SIZE, WrappedVaultKey, decrypt_identity,
        decrypt_vault_key, encrypt_identity, encrypt_vault_key,
    },
    key::{IdentityKeys, ML_DSA_SEED_SIZE, MLKEM_SEED_SIZE, PublicIdentity, SIGNATURE_SIZE},
};
use zeroize::Zeroizing;

#[test]
fn current_identity_blob_round_trips_with_hybrid_public_identity() {
    let identity = IdentityKeys::from_secrets(
        Zeroizing::new([1u8; 32]),
        Zeroizing::new([2u8; MLKEM_SEED_SIZE]),
        Zeroizing::new([3u8; 32]),
        Zeroizing::new([4u8; ML_DSA_SEED_SIZE]),
    )
    .unwrap();
    let public = PublicIdentity::sign(&identity, &[8u8; 16]).unwrap();
    let encryption_key = [5u8; 32];

    let blob = encrypt_identity(&encryption_key, &identity, &[8u8; 16]).unwrap();
    assert_eq!(blob.len(), IDENTITY_BLOB_SIZE);
    assert_eq!(
        decrypt_identity(&encryption_key, &public, &blob)
            .unwrap()
            .ml_dsa_public,
        identity.ml_dsa_public
    );
}

#[test]
fn current_wrapped_vault_key_round_trips_with_hybrid_signature() {
    let sender = IdentityKeys::from_secrets(
        Zeroizing::new([1u8; 32]),
        Zeroizing::new([2u8; MLKEM_SEED_SIZE]),
        Zeroizing::new([3u8; 32]),
        Zeroizing::new([4u8; ML_DSA_SEED_SIZE]),
    )
    .unwrap();
    let recipient_identity = IdentityKeys::from_secrets(
        Zeroizing::new([11u8; 32]),
        Zeroizing::new([12u8; MLKEM_SEED_SIZE]),
        Zeroizing::new([13u8; 32]),
        Zeroizing::new([14u8; ML_DSA_SEED_SIZE]),
    )
    .unwrap();
    let recipient_public = PublicIdentity::sign(&recipient_identity, &[2u8; 16]).unwrap();
    let (recipient, _) =
        project_core::crypto::key::verify_peer_identity(&recipient_public, &[2u8; 16], None)
            .unwrap();
    let sender_public = PublicIdentity::sign(&sender, &[1u8; 16]).unwrap();
    let (verified_sender, _) =
        project_core::crypto::key::verify_peer_identity(&sender_public, &[1u8; 16], None).unwrap();
    let vault_key = [9u8; 32];

    let wrapped =
        encrypt_vault_key(&sender, &[1u8; 16], &recipient, &[3u8; 16], &vault_key).unwrap();
    let bytes = wrapped.to_bytes();
    assert_eq!(bytes.len(), WRAPPED_VAULT_KEY_SIZE);
    assert_eq!(wrapped.signature.len(), SIGNATURE_SIZE);
    let decoded = WrappedVaultKey::from_bytes(&[3u8; 16], &[1u8; 16], &[2u8; 16], &bytes).unwrap();
    assert_eq!(
        *decrypt_vault_key(
            &recipient_identity,
            &[2u8; 16],
            &verified_sender,
            &decoded,
            &[3u8; 16],
        )
        .unwrap(),
        vault_key
    );
}
