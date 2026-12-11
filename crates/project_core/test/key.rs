use project_core::crypto::{
    crypto_error::CryptoError,
    key::{
        IdentityKeys, PROTOCOL_VERSION, PublicIdentity, SIGNATURE_SIZE, TrustStatus,
        verify_peer_identity,
    },
};

#[test]
fn hybrid_identity_binding_requires_both_signatures() {
    let identity = IdentityKeys::generate().unwrap();
    let user_id = [7u8; 16];
    let public = PublicIdentity::sign(&identity, &user_id).unwrap();

    assert_eq!(public.protocol_version, PROTOCOL_VERSION);
    assert_eq!(public.signature.len(), SIGNATURE_SIZE);
    assert_eq!(public.ml_dsa_public, identity.ml_dsa_public);
    assert_eq!(
        verify_peer_identity(&public, &user_id, None).unwrap().1,
        TrustStatus::FirstUse
    );
    let fingerprint = public.fingerprint().unwrap();
    assert_eq!(
        verify_peer_identity(&public, &user_id, Some(&fingerprint))
            .unwrap()
            .1,
        TrustStatus::Pinned
    );

    let mut tampered = public.clone();
    *tampered.signature.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_peer_identity(&tampered, &user_id, None).unwrap_err(),
        CryptoError::InvalidSignature
    );
}

#[test]
fn combined_fingerprint_detects_a_changed_ml_dsa_key() {
    let identity = IdentityKeys::generate().unwrap();
    let user_id = [8u8; 16];
    let pinned_identity = PublicIdentity::sign(&identity, &user_id).unwrap();
    let pinned_fingerprint = pinned_identity.fingerprint().unwrap();
    let changed_ml_dsa_identity = IdentityKeys::from_secrets(
        zeroize::Zeroizing::new(*identity.x25519_private()),
        zeroize::Zeroizing::new(*identity.mlkem_seed()),
        zeroize::Zeroizing::new(*identity.ed25519_seed()),
        zeroize::Zeroizing::new([42u8; 32]),
    )
    .unwrap();
    let changed_public = PublicIdentity::sign(&changed_ml_dsa_identity, &user_id).unwrap();

    assert_eq!(
        changed_public.ed25519_public,
        pinned_identity.ed25519_public
    );
    assert_ne!(changed_public.ml_dsa_public, pinned_identity.ml_dsa_public);
    assert_eq!(
        verify_peer_identity(&changed_public, &user_id, Some(&pinned_fingerprint)).unwrap_err(),
        CryptoError::IdentityKeyChanged
    );
}

#[test]
fn unsupported_protocol_version_is_rejected() {
    let identity = IdentityKeys::generate().unwrap();
    let mut public = PublicIdentity::sign(&identity, &[9u8; 16]).unwrap();
    public.protocol_version = PROTOCOL_VERSION + 1;

    assert_eq!(
        verify_peer_identity(&public, &[9u8; 16], None).unwrap_err(),
        CryptoError::UnsupportedVersion
    );
}
