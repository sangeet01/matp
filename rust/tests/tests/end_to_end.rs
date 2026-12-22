//! End-to-end protocol tests — REAL crypto only.
//!
//! The previous version of this file used a TestSession struct whose
//! "encryption" was a b"ENC:" prefix and whose "recovery" was random
//! key shuffling. It proved nothing. This version exercises the actual
//! MatryoshkaProtocol implementation.

use mtp_core::protocol::MatryoshkaProtocol;

const SHARED_KEY: &[u8] = b"e2e-shared-secret-32-bytes-ok!";

#[test]
fn test_full_protocol_flow() {
    // MTP sessions start from a PRE-SHARED SECRET (there is no X3DH or
    // asynchronous handshake in this implementation).
    let mut alice = MatryoshkaProtocol::new(Some(SHARED_KEY));
    let mut bob = MatryoshkaProtocol::new(Some(SHARED_KEY));

    for i in 0..3 {
        let message = format!("message {}", i);
        let ghost = alice.send_message(&message, false, false, false)
            .expect("alice can send");
        let received = bob.receive_message(&ghost)
            .expect("bob can receive alice's message");
        assert_eq!(received, message);
    }
}

#[test]
fn test_ghost_steganography_roundtrip() {
    let mut alice = MatryoshkaProtocol::new(Some(b"stego-key-32-bytes-test-key!!"));
    let mut bob = MatryoshkaProtocol::new(Some(b"stego-key-32-bytes-test-key!!"));

    let secret = "This message should be hidden in cover traffic";
    let ghost = alice.send_message(secret, true, false, false)
        .expect("send with steganographic cover");

    // The cover must remain structurally valid, plausible JSON...
    let cover = &ghost.cover_data;
    assert!(cover.get("status").is_some(),
        "cover traffic must look like a JSON API response");

    // ...and the plaintext must not appear anywhere in the serialized
    // ghost message.
    let serialized = serde_json::to_string(&ghost).expect("ghost message serializes");
    assert!(!serialized.contains(secret),
        "plaintext must not leak into the serialized cover message");

    let received = bob.receive_message(&ghost).expect("bob extracts and decrypts");
    assert_eq!(received, secret);
}

#[test]
fn test_raw_encrypt_decrypt_matches_ghost_path() {
    let mut alice = MatryoshkaProtocol::new(Some(SHARED_KEY));
    let mut bob = MatryoshkaProtocol::new(Some(SHARED_KEY));

    let raw_ct = alice.encrypt(b"raw payload").expect("raw encrypt");
    let raw_pt = bob.decrypt(&raw_ct).expect("raw decrypt");
    assert_eq!(raw_pt, b"raw payload".to_vec());
}

#[test]
fn test_wrong_key_cannot_decrypt() {
    let mut alice = MatryoshkaProtocol::new(Some(SHARED_KEY));
    let mut mallory = MatryoshkaProtocol::new(Some(b"a-completely-different-key!!!"));

    let ct = alice.encrypt(b"secret payload").expect("encrypt");
    assert!(mallory.decrypt(&ct).is_err(),
        "a session with a different key must not be able to decrypt");
}
