//! Security-property tests demonstrated against the real implementation.
//!
//! This file replaces a previous "security properties" suite that used a
//! TestSession whose encryption was the literal prefix b"ENC:", a fake
//! rand module built on mem::zeroed(), and an "indistinguishability
//! test" that only checked that two strings both contain the word
//! "status". Those tests verified nothing.
//!
//! What CAN be honestly demonstrated with this implementation:
//!   1. message keys are ratcheted per message (identical plaintexts
//!      encrypt to different ciphertexts),
//!   2. ratchet position is load-bearing (a stale or out-of-sync ratchet
//!      state cannot decrypt captured traffic),
//!   3. plaintext does not appear in ciphertext,
//!   4. wrong root key cannot decrypt.
//!
//! What CANNOT be demonstrated here (and is NOT claimed): statistical
//! undetectability of the ghost layer, formal post-compromise security,
//! or MITM resistance. The ghost layer is a base64 payload inside a JSON
//! template and is trivially detectable by inspection.

use mtp_core::protocol::MatryoshkaProtocol;

const KEY: &[u8] = b"fs-key-32-bytes-test-key!!!!!!!!!";

#[test]
fn test_message_keys_are_ratcheted_per_message() {
    let mut alice = MatryoshkaProtocol::new(Some(KEY));
    let c1 = alice.encrypt(b"same plaintext").expect("encrypt 1");
    let c2 = alice.encrypt(b"same plaintext").expect("encrypt 2");
    assert_ne!(c1, c2,
        "per-message ratcheting must never reuse a message key");
}

#[test]
fn test_stale_ratchet_state_cannot_decrypt_captured_traffic() {
    let mut alice = MatryoshkaProtocol::new(Some(KEY));

    // Traffic captured by an observer:
    let c1 = alice.encrypt(b"captured message 1").expect("encrypt");
    let c2 = alice.encrypt(b"captured message 2").expect("encrypt");

    // An attacker holding the same root key at a DIFFERENT recv ratchet
    // position (e.g., missed message 1) cannot decrypt message 2.
    let mut attacker = MatryoshkaProtocol::new(Some(KEY));
    assert!(attacker.decrypt(&c2).is_err(),
        "out-of-sync ratchet state must not decrypt captured traffic");

    // The in-sync peer decrypts c1, advancing its recv ratchet; replaying c1 fails.
    let mut bob = MatryoshkaProtocol::new(Some(KEY));
    assert_eq!(bob.decrypt(&c1).expect("in-sync decrypt"), b"captured message 1".to_vec());
    assert!(bob.decrypt(&c1).is_err(),
        "advanced recv ratchet must not re-decrypt earlier traffic");
}

#[test]
fn test_plaintext_absent_from_ciphertext() {
    let mut alice = MatryoshkaProtocol::new(Some(KEY));
    let plaintext = b"secret-content-must-not-leak";
    let ct = alice.encrypt(plaintext).expect("encrypt");
    assert!(!ct.windows(plaintext.len()).any(|w| w == plaintext),
        "ciphertext must not contain the plaintext as a byte substring");
}

#[test]
fn test_wrong_root_key_cannot_decrypt() {
    let mut alice = MatryoshkaProtocol::new(Some(KEY));
    let mut mallory = MatryoshkaProtocol::new(Some(b"an-entirely-different-key"));
    let ct = alice.encrypt(b"secret").expect("encrypt");
    assert!(mallory.decrypt(&ct).is_err());
}

#[test]
fn test_ghost_cover_is_valid_json_without_plaintext() {
    let mut alice = MatryoshkaProtocol::new(Some(KEY));
    let secret = "hidden-secret-content";
    let ghost = alice.send_message(secret, true, false, false).expect("send");
    let serialized = serde_json::to_string(&ghost).expect("serialize");
    assert!(serde_json::from_str::<serde_json::Value>(&serialized).is_ok(),
        "the cover must remain valid JSON");
    assert!(!serialized.contains(secret),
        "the plaintext must not appear anywhere in the ghost message");
}
