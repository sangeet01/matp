//! ZKP-of-innocence tests against the REAL zkp module.
//!
//! The previous version of this file implemented its own "ZKP" out of
//! std::collections::hash_map::DefaultHasher with a fixed nonce [42; 32]
//! — that is not zero-knowledge and not a proof of anything. It is
//! replaced by tests against mtp_core::zkp, which implements a
//! Schnorr-based sigma protocol bound to the cover-traffic pattern.

use mtp_core::zkp::{TrafficPattern, SigmaProtocol, generate_innocence_proof, verify_innocence_proof};

fn normal_traffic() -> TrafficPattern {
    TrafficPattern {
        request_sizes: vec![1024, 2048, 1536, 800],
        timing_intervals: vec![200, 150, 300, 100],
        content_types: vec![
            "application/json".to_string(),
            "text/html".to_string(),
            "image/jpeg".to_string(),
            "application/json".to_string(),
        ],
    }
}

fn suspicious_traffic() -> TrafficPattern {
    TrafficPattern {
        request_sizes: vec![100000, 200000, 150000],
        timing_intervals: vec![10, 5, 8],
        content_types: vec![
            "application/octet-stream".to_string(),
            "application/octet-stream".to_string(),
            "application/octet-stream".to_string(),
        ],
    }
}

#[test]
fn test_normal_traffic_proof_roundtrip() {
    let traffic = normal_traffic();
    let proof = generate_innocence_proof(&traffic)
        .expect("an honest prover must be able to generate a proof");
    assert!(verify_innocence_proof(&proof, &traffic),
        "completeness: an honest proof must verify");
}

#[test]
fn test_suspicious_traffic_rejected() {
    // Note: the engine's bounds check is a heuristic gate, not a proof
    // system limitation; we assert the current documented behavior.
    assert!(generate_innocence_proof(&suspicious_traffic()).is_err(),
        "out-of-profile traffic must be rejected by the proof generator");
}

#[test]
fn test_sigma_protocol_completeness() {
    let sigma = SigmaProtocol::new();
    let (secret, public_key) = sigma.generate_keypair();
    let message = b"binding-context";
    let proof = sigma.prove(secret, message);
    assert!(sigma.verify(&proof, public_key, message),
        "an honest sigma proof must verify against its own key and message");
}

#[test]
fn test_sigma_protocol_soundness_wrong_public_key() {
    let sigma = SigmaProtocol::new();
    let (secret, _legit_pk) = sigma.generate_keypair();
    let (_other_secret, attacker_pk) = sigma.generate_keypair();
    let message = b"binding-context";
    let proof = sigma.prove(secret, message);
    assert!(!sigma.verify(&proof, attacker_pk, message),
        "a proof must not verify against a public key it was not made for");
}

#[test]
fn test_sigma_protocol_soundness_wrong_message() {
    let sigma = SigmaProtocol::new();
    let (secret, public_key) = sigma.generate_keypair();
    let proof = sigma.prove(secret, b"binding-context");
    assert!(!sigma.verify(&proof, public_key, b"different-context"),
        "a proof must not verify against a different message");
}
