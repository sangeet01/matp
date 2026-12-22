//! Honest micro-benchmarks for MTP's own operations.
//!
//! This replaces two previous benchmark files ("performance.rs" and
//! "vs_signal.rs") that measured thread::sleep() placeholders — including
//! a fake "Signal" simulator — and produced the misleading "2-4x faster
//! than Signal" numbers. There is no Signal implementation in this
//! repository; no cross-protocol comparison is claimed here.

use std::time::Instant;
use mtp_core::protocol::MatryoshkaProtocol;

#[test]
fn bench_raw_encrypt_decrypt_roundtrip() {
    let mut alice = MatryoshkaProtocol::new(Some(b"bench-key-32-bytes-test-key!!"));
    let mut bob = MatryoshkaProtocol::new(Some(b"bench-key-32-bytes-test-key!!"));
    let payload = vec![42u8; 1024];

    let n = 1_000;
    let start = Instant::now();
    for _ in 0..n {
        let ct = alice.encrypt(&payload).expect("encrypt");
        let pt = bob.decrypt(&ct).expect("decrypt");
        assert_eq!(pt, payload);
    }
    let per_msg = start.elapsed() / n;
    println!("encrypt+decrypt (1 KiB payload): {:?}", per_msg);
    // Smoke bound only — catches accidental O(n^2) regressions, NOT a perf contract.
    assert!(per_msg.as_millis() < 100,
        "grossly slower than expected: {:?}", per_msg);
}

#[test]
fn bench_ghost_send_receive() {
    let mut alice = MatryoshkaProtocol::new(Some(b"bench-key-32-bytes-test-key!!"));
    let mut bob = MatryoshkaProtocol::new(Some(b"bench-key-32-bytes-test-key!!"));

    let n = 1_000;
    let start = Instant::now();
    for i in 0..n {
        let msg = format!("benchmark message {}", i);
        let ghost = alice.send_message(&msg, true, false, false).expect("send");
        let got = bob.receive_message(&ghost).expect("receive");
        assert_eq!(got, msg);
    }
    let per_msg = start.elapsed() / n;
    println!("ghost send+receive (stego on): {:?}", per_msg);
    assert!(per_msg.as_millis() < 100,
        "grossly slower than expected: {:?}", per_msg);
}
