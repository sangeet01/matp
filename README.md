
# 🪆 Matryoshka Protocol

**A steganographic secure-messaging prototype pursuing Shannon's three pillars** (secrecy, integrity, cover)

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/pypi-matp-blue.svg)](https://pypi.org/project/matp/)
[![Rust](https://img.shields.io/badge/rust-1.70+-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-quantum%20resistant-red.svg)](docs/security.md)


## 🎯 What this actually is

An experimental protocol exploring all three of Shannon's pillars in one stack:

1. **Secrecy** (Confidentiality) → ratcheted AES-256-GCM + optional Kyber512 KEM
2. **Authentication** (Integrity) → AEAD tags + Schnorr sigma proofs on secp256k1
3. **Steganography** (Cover) → payloads base64-embedded in JSON/EXIF covers

**Status**: research prototype. No formal proofs exist for the protocol as a
whole; see *Honest limitations* below for what is and is not achieved.


## 🚀 Characteristic Features

### 👻 **Ghost Layer** - Steganographic Covers
- Messages hidden in normal-looking web traffic (JSON APIs, HTTP headers, EXIF metadata)
- The payload is base64-embedded inside a plausible cover object
- **Honest limitation**: there is no statistical mimicry or adaptive engine —
  a motivated observer inspecting the cover can detect and extract the payload.
  This is cover *formatting*, not proven ε-steganography.

### 🪆 **Group Messaging** - Symmetric Broadcast Keys
- One shared group key + counter HKDF → a single decrypt per message
- **Honest limitation**: this is a broadcast group key, not a sender-authenticated
  group ratchet — any member can impersonate any other member, and there is no
  revocation. "O(1)" here reflects the symmetric design, not a novel proof.

### 🛡️ **ZKP Session Recovery** - Schnorr Proofs on secp256k1
- Fiat-Shamir Schnorr sigma proofs bound to the cover-traffic pattern
- Fractal recovery bundles can re-sync a desynchronized peer (opt-in)
- **Honest limitation**: the recovery proof is not transcript-bound (replayable),
  and the "MITM detection" path in the current tests is self-play (all values are
  generated locally). Session establishment itself has no identity keys, so a
  true MITM during setup is NOT prevented.

### ⚛️ **Post-Quantum Primitives** - Kyber512 + Dilithium2
- liboqs-backed KEM/signatures (Kyber512, Dilithium2) via the `oqs` crate
- Quantum decoys add fake ciphertext streams
- **Honest limitation**: adaptive quantum mode requires a remote KEM public key
  whose distribution is not yet implemented; the PQ hybrid path is not complete.

### 🌐 **P2P Layer** - Simulated DHT
- Dead drops for asynchronous messaging, k-anonymity in peer discovery
- **Honest limitation**: the DHT is an in-memory HashMap simulation — there is
  no networking code in this repository.

## 📦 Installation

### Python

```bash
pip install matp
```


**PyPI**: [https://pypi.org/project/matp/](https://pypi.org/project/matp/)

### Rust
```toml
[dependencies]
mtp-core = "0.1"
```


## 🎯 Quick Start

### Python

```python
# NOTE: the module is `matp` (not `matryoshka`) and sessions start from a
# PRE-SHARED KEY — there is no X3DH / asynchronous handshake in this
# implementation, and no identity keys.
from matp import MatryoshkaProtocol

# Both parties derive from the same shared secret
alice = MatryoshkaProtocol(key="shared-secret")
bob = MatryoshkaProtocol(key="shared-secret")

# Send a message with a steganographic JSON cover
ghost_msg = alice.send_message(
    "This message is inside a cover object",
    use_steganography=True,       # base64 payload inside a JSON API response
    include_quantum_decoys=False, # optional fake ciphertext streams
    generate_innocence_proof=False,
)

# Receive and decrypt
received = bob.receive_message(ghost_msg)
print("Received:", received)
```

### Rust

```rust
use mtp_core::session::MatryoshkaSession;

// Create sessions
let shared_secret = [42u8; 32];
let decoy_secret = [24u8; 32];
let (_, remote_pk) = MatryoshkaSession::generate_keypair();

let mut alice = MatryoshkaSession::new(&shared_secret, &decoy_secret, remote_pk, true)?;
let mut bob = MatryoshkaSession::new(&shared_secret, &decoy_secret, remote_pk, false)?;

// Send message
let packet = alice.encrypt(b"Hello from Rust!", false)?;
let plaintext = bob.decrypt(&packet)?;

println!("Received: {}", String::from_utf8_lossy(&plaintext));

```

## 🔒 Security Properties

What the implemented primitives give you, and what they do not:

| Property | Status | Reality |
|----------|--------|---------|
| **Confidentiality** | ✅ AEAD | AES-256-GCM per message with ratcheted message keys (IND-CCA2 as a primitive) |
| **Forward Secrecy** | ✅ by default | Per-message key ratcheting; cleartext recovery bundles are now opt-in (they leak future key material) |
| **Post-Compromise Security** | ⚠️ partial | Fractal recovery bundles can re-sync a peer, but the recovery proof is not transcript-bound (replayable) |
| **Covertness** | ⚠️ weak | Base64 payload inside a JSON/EXIF cover; detectable by inspection — no statistical mimicry |
| **Authentication** | ⚠️ partial | AEAD tags only; no identity keys, no signatures in the session path → MITM at setup is possible |
| **Quantum Primitives** | ✅ available | Kyber512 KEM + Dilithium2 (liboqs); hybrid session flow incomplete |
| **Group Messaging** | ⚠️ symmetric | Shared broadcast key: O(1) but no sender authentication or revocation |

## 📊 Performance

**Honest note**: the earlier "2-4x faster than Signal" table came from a
benchmark that measured `thread::sleep()` placeholders — it measured nothing
and has been removed. This repository contains no Signal implementation and
makes no cross-protocol performance claims.

What exists: `rust/tests/tests/mtp_microbench.rs` measures MTP's own
encrypt/decrypt roundtrip and ghost send/receive with real workloads
(runs as part of `cargo test`). Treat those numbers as machine-specific
microbenchmarks, not protocol comparisons.

## 🎭 Advanced Usage

### Fractal Group Ratchet (O(1) Groups)

```python
from matryoshka.groups import MatryoshkaGroupManager

manager = MatryoshkaGroupManager("alice")
manager.create_group("team", "Team Chat")

# Add members
manager.get_group("team").add_member("bob", is_admin=False)
manager.get_group("team").add_member("charlie", is_admin=False)

# Send to group - O(1) encryption!
ciphertext = manager.send_to_group("team", "Hello team!")

# Any member decrypts in O(1) time
plaintext = manager.receive_group_message(ciphertext)
```

### ZKP Session Recovery

```python
# Automatic recovery with MITM protection
try:
    received = bob.receive_message(corrupted_message)
except MatryoshkaError:
    # Fractal recovery with Schnorr ZKP verification
    received = bob.receive_message(next_message)  # Heals automatically!
    # MITM attack would be cryptographically detected and rejected
```

### Ghost Protocol Steganography
```python
# Adaptive hiding based on traffic patterns
ghost_msg = alice.send_message(
    "Hidden message",
    use_steganography=True,
    strategy="adaptive"  # JSON, HTTP headers, or EXIF based on context
)

# Observer sees normal web traffic
# Statistical analysis: ε→0 detection probability
```

### Quantum Decoy Defense

```python
# Generate decoys to waste quantum resources
ghost_msg = alice.send_message(
    "Quantum-protected message",
    include_quantum_decoys=True  # Generates 3 fake RSA/ECC ciphertexts
)
print(f"Generated {len(ghost_msg.quantum_decoys)} quantum decoys")
# Quantum computer must break all ciphertexts to find real one

```

## 🧪 Testing

### Python

```bash
cd python
pytest tests/ -v

# Run specific tests
pytest tests/test_zkp_recovery.py -v

```

### Rust

```bash
# full workspace (core + integration test crate)
cd rust
cargo test --workspace

# examples
cargo run --example demo_zkp
cargo run --example demo_complete
```

**Test Coverage**: the root-level suite was theater (mock crypto, fake
benchmarks, phantom modules — it could not even compile). It has been replaced
by `rust/tests/` (workspace member `mtp-tests`) with real-API tests; run it
and count for yourself.

## 🔬 Technical Details

### Protocol Architecture

```
┌─────────────────────────────────────────────────────┐
│              Ghost Layer (Steganography)            │
│  JSON APIs | HTTP Headers | EXIF | Adaptive        │
└─────────────────────────────────────────────────────┘
                         │
┌─────────────────────────────────────────────────────┐
│         Fractal Group Ratchet (O(1) Groups)         │
│  Self-Healing | ZKP Recovery | Forward Secrecy      │
└─────────────────────────────────────────────────────┘
                         │
┌─────────────────────────────────────────────────────┐
│            Double Ratchet Core                      │
│  Pre-shared secret init | AES-256-GCM | HKDF        │
└─────────────────────────────────────────────────────┘
                         │
┌─────────────────────────────────────────────────────┐
│         Post-Quantum Layer                          │
│  Kyber512 KEM | Dilithium2 Signatures               │
└─────────────────────────────────────────────────────┘

```

### Cryptographic Primitives (as actually implemented)
- **Session Init**: pre-shared secret + X25519 (NO X3DH, no identity keys)
- **Ratcheting**: symmetric chain ratchet + fractal recovery extensions
- **Encryption**: AES-256-GCM AEAD
- **Signatures**: Dilithium2 (liboqs) in the PQ module; sessions do not sign
- **Key Derivation**: HKDF-SHA256
- **ZKP**: Fiat-Shamir Schnorr on secp256k1 (k256)
- **Steganography**: base64 payload in JSON / HTTP-header / EXIF covers

### Design Explorations (not claimed as proven "firsts")
1. **Fractal recovery bundles**: opt-in resync material for desynchronized peers
2. **ZKP session recovery**: Schnorr proofs attached to recovery (not yet transcript-bound)
3. **Multi-format covers**: JSON / HTTP-header / EXIF cover strategies
4. **Quantum decoys**: fake ciphertext streams to tax attacker resources

## 🌟 Why Matryoshka?

Removed: the previous table compared this prototype favorably to Signal on
every axis using unmeasured numbers. Signal is a formally-analyzed,
battle-tested protocol with an asynchronous handshake, sender-authenticated
groups, and a proven ratchet; this repository is an experimental exploration
of steganographic covers and ratchet designs. It is not a Signal replacement.

## 🤝 Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

Areas of interest:
- Formal security proofs
- Additional steganography strategies
- Performance optimizations
- Protocol extensions

## 📄 License

Apache License 2.0 - see [LICENSE](LICENSE) file for details.

## 👨‍💻 Credits

**Protocol Design & Implementation**: [Sangeet Sharma](https://www.linkedin.com/in/sangeet-sangiit01)
- Python implementation 
- Rust implementation with Amazon Q 
- Fractal Group Ratchet algorithm (original work)
- ZKP session recovery design


## 🔗 Links

- **PyPI Package**: [https://pypi.org/project/matp/](https://pypi.org/project/matp/)
- **Documentation**: [docs/](docs/)
- **Security Analysis**: [docs/security.md](docs/security.md)
- **Protocol Specification**: [docs/protocol.md](docs/protocol.md)
- **Performance Benchmarks**: [docs/benchmarks.md](docs/benchmarks.md)

## ⚠️ Disclaimer

This is experimental software under active development. **The cryptographic
design has NOT been formally analyzed or proven** — no security proofs exist
for the protocol as a whole. Do not use this for anything sensitive. An
independent professional audit is required before any production use.

## 📚 Citation

If you use Matryoshka Protocol in your research, please cite:

```bibtex

@software{matryoshka2025,
  author = {Sharma, Sangeet},
  title = {Matryoshka Protocol: Achieving Shannon's Trident in Secure Messaging},
  year = {2025},
  url = {https://github.com/sangeet01/matp},
  note = {Python and Rust implementation}
}

```

---

*"The best place to hide is in plain sight"* - Matryoshka Protocol makes this literally true for digital communication.


---

**PS**: Sangeet's the name, a daft undergrad splashing through chemistry and code like a toddler—my titrations are a mess, and I've used my mouth to pipette. But hey, I built this. 😉
