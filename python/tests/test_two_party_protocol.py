"""Two-party tests against the real matp.protocol.MatryoshkaProtocol."""

from matp.protocol import MatryoshkaProtocol


def test_two_party_encrypt_decrypt():
    key = b"two-party-test-key-32-bytes!!!!!"
    alice = MatryoshkaProtocol(key, is_initiator=True)
    bob = MatryoshkaProtocol(key, is_initiator=False)

    ct1 = alice.encrypt("Hello Bob!")
    assert bob.decrypt(ct1) == "Hello Bob!"

    ct2 = bob.encrypt("Hello Alice!")
    assert alice.decrypt(ct2) == "Hello Alice!"


def test_two_party_send_receive_message():
    key = b"two-party-stego-key-32-bytes!!!!"
    alice = MatryoshkaProtocol(key, is_initiator=True)
    bob = MatryoshkaProtocol(key, is_initiator=False)

    msg = alice.send_message("Secret payload", use_steganography=True)
    assert bob.receive_message(msg) == "Secret payload"
