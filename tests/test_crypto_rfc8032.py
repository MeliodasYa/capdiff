from __future__ import annotations

from capdiff import crypto


def test_ed25519_rfc8032_section_7_1_vectors() -> None:
    """Verify bit-exact conformance against official IETF RFC 8032 Section 7.1 Ed25519 test vectors."""
    # Vector 1 (empty message)
    seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert crypto.public_key_from_seed(seed1) == pub1
    assert crypto.sign(seed1, b"") == sig1
    assert crypto.verify(pub1, b"", sig1) is True

    # Vector 2 (1-byte message 0x72)
    seed2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pub2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert crypto.public_key_from_seed(seed2) == pub2
    assert crypto.sign(seed2, b"\x72") == sig2
    assert crypto.verify(pub2, b"\x72", sig2) is True

    # Vector 3 (2-byte message 0xaf82)
    seed3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pub3 = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    sig3 = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    assert crypto.public_key_from_seed(seed3) == pub3
    assert crypto.sign(seed3, b"\xaf\x82") == sig3
    assert crypto.verify(pub3, b"\xaf\x82", sig3) is True


def test_ed25519_keygen_and_tamper_rejection() -> None:
    seed, pub = crypto.generate_keypair()
    msg = b"capdiff-attestation-payload"
    sig = crypto.sign(seed, msg)
    assert crypto.verify(pub, msg, sig) is True
    assert crypto.verify(pub, msg + b"!", sig) is False

    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    assert crypto.verify(pub, msg, bytes(bad_sig)) is False
