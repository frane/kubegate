"""Protocol tests.

Uses a public test vector and *synthetic* (leak-free) session fixtures — no real
device passkey/serial. The session fixtures are self-consistent: they are
produced by the verified algorithm for a fake passkey/serial, so they still
pin the full SessionKeys derivation.
"""
from kubegate.crypto import SessionKeys, encrypt_data, xor
from kubegate.protocol import action_frame, iter_frames


def test_encrypt_data_vector():
    # Public AES/ECB padding vector (passkey as 16-char ascii).
    pk = b"0000000000086828"
    nonce = bytes.fromhex("D9D6884D3CFC8DE26E89E3872B8C3756")
    ek1 = bytes.fromhex("EBEECD750ECDC9DA5BBBA5B51FCF7656")
    assert encrypt_data(pk, xor(nonce, ek1)).hex() == "2444214d74f23fb7633d14b83f7b540f"


# Synthetic (fake passkey/serial) — (nonce, token, pad)
_PASS, _SER = "0000000000012345", "0000AABBCCDDEEFF"
_SESSIONS = [
    ("00112233445566778899aabbccddeeff", "87778d89fed0261c489b374fa358c072", "916f5a6d9f8115eb88cd6f1610a769a3"),
    ("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "dc238f011db134e0c113074bda04b7b2", "c53457ea73ef08180e4a501d66f4116c"),
    ("deadbeef00112233445566778899aabb", "8574695bc671ba6d7d552c637daff385", "4dd02263e364cdde71cfb8f68a141e10"),
]


def test_session_derivation():
    for nonce, token, pad in _SESSIONS:
        s = SessionKeys(_PASS, _SER, bytes.fromhex(nonce))
        assert s.enckey2.hex() == pad
        assert s.token.hex() == token


def test_action_frame():
    assert action_frame(8) == b'@001Bcact={"cmd":"C30B","val":8}#'
    frames, _ = iter_frames(action_frame(8))
    assert frames == [("cact", {"cmd": "C30B", "val": 8})]
