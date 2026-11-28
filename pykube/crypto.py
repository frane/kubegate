"""KUBE BLE crypto — session key derivation and frame XOR.

Reverse-engineered and verified against live device captures. The scheme:

    enckey1 = AES_ECB(passkey, serial)            # constant per device
    enckey2 = AES_ECB(passkey, nonce XOR enckey1) # the XOR pad for this session
    token   = (nonce XOR enckey1) XOR enckey2     # written to the auth characteristic

All AES is AES-128/ECB. `encrypt_data` mirrors the app's padding exactly:
printable (UTF-8) inputs are zero-*prefixed* (zfill) to 16 chars; binary inputs
are right-justified with b"0" to 16 bytes. Inputs longer than 16 are truncated.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def _pad16(buf: bytes) -> bytes:
    """Match the app's CipherHelper.encryptData padding."""
    try:
        s = buf.decode("utf-8")
    except UnicodeDecodeError:
        return buf[:16] if len(buf) > 16 else buf.rjust(16, b"0")
    s = s[:16] if len(s) > 16 else s.zfill(16)
    return s.encode("utf-8")


def encrypt_data(key: bytes, data: bytes) -> bytes:
    """AES-128/ECB single block, with the app's 16-byte padding on both inputs."""
    k = _pad16(key)
    d = _pad16(data)
    cipher = Cipher(algorithms.AES(k), modes.ECB(), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(d) + enc.finalize()


def xor(data: bytes, pad: bytes) -> bytes:
    """Repeating-key XOR (pad repeats every len(pad) bytes)."""
    n = len(pad)
    return bytes(data[i] ^ pad[i % n] for i in range(len(data)))


class SessionKeys:
    """Derived keys for one BLE connection."""

    __slots__ = ("enckey1", "enckey2", "token")

    def __init__(self, passkey: str, serial: str, nonce: bytes) -> None:
        pk = passkey.encode("utf-8")
        self.enckey1 = encrypt_data(pk, serial.encode("utf-8"))
        x = xor(nonce, self.enckey1)
        self.enckey2 = encrypt_data(pk, x)      # the XOR pad
        self.token = xor(x, self.enckey2)       # auth token for CHAR_TOKEN

    def encrypt(self, frame: bytes) -> bytes:
        return xor(frame, self.enckey2)

    def decrypt(self, data: bytes) -> bytes:
        return xor(data, self.enckey2)
