"""KUBE BLE crypto — session key derivation and frame XOR.

Reverse-engineered and verified against live device captures (6 nonce→pad
pairs reproduce exactly). The scheme:

    enckey1 = AES_ECB(passkey, serial)            # constant per device
    enckey2 = AES_ECB(passkey, nonce XOR enckey1) # the XOR pad for this session
    token   = (nonce XOR enckey1) XOR enckey2     # written to the auth characteristic

All AES is AES-128/ECB on a single 16-byte block. Inputs are coerced to exactly
16 bytes: a str (passkey, serial — both ASCII) is left-padded with "0" to 16
characters then encoded; raw bytes (the binary nonce-derived block) are used
AS-IS (left-padded/truncated to 16), never round-tripped through UTF-8 — a
binary block that happens to be valid UTF-8 must not be re-encoded, which is
what previously corrupted the key and broke authentication intermittently.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def _to16(value: bytes | str) -> bytes:
    """Coerce to exactly 16 bytes, matching the app's CipherHelper padding."""
    if isinstance(value, str):
        s = value[:16] if len(value) > 16 else value.zfill(16)
        b = s.encode("utf-8")
    else:
        b = bytes(value)
    if len(b) > 16:
        return b[:16]
    if len(b) < 16:
        return b.rjust(16, b"0")
    return b


def encrypt_data(key: bytes | str, data: bytes | str) -> bytes:
    """AES-128/ECB single block; str inputs padded as chars, bytes used raw."""
    k = _to16(key)
    d = _to16(data)
    cipher = Cipher(algorithms.AES(k), modes.ECB(), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(d) + enc.finalize()


def xor(data: bytes, pad: bytes) -> bytes:
    """Repeating-key XOR (pad repeats every len(pad) bytes)."""
    n = len(pad)
    return bytes(data[i] ^ pad[i % n] for i in range(len(data)))


def decode_passkey(raw: str, ble_name: str) -> str:
    """Decode the BLE passkey as stored by the vendor app.

    The app stores it as colon-separated byte values ("114:117:...") that are
    the real 16-character passkey XOR-masked with the last 16 characters of the
    module's BLE name (e.g. "KUBEAUW 85AC294F0A"). A value that is already
    plain is returned unchanged; anything that does not decode to printable
    ASCII is returned as given.
    """
    raw = (raw or "").strip()
    if ":" not in raw:
        return raw
    try:
        data = bytes(int(part) for part in raw.split(":"))
    except ValueError:
        return raw
    mask = (ble_name or "").strip().encode("latin1", "ignore")[-16:]
    if len(data) != 16 or len(mask) != 16:
        return raw
    out = bytes(a ^ b for a, b in zip(data, mask))
    try:
        text = out.decode("ascii")
    except UnicodeDecodeError:
        return raw
    return text if text.isprintable() else raw


class SessionKeys:
    """Derived keys for one BLE connection."""

    __slots__ = ("enckey1", "enckey2", "token")

    def __init__(self, passkey: str, serial: str | bytes, nonce: bytes) -> None:
        # passkey and serial are ASCII strings; nonce is 16 raw bytes.
        self.enckey1 = encrypt_data(passkey, serial)      # str, str
        x = xor(nonce, self.enckey1)                      # 16 raw bytes
        self.enckey2 = encrypt_data(passkey, x)           # str, raw bytes (NOT re-encoded)
        self.token = xor(x, self.enckey2)                 # auth token for CHAR_TOKEN

    def encrypt(self, frame: bytes) -> bytes:
        return xor(frame, self.enckey2)

    def decrypt(self, data: bytes) -> bytes:
        return xor(data, self.enckey2)


# ---- Enrollment / provisioning (fresh or factory-reset = UNSET module) ----
# Verified against the native app (R0/f.java::f0, R0/a.java):
#   enckey0 = AES-ECB(masterkey, serial)
#   f1170007 (masterkey): written PLAIN on an UNSET module
#   f1170004 (passkey):   written as XOR(passkey, enckey0) on an UNSET module
#   control then uses enckey1 = AES-ECB(passkey, serial) as usual.

def enckey0(masterkey: bytes | str, serial: bytes | str) -> bytes:
    """Master-derived key the module uses to unwrap the passkey write."""
    return encrypt_data(masterkey, serial)


def provision_payloads(masterkey: str, passkey: str, serial: str | bytes) -> tuple[bytes, bytes]:
    """Return (master_write, passkey_write) for an UNSET module.

    master_write  -> CHAR_MASTERKEY (f1170007), written plain.
    passkey_write -> CHAR_PASSKEY   (f1170004), XOR of the passkey with enckey0.
    """
    mk = _to16(masterkey)
    pk = _to16(passkey)
    ek0 = enckey0(masterkey, serial)
    return mk, xor(pk, ek0)


def generate_key(seed: int | None = None) -> str:
    """Generate a passkey in the vendor app's exact format.

    The official app does NOT use a 16-char alphanumeric passkey: it takes a
    5-digit decimal number and left-pads it with zeros to 16 chars, e.g.
    "0000000000048213" (vendor app H0: BigInteger(...).toString(10).substring(0,5)
    then String.format("%16s", ...).replace(" ", "0")). Some firmware tolerates
    other formats, but we match the app so every module accepts it.
    """
    import secrets
    rng = secrets.SystemRandom(seed) if seed is not None else secrets.SystemRandom()
    n = rng.randrange(10000, 100000)  # 5 significant decimal digits, like the app
    return f"{n:016d}"


def master_write(masterkey: str, serial: str | bytes, *, masterset: bool) -> bytes:
    """Bytes to write to f1170007 (CHAR_MASTERKEY).

    Matches the vendor app (R0/f.java::f0): on an UNSET module the master key is
    written PLAIN; on an already-provisioned (SET) module it is written as
    XOR(masterkey, enckey0) — the master-authorised take-over form that proves
    possession of the master key (the printed secret code).
    """
    mk = _to16(masterkey)
    if not masterset:
        return mk
    return xor(mk, enckey0(masterkey, serial))


def passkey_write(passkey: str, masterkey: str, serial: str | bytes) -> bytes:
    """Bytes to write to f1170004 (CHAR_PASSKEY): XOR(passkey, enckey0)."""
    return xor(_to16(passkey), enckey0(masterkey, serial))


def valid_secret_code(code: str) -> bool:
    """Validate a 16-char KUBE card secret code by its checksum.

    Mirrors the vendor app (R0.a.e): the first and last characters are a two-hex-
    digit checksum (two's complement) of the sum of the 14 middle bytes. Lets us
    reject a mistyped/wrong code before writing anything to the module.
    """
    if not code or len(code) != 16:
        return False
    b = code.encode("ascii", "ignore")
    if len(b) != 16:
        return False
    s = sum(b[1:15]) & 0xFF
    try:
        return int(code[0] + code[15], 16) == ((-s) & 0xFF)
    except ValueError:
        return False
