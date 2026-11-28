"""Cloud transport + account discovery for KUBE gates.

Covers:
  * Firebase auth — email/password fully headless; Google/Apple via a refresh
    token obtained once through the brand's web login (the token is then used
    headlessly, no browser needed afterwards).
  * Firestore discovery — read the user's installations and auto-import every
    gate (passkey, serial, MAC, vendor) plus the RSA installation keypair.
  * Cloud command envelope — RSA-encrypt the same frames used over BLE and
    sign them with the installation private key.

Network uses aiohttp so it drops straight into Home Assistant.
"""
from __future__ import annotations

import base64
import time
from dataclasses import dataclass, field

import aiohttp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from .vendors import Vendor, get_vendor

IDENTITY = "https://identitytoolkit.googleapis.com/v1"
SECURETOKEN = "https://securetoken.googleapis.com/v1"
FIRESTORE = "https://firestore.googleapis.com/v1"


# --------------------------------------------------------------------------- #
# auth
# --------------------------------------------------------------------------- #
@dataclass
class Credentials:
    id_token: str
    refresh_token: str
    uid: str
    expires_at: float = 0.0

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at - 60


class FirebaseAuth:
    def __init__(self, vendor: Vendor, session: aiohttp.ClientSession) -> None:
        self.vendor = vendor
        self._s = session
        self.creds: Credentials | None = None

    async def sign_in_password(self, email: str, password: str) -> Credentials:
        url = f"{IDENTITY}/accounts:signInWithPassword?key={self.vendor.api_key}"
        async with self._s.post(url, json={
            "email": email, "password": password, "returnSecureToken": True,
        }) as r:
            data = await r.json()
            if "idToken" not in data:
                raise AuthError(data.get("error", {}).get("message", "login failed"))
        self.creds = Credentials(
            id_token=data["idToken"], refresh_token=data["refreshToken"],
            uid=data["localId"], expires_at=time.time() + int(data["expiresIn"]),
        )
        return self.creds

    async def from_refresh_token(self, refresh_token: str) -> Credentials:
        """Use a refresh token captured from a Google/Apple web login."""
        url = f"{SECURETOKEN}/token?key={self.vendor.api_key}"
        async with self._s.post(url, data={
            "grant_type": "refresh_token", "refresh_token": refresh_token,
        }) as r:
            data = await r.json()
            if "id_token" not in data:
                raise AuthError(data.get("error", {}).get("message", "refresh failed"))
        self.creds = Credentials(
            id_token=data["id_token"], refresh_token=data["refresh_token"],
            uid=data["user_id"], expires_at=time.time() + int(data["expires_in"]),
        )
        return self.creds

    async def valid_token(self) -> str:
        if not self.creds:
            raise AuthError("not authenticated")
        if self.creds.expired:
            await self.from_refresh_token(self.creds.refresh_token)
        return self.creds.id_token


class AuthError(Exception):
    pass


# --------------------------------------------------------------------------- #
# firestore helpers (REST value decoding)
# --------------------------------------------------------------------------- #
def _decode(v: dict):
    if "stringValue" in v: return v["stringValue"]
    if "integerValue" in v: return int(v["integerValue"])
    if "booleanValue" in v: return v["booleanValue"]
    if "doubleValue" in v: return v["doubleValue"]
    if "nullValue" in v: return None
    if "geoPointValue" in v: return (v["geoPointValue"].get("latitude"), v["geoPointValue"].get("longitude"))
    if "timestampValue" in v: return v["timestampValue"]
    if "mapValue" in v: return {k: _decode(x) for k, x in v["mapValue"].get("fields", {}).items()}
    if "arrayValue" in v: return [_decode(x) for x in v["arrayValue"].get("values", [])]
    return v


def _fields(doc: dict) -> dict:
    return {k: _decode(v) for k, v in doc.get("fields", {}).items()}


# --------------------------------------------------------------------------- #
# discovery
# --------------------------------------------------------------------------- #
@dataclass
class KubeGate:
    vendor_key: str
    installation_id: str
    name: str
    serial: str = ""        # central serial (cFFFC)
    mac: str = ""           # BLE/wifi MAC
    passkey: str = ""       # 16-digit BLE passkey
    key_p: str = ""         # RSA prime p (base36) — cloud
    key_q: str = ""         # RSA prime q (base36) — cloud
    raw: dict = field(default_factory=dict)  # full installation doc (for relay-node discovery)


class KubeCloud:
    def __init__(self, vendor_key: str, session: aiohttp.ClientSession) -> None:
        self.vendor = get_vendor(vendor_key)
        self._s = session
        self.auth = FirebaseAuth(self.vendor, session)

    def _db(self) -> str:
        return f"{FIRESTORE}/projects/{self.vendor.project_id}/databases/(default)/documents"

    async def _get(self, path: str) -> dict:
        token = await self.auth.valid_token()
        async with self._s.get(f"{self._db()}/{path}",
                               headers={"Authorization": f"Bearer {token}"}) as r:
            return await r.json()

    async def _query(self, collection: str, field_path: str, value: str) -> list[dict]:
        token = await self.auth.valid_token()
        body = {"structuredQuery": {
            "from": [{"collectionId": collection}],
            "where": {"fieldFilter": {
                "field": {"fieldPath": field_path}, "op": "EQUAL",
                "value": {"stringValue": value}}}}}
        async with self._s.post(f"{self._db()}:runQuery", json=body,
                                headers={"Authorization": f"Bearer {token}"}) as r:
            return [row["document"] for row in await r.json() if "document" in row]

    async def rsa_keys(self) -> tuple[str, str]:
        """Return (keyP, keyQ) from the user's doc."""
        uid = self.auth.creds.uid  # type: ignore[union-attr]
        doc = await self._get(f"users/{uid}")
        keys = _fields(doc).get("keys", {})
        return keys.get("keyP", ""), keys.get("keyQ", "")

    async def discover(self, email: str) -> list[KubeGate]:
        """Auto-import all gates owned by this account."""
        key_p, key_q = await self.rsa_keys()
        gates: list[KubeGate] = []
        docs = []
        for fieldpath in ("clientOwner.email", "proData.ownerEmail"):
            docs += await self._query("installations", fieldpath, email)
        seen = set()
        for doc in docs:
            iid = doc["name"].rsplit("/", 1)[-1]
            if iid in seen:
                continue
            seen.add(iid)
            f = _fields(doc)
            info = f.get("info", {})
            cig = f.get("cig", {})
            central = cig.get("central", {}) if isinstance(cig, dict) else {}
            gates.append(KubeGate(
                vendor_key=self.vendor.key,
                installation_id=iid,
                name=info.get("name") or f.get("proData", {}).get("instName", iid),
                serial=str(central.get("sn", "")),
                mac=str(central.get("mac", "") or f.get("androidMac", "")),
                passkey=str(f.get("passkey", "") or central.get("passkey", "")),
                key_p=key_p, key_q=key_q,
                raw=f,
            ))
        return gates


# --------------------------------------------------------------------------- #
# cloud command envelope (RSA)
# --------------------------------------------------------------------------- #
def _rsa_from_pq(key_p: str, key_q: str) -> rsa.RSAPrivateKey:
    p = int(key_p, 36); q = int(key_q, 36)
    n = p * q; e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    dmp1 = d % (p - 1); dmq1 = d % (q - 1); iqmp = pow(q, -1, p)
    pub = rsa.RSAPublicNumbers(e, n)
    return rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub).private_key()


def build_envelope(frame: bytes, email: str, key_p: str, key_q: str,
                   tms: int | None = None) -> dict:
    """Build the signed cloud command envelope for a KUBE frame.

    NOTE: msg is RSA-PKCS1v1.5-encrypted with the installation public key and
    `sign` is an RSA signature over mail+msg+tms. The signature digest is still
    to be confirmed against a captured sample (SHA-256 assumed).
    """
    priv = _rsa_from_pq(key_p, key_q)
    pub = priv.public_key()
    msg_b64 = base64.b64encode(
        pub.encrypt(frame, padding.PKCS1v15())
    ).decode()
    tms = tms or int(time.time())
    signed = f"{email}{msg_b64}{tms}".encode()
    sig = priv.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return {
        "mail": email,
        "msg": msg_b64,
        "tms": tms,
        "sign": base64.b64encode(sig).decode(),
    }
