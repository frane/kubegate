"""Cloud transport + account discovery for KUBE gates.

Auth: email/password headless; Google/Apple via a refresh token obtained once
through the brand web login. Discovery: read the user's installations and
auto-import each gate (passkey, serial, MAC, vendor, gate public key, ESP
relay id) plus the RSA installation keypair. Cloud command: encrypt the KUBE
frame to the gate's public key and sign it with the installation private key,
then write it to the gate's RTDB relay node.
"""
from __future__ import annotations

import base64
import json
import logging
import re
import time
from dataclasses import dataclass, field

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .const import ACTIONS
from .protocol import action_frame
from .vendors import Vendor, get_vendor
from .crypto import decode_passkey

IDENTITY = "https://identitytoolkit.googleapis.com/v1"
SECURETOKEN = "https://securetoken.googleapis.com/v1"
FIRESTORE = "https://firestore.googleapis.com/v1"

_LOGGER = logging.getLogger(__name__)


class AuthError(Exception):
    pass


class CloudError(Exception):
    """The vendor cloud answered a request with an error (e.g. PERMISSION_DENIED)."""


@dataclass
class Credentials:
    id_token: str
    refresh_token: str
    uid: str
    expires_at: float = 0.0
    email: str = ""          # account e-mail as the backend stores it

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
        async with self._s.post(url, json={"email": email, "password": password,
                                           "returnSecureToken": True}) as r:
            data = await r.json()
        if "idToken" not in data:
            raise AuthError(data.get("error", {}).get("message", "login failed"))
        self.creds = Credentials(data["idToken"], data["refreshToken"], data["localId"],
                                 time.time() + int(data["expiresIn"]),
                                 email=str(data.get("email", "")))
        return self.creds

    async def from_refresh_token(self, refresh_token: str) -> Credentials:
        url = f"{SECURETOKEN}/token?key={self.vendor.api_key}"
        async with self._s.post(url, data={"grant_type": "refresh_token",
                                           "refresh_token": refresh_token}) as r:
            data = await r.json()
        if "id_token" not in data:
            raise AuthError(data.get("error", {}).get("message", "refresh failed"))
        known = self.creds.email if self.creds else ""
        self.creds = Credentials(data["id_token"], data["refresh_token"], data["user_id"],
                                 time.time() + int(data["expires_in"]), email=known)
        return self.creds

    async def account_email(self) -> str:
        """The signed-in account's e-mail as the backend stores it ("" if unreadable)."""
        if not self.creds:
            raise AuthError("not authenticated")
        if self.creds.email:
            return self.creds.email
        token = await self.valid_token()
        url = f"{IDENTITY}/accounts:lookup?key={self.vendor.api_key}"
        try:
            async with self._s.post(url, json={"idToken": token}) as r:
                data = await r.json()
            users = data.get("users") if isinstance(data, dict) else None
            self.creds.email = str(users[0].get("email", "")) if users else ""
        except Exception:  # noqa: BLE001 - best effort; discovery falls back to the typed e-mail
            _LOGGER.debug("could not read the account e-mail", exc_info=True)
        return self.creds.email

    async def valid_token(self) -> str:
        if not self.creds:
            raise AuthError("not authenticated")
        if self.creds.expired:
            await self.from_refresh_token(self.creds.refresh_token)
        return self.creds.id_token


def _decode(v: dict):
    if "stringValue" in v: return v["stringValue"]
    if "integerValue" in v: return int(v["integerValue"])
    if "booleanValue" in v: return v["booleanValue"]
    if "doubleValue" in v: return v["doubleValue"]
    if "nullValue" in v: return None
    if "timestampValue" in v: return v["timestampValue"]
    if "geoPointValue" in v:
        g = v["geoPointValue"]; return (g.get("latitude"), g.get("longitude"))
    if "mapValue" in v: return {k: _decode(x) for k, x in v["mapValue"].get("fields", {}).items()}
    if "arrayValue" in v: return [_decode(x) for x in v["arrayValue"].get("values", [])]
    return v


def _fields(doc: dict) -> dict:
    return {k: _decode(v) for k, v in doc.get("fields", {}).items()}


def _mask_email(email: str) -> str:
    name, _, domain = email.partition("@")
    host, _, tld = domain.rpartition(".")
    return f"{name[:1]}***@{host[:1]}***.{tld}" if host else "***"


# Keys whose (short, scalar) value describes the hardware rather than the owner.
_DESCRIPTIVE_KEY = re.compile(r"(?i)(type|model|version|fw|hw|firmware|hardware|kind|flavou?r|protocol)$")


def structure(value):
    """Shape of a cloud document without its content: keys and value types only.

    Safe to share when reporting a gate that is not recognised: strings become
    ``str[<length>]``, numbers and booleans their type name, and map keys that
    look like an e-mail address or an id are replaced. Two things are kept
    because they identify the hardware, not the owner: short values of keys
    such as ``model``/``type``/``version``, and the module family in a BLE
    name (``KUBEXX`` of ``KUBEXX 0011223344``).
    """
    if isinstance(value, dict):
        out = {}
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            key = str(k)
            if "@" in key or (len(key) >= 20 and key.isalnum()):
                out["<key>"] = structure(v)
            elif (isinstance(v, (str, int, float)) and not isinstance(v, bool)
                  and _DESCRIPTIVE_KEY.search(key) and len(str(v)) <= 24 and "@" not in str(v)):
                out[key] = v
            elif key == "address" and isinstance(v, str) and v.upper().startswith("KUBE"):
                out[key] = f"{v.split()[0]} <{len(v)}>"
            else:
                out[key] = structure(v)
        return out
    if isinstance(value, (list, tuple)):
        return [structure(value[0]), f"x{len(value)}"] if value else []
    if isinstance(value, str):
        return f"str[{len(value)}]"
    return type(value).__name__


@dataclass
class KubeGate:
    vendor_key: str
    installation_id: str
    name: str
    owner_email: str = ""
    serial: str = ""
    mac: str = ""
    passkey: str = ""        # BLE
    key_p: str = ""          # user RSA prime p (base36) — cloud sign
    key_q: str = ""          # user RSA prime q (base36) — cloud sign
    gate_pem: str = ""       # gate RSA public key (PEM) — cloud msg encrypt
    esp_auth_id: str = ""    # ESP Firebase uid — RTDB relay node
    raw: dict = field(default_factory=dict)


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

    async def _query(self, collection: str, field_path: str, value: str,
                     op: str = "EQUAL") -> list[dict]:
        token = await self.auth.valid_token()
        body = {"structuredQuery": {"from": [{"collectionId": collection}],
                "where": {"fieldFilter": {"field": {"fieldPath": field_path}, "op": op,
                                          "value": {"stringValue": value}}}}}
        async with self._s.post(f"{self._db()}:runQuery", json=body,
                                headers={"Authorization": f"Bearer {token}"}) as r:
            status, rows = r.status, await r.json()
        # A refused query must not look like "no results": Firestore reports it
        # as {"error": ...} (or as a row holding one), not as an empty list.
        for row in ([rows] if isinstance(rows, dict) else rows or []):
            if isinstance(row, dict) and "error" in row:
                err = row["error"] if isinstance(row["error"], dict) else {}
                raise CloudError(f"{err.get('status') or status}: "
                                 f"{err.get('message') or 'query failed'}")
        if isinstance(rows, dict) or status >= 400:
            raise CloudError(f"{status}: query failed")
        return [row["document"] for row in rows or [] if "document" in row]

    async def rsa_keys(self) -> tuple[str, str]:
        uid = self.auth.creds.uid  # type: ignore[union-attr]
        keys = _fields(await self._get(f"users/{uid}")).get("keys", {})
        return keys.get("keyP", ""), keys.get("keyQ", "")

    async def owner_emails(self, email: str = "") -> list[str]:
        """E-mail spellings to look installations up by.

        The lookup is an exact, case-sensitive match on what the vendor app
        stored, so try the address as typed, as the account knows it, and both
        in lower case.
        """
        out: list[str] = []
        for e in (email, await self.auth.account_email()):
            for v in ((e or "").strip(), (e or "").strip().lower()):
                if v and v not in out:
                    out.append(v)
        return out

    async def discover(self, email: str = "") -> list[KubeGate]:
        key_p, key_q = await self.rsa_keys()
        docs: list[tuple[dict, str]] = []
        for owner in await self.owner_emails(email):
            for fp in ("clientOwner.email", "proData.ownerEmail"):
                found = await self._query("installations", fp, owner)
                _LOGGER.debug("discover %s: %s == %s -> %d installation(s)",
                              self.vendor.key, fp, _mask_email(owner), len(found))
                docs += [(doc, owner) for doc in found]
        gates: list[KubeGate] = []
        seen: set[str] = set()
        for doc, owner in docs:
            iid = doc["name"].rsplit("/", 1)[-1]
            if iid in seen:
                continue
            seen.add(iid)
            f = _fields(doc)
            _LOGGER.debug("installation structure: %s", json.dumps(structure(f)))
            info = f.get("info", {})
            cig = f.get("cig", {})
            ok = cig.get("ownerKube", {}) if isinstance(cig, dict) else {}
            central = cig.get("central", {}) if isinstance(cig, dict) else {}
            cparams = central.get("params", {}) if isinstance(central, dict) else {}
            wifi = ok.get("wifi", {}) if isinstance(ok, dict) else {}
            gates.append(KubeGate(
                vendor_key=self.vendor.key, installation_id=iid,
                name=info.get("name") or iid, owner_email=owner,
                serial=str(cparams.get("FFFC", "")),
                mac=str(ok.get("address", "")).split()[-1] if ok.get("address") else "",
                passkey=decode_passkey(str(ok.get("passkey", "")), str(ok.get("address", ""))),
                key_p=key_p, key_q=key_q,
                gate_pem=str(wifi.get("pem", "")),
                esp_auth_id=str(wifi.get("authId", "")),
                raw=f,
            ))
        return gates

    async def account_report(self, email: str = "") -> dict:
        """Where this account's gates are (or are not) registered.

        For reporting an account the discovery does not handle: counts, document
        shapes (see `structure`) and cloud error codes only. No e-mail address,
        key, passkey or name is included.
        """
        uid = self.auth.creds.uid if self.auth.creds else ""
        emails = await self.owner_emails(email)
        report: dict = {"vendor": self.vendor.key, "emails_tried": [_mask_email(e) for e in emails]}
        try:
            raw = await self._get(f"users/{uid}")
            report["user"] = (f"error: {raw['error'].get('status')}" if isinstance(raw.get("error"), dict)
                              else structure(_fields(raw)))
        except Exception as err:  # noqa: BLE001
            report["user"] = f"error: {type(err).__name__}"
        lookups = [(c, f, o, e) for e in emails for c, f, o in (
            ("installations", "clientOwner.email", "EQUAL"),
            ("installations", "proData.ownerEmail", "EQUAL"),
            ("shaccesses", "emails", "ARRAY_CONTAINS"),
            ("families", "emails", "ARRAY_CONTAINS"))]
        if uid:
            lookups.append(("shaccesses", "uids", "ARRAY_CONTAINS", uid))
        report["lookups"] = []
        for collection, field_path, op, value in lookups:
            shown = _mask_email(value) if "@" in value else "<uid>"
            entry: dict = {"query": f"{collection} where {field_path} {op} {shown}"}
            try:
                docs = await self._query(collection, field_path, value, op)
                entry["found"] = len(docs)
                if docs:
                    entry["structure"] = structure(_fields(docs[0]))
            except CloudError as err:
                entry["error"] = str(err)
            except Exception as err:  # noqa: BLE001
                entry["error"] = type(err).__name__
            report["lookups"].append(entry)
        return report

    async def send_command(self, gate: KubeGate, action: str) -> dict:
        """Encrypt + sign a gate action and write it to the RTDB relay node."""
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        env = build_envelope(action_frame(ACTIONS[action]), gate.owner_email,
                             gate.key_p, gate.key_q, gate.gate_pem)
        payload = {"com": {**env, "fbTms": {".sv": "timestamp"}}}
        token = await self.auth.valid_token()
        url = f"{self.vendor.rtdb_url}{gate.esp_auth_id}.json?auth={token}"
        async with self._s.patch(url, json=payload) as r:
            return {"status": r.status, "body": await r.text()}


def _user_private_key(key_p: str, key_q: str) -> rsa.RSAPrivateKey:
    p = int(key_p, 36); q = int(key_q, 36)
    n = p * q; e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
        rsa.RSAPublicNumbers(e, n)).private_key()


def build_envelope(frame: bytes, email: str, key_p: str, key_q: str,
                   gate_pem: str, tms: int | None = None) -> dict:
    """Signed cloud command envelope.

    msg  = base64(RSA-PKCS1v1.5-encrypt(gate_public_key, frame))   # only the gate can read
    sign = base64(RSA-SHA256-sign(user_private_key, mail+msg+tms)) # gate verifies the user
    """
    gate_pub = serialization.load_pem_public_key(gate_pem.encode())
    msg_b64 = base64.b64encode(gate_pub.encrypt(frame, padding.PKCS1v15())).decode()
    tms = tms or int(time.time())
    priv = _user_private_key(key_p, key_q)
    sig = priv.sign(f"{email}{msg_b64}{tms}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return {"mail": email, "msg": msg_b64, "tms": tms, "sign": base64.b64encode(sig).decode()}
