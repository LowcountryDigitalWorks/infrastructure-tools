"""Standards-oriented WebAuthn registration and assertion verification."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path
from threading import RLock
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from deskpilot_hub.cbor_min import CborError, decode as cbor_decode
from deskpilot_hub.config import PASSKEYS_FILE, HubConfig
from deskpilot_hub.crypto_util import b64url_decode, b64url_encode, write_private_file
from deskpilot_hub.errors import HubError

CHALLENGE_TTL_SECONDS = 120
FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
COSE_KTY = 1
COSE_ALG = 3
COSE_CRV = -1
COSE_X = -2
COSE_Y = -3
COSE_N = -1
COSE_E = -2
KTY_EC2 = 2
KTY_RSA = 3
ALG_ES256 = -7
ALG_RS256 = -257
CRV_P256 = 1


def _now() -> int:
    return int(time.time())


def _load_json(path: Path, default: dict) -> dict:
    if not path.is_file():
        write_private_file(path, json.dumps(default, indent=2) + "\n")
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, dict) else default


def _save_json(path: Path, data: dict) -> None:
    write_private_file(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def rp_id_for_issuer(issuer: str) -> str:
    host = urlsplit(issuer).hostname
    if not host:
        raise HubError("ISSUER_INVALID", status=500)
    return host.lower()


def origin_for_issuer(issuer: str) -> str:
    parsed = urlsplit(issuer)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise HubError("ISSUER_INVALID", status=500)
    return f"{parsed.scheme}://{parsed.netloc}"


def _b64url_to_bytes(value: object, *, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise HubError("WEBAUTHN_INVALID", f"{field} is required")
    try:
        return b64url_decode(value)
    except (ValueError, TypeError) as exc:
        raise HubError("WEBAUTHN_INVALID", f"{field} is not valid base64url") from exc


class PasskeyStore:
    def __init__(self, config: HubConfig):
        self.config = config
        self._lock = RLock()
        self._challenges: dict[str, dict] = {}
        self._data = _load_json(config.path(PASSKEYS_FILE), {"credentials": {}})

    def has_passkeys(self) -> bool:
        with self._lock:
            creds = self._reload().get("credentials", {})
            return bool(creds)

    def list_public(self) -> list[dict]:
        with self._lock:
            creds = self._reload().setdefault("credentials", {})
            rows = []
            for cred_id, record in creds.items():
                if not isinstance(record, dict):
                    continue
                rows.append({
                    "id": cred_id,
                    "label": str(record.get("label") or "Passkey"),
                    "created_at": int(record.get("created_at") or 0),
                })
            rows.sort(key=lambda item: item["created_at"])
            return rows

    def register_options(self) -> dict:
        challenge = secrets.token_bytes(32)
        challenge_b64 = b64url_encode(challenge)
        with self._lock:
            self._gc_challenges()
            self._challenges[challenge_b64] = {"purpose": "register", "exp": _now() + CHALLENGE_TTL_SECONDS}
            existing = [
                {"type": "public-key", "id": cred_id}
                for cred_id in self._reload().setdefault("credentials", {})
            ]
        user_id = b64url_encode(hashlib.sha256(b"deskpilot-owner").digest()[:16])
        return {
            "challenge": challenge_b64,
            "rp": {"id": rp_id_for_issuer(self.config.issuer), "name": "DeskPilot Hub"},
            "user": {"id": user_id, "name": "eddie", "displayName": "DeskPilot Owner"},
            "pubKeyCredParams": [
                {"type": "public-key", "alg": ALG_ES256},
                {"type": "public-key", "alg": ALG_RS256},
            ],
            "timeout": 60000,
            "attestation": "none",
            "excludeCredentials": existing,
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": "preferred",
            },
        }

    def register_verify(self, body: dict, *, label: str | None = None) -> dict:
        if not isinstance(body, dict):
            raise HubError("WEBAUTHN_INVALID")
        response = body.get("response")
        if not isinstance(response, dict):
            raise HubError("WEBAUTHN_INVALID")
        client_data = _parse_client_data(
            _b64url_to_bytes(response.get("clientDataJSON"), field="clientDataJSON"),
            expected_type="webauthn.create",
            expected_origin=origin_for_issuer(self.config.issuer),
        )
        self._consume_challenge(client_data["challenge"], "register")
        attestation = _b64url_to_bytes(response.get("attestationObject"), field="attestationObject")
        try:
            decoded = cbor_decode(attestation)
        except CborError as exc:
            raise HubError("WEBAUTHN_INVALID", "attestationObject is not valid CBOR") from exc
        if not isinstance(decoded, dict) or not isinstance(decoded.get("authData"), bytes):
            raise HubError("WEBAUTHN_INVALID", "attestationObject is missing authData")
        auth_data = decoded["authData"]
        parsed = _parse_authenticator_data(auth_data, rp_id=rp_id_for_issuer(self.config.issuer), require_attested=True)
        cred_id = b64url_encode(parsed["credential_id"])
        public_pem = parsed["public_key_pem"]
        record = {
            "credential_id": cred_id,
            "public_key_pem": public_pem,
            "alg": parsed["alg"],
            "sign_count": parsed["sign_count"],
            "label": (label or body.get("label") or "Passkey")[:80],
            "created_at": _now(),
        }
        with self._lock:
            data = self._reload()
            creds = data.setdefault("credentials", {})
            creds[cred_id] = record
            _save_json(self.config.path(PASSKEYS_FILE), data)
        return {"id": cred_id, "label": record["label"], "created_at": record["created_at"]}

    def login_options(self) -> dict:
        challenge = secrets.token_bytes(32)
        challenge_b64 = b64url_encode(challenge)
        with self._lock:
            self._gc_challenges()
            self._challenges[challenge_b64] = {"purpose": "login", "exp": _now() + CHALLENGE_TTL_SECONDS}
            allow = [
                {"type": "public-key", "id": cred_id}
                for cred_id in self._reload().setdefault("credentials", {})
            ]
        if not allow:
            raise HubError("PASSKEY_NOT_REGISTERED", status=404)
        return {
            "challenge": challenge_b64,
            "rpId": rp_id_for_issuer(self.config.issuer),
            "timeout": 60000,
            "userVerification": "preferred",
            "allowCredentials": allow,
        }

    def login_verify(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise HubError("WEBAUTHN_INVALID")
        cred_id = body.get("id") or body.get("rawId")
        if not isinstance(cred_id, str) or not cred_id:
            raise HubError("WEBAUTHN_INVALID")
        response = body.get("response")
        if not isinstance(response, dict):
            raise HubError("WEBAUTHN_INVALID")
        client_raw = _b64url_to_bytes(response.get("clientDataJSON"), field="clientDataJSON")
        client_data = _parse_client_data(
            client_raw,
            expected_type="webauthn.get",
            expected_origin=origin_for_issuer(self.config.issuer),
        )
        self._consume_challenge(client_data["challenge"], "login")
        auth_data = _b64url_to_bytes(response.get("authenticatorData"), field="authenticatorData")
        signature = _b64url_to_bytes(response.get("signature"), field="signature")
        parsed = _parse_authenticator_data(auth_data, rp_id=rp_id_for_issuer(self.config.issuer), require_attested=False)
        with self._lock:
            data = self._reload()
            record = data.setdefault("credentials", {}).get(cred_id)
            if not isinstance(record, dict):
                raise HubError("PASSKEY_UNKNOWN", status=401)
            public_pem = record.get("public_key_pem")
            alg = int(record.get("alg") or ALG_ES256)
            previous = int(record.get("sign_count") or 0)
        if not isinstance(public_pem, str):
            raise HubError("PASSKEY_UNKNOWN", status=401)
        _verify_signature(public_pem, alg, signature, auth_data + hashlib.sha256(client_raw).digest())
        if parsed["sign_count"] and previous and parsed["sign_count"] <= previous:
            raise HubError("WEBAUTHN_SIGN_COUNT", status=401)
        with self._lock:
            data = self._reload()
            stored = data.setdefault("credentials", {}).get(cred_id)
            if isinstance(stored, dict):
                stored["sign_count"] = parsed["sign_count"]
                stored["last_used_at"] = _now()
                _save_json(self.config.path(PASSKEYS_FILE), data)
        return {"id": cred_id, "label": str(record.get("label") or "Passkey")}

    def delete(self, cred_id: str) -> None:
        if not isinstance(cred_id, str) or not cred_id:
            raise HubError("PASSKEY_UNKNOWN", status=404)
        with self._lock:
            data = self._reload()
            creds = data.setdefault("credentials", {})
            if cred_id not in creds:
                raise HubError("PASSKEY_UNKNOWN", status=404)
            creds.pop(cred_id, None)
            _save_json(self.config.path(PASSKEYS_FILE), data)

    def _reload(self) -> dict:
        self._data = _load_json(self.config.path(PASSKEYS_FILE), {"credentials": {}})
        return self._data

    def _gc_challenges(self) -> None:
        now = _now()
        expired = [key for key, record in self._challenges.items() if int(record.get("exp", 0)) < now]
        for key in expired:
            self._challenges.pop(key, None)

    def _consume_challenge(self, challenge: str, purpose: str) -> None:
        with self._lock:
            self._gc_challenges()
            record = self._challenges.pop(challenge, None)
        if not isinstance(record, dict) or record.get("purpose") != purpose:
            raise HubError("WEBAUTHN_CHALLENGE_INVALID", status=401)
        if int(record.get("exp", 0)) < _now():
            raise HubError("WEBAUTHN_CHALLENGE_INVALID", status=401)


def _parse_client_data(raw: bytes, *, expected_type: str, expected_origin: str) -> dict:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HubError("WEBAUTHN_INVALID", "clientDataJSON is invalid") from exc
    if not isinstance(payload, dict):
        raise HubError("WEBAUTHN_INVALID")
    if payload.get("type") != expected_type:
        raise HubError("WEBAUTHN_TYPE_INVALID", status=401)
    origin = payload.get("origin")
    if origin != expected_origin:
        raise HubError("WEBAUTHN_ORIGIN_INVALID", status=401)
    challenge = payload.get("challenge")
    if not isinstance(challenge, str) or not challenge:
        raise HubError("WEBAUTHN_CHALLENGE_INVALID", status=401)
    return payload


def _parse_authenticator_data(auth_data: bytes, *, rp_id: str, require_attested: bool) -> dict:
    if len(auth_data) < 37:
        raise HubError("WEBAUTHN_INVALID", "authenticatorData is truncated")
    rp_hash = auth_data[:32]
    expected = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if rp_hash != expected:
        raise HubError("WEBAUTHN_RP_INVALID", status=401)
    flags = auth_data[32]
    if flags & FLAG_UP == 0:
        raise HubError("WEBAUTHN_USER_ABSENT", status=401)
    sign_count = int.from_bytes(auth_data[33:37], "big")
    result = {"sign_count": sign_count, "flags": flags}
    if not require_attested:
        return result
    if flags & FLAG_AT == 0:
        raise HubError("WEBAUTHN_INVALID", "attested credential data is missing")
    if len(auth_data) < 55:
        raise HubError("WEBAUTHN_INVALID", "attested credential data is truncated")
    cred_len = int.from_bytes(auth_data[53:55], "big")
    start = 55
    end = start + cred_len
    if cred_len < 1 or end > len(auth_data):
        raise HubError("WEBAUTHN_INVALID", "credential ID is truncated")
    credential_id = auth_data[start:end]
    cose_bytes = auth_data[end:]
    try:
        cose = cbor_decode(cose_bytes)
    except CborError as exc:
        raise HubError("WEBAUTHN_INVALID", "COSE public key is invalid") from exc
    pem, alg = _cose_to_pem(cose)
    result.update({
        "credential_id": credential_id,
        "public_key_pem": pem,
        "alg": alg,
    })
    return result


def _cose_to_pem(cose: object) -> tuple[str, int]:
    if not isinstance(cose, dict):
        raise HubError("WEBAUTHN_INVALID", "COSE key must be a map")
    kty = cose.get(COSE_KTY)
    alg = cose.get(COSE_ALG)
    if kty == KTY_EC2:
        if alg not in {None, ALG_ES256}:
            raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
        if cose.get(COSE_CRV) != CRV_P256:
            raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
        x = cose.get(COSE_X)
        y = cose.get(COSE_Y)
        if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise HubError("WEBAUTHN_INVALID", "P-256 coordinates are invalid")
        public = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        ).public_key()
        pem = public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return pem, ALG_ES256
    if kty == KTY_RSA:
        if alg not in {None, ALG_RS256}:
            raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
        n = cose.get(COSE_N)
        e = cose.get(COSE_E)
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise HubError("WEBAUTHN_INVALID", "RSA COSE key is invalid")
        public = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
        pem = public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return pem, ALG_RS256
    raise HubError("WEBAUTHN_ALG_UNSUPPORTED")


def _verify_signature(public_pem: str, alg: int, signature: bytes, signed: bytes) -> None:
    public = serialization.load_pem_public_key(public_pem.encode("ascii"))
    try:
        if alg == ALG_ES256:
            if not isinstance(public, ec.EllipticCurvePublicKey):
                raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
            der = signature
            if len(signature) == 64:
                r = int.from_bytes(signature[:32], "big")
                s = int.from_bytes(signature[32:], "big")
                der = encode_dss_signature(r, s)
            else:
                decode_dss_signature(signature)
            public.verify(der, signed, ec.ECDSA(hashes.SHA256()))
            return
        if alg == ALG_RS256:
            if not isinstance(public, rsa.RSAPublicKey):
                raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
            public.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
            return
    except (InvalidSignature, ValueError) as exc:
        raise HubError("WEBAUTHN_SIGNATURE_INVALID", status=401) from exc
    raise HubError("WEBAUTHN_ALG_UNSUPPORTED")
