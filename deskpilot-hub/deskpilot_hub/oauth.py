"""OAuth 2.1 authorization server with PKCE S256 and dynamic client registration."""
from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from threading import RLock
from urllib.parse import parse_qs, unquote, urlencode, urlsplit, urlunsplit

from deskpilot_hub.audit import AuditLog
from deskpilot_hub.config import CLIENTS_FILE, REFRESH_FILE, HubConfig
from deskpilot_hub.crypto_util import (
    pkce_s256,
    sha256_hex,
    sign_payload,
    verify_passphrase,
    verify_signed_payload,
    write_private_file,
)
from deskpilot_hub.errors import HubError

ACCESS_TTL_SECONDS = 15 * 60
REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60
CODE_TTL_SECONDS = 60
MAX_PENDING_CODES = 1024
MAX_CLIENTS = 64
MAX_LOGIN_FAILURES = 8
LOGIN_LOCK_SECONDS = 30
CODE_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
FORBIDDEN_SCHEMES = frozenset({"javascript", "data", "file", "vbscript", "about"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
TOKEN_AUTH_METHODS = frozenset({"none", "client_secret_post", "client_secret_basic"})
SUPPORTED_GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
SUPPORTED_RESPONSE_TYPES = frozenset({"code"})


def validate_redirect_uri(
    uri: object,
    *,
    allowed_custom_schemes: frozenset[str] | None = None,
) -> str:
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        raise HubError("INVALID_REDIRECT_URI")
    parsed = urlsplit(uri)
    if parsed.fragment or parsed.username or parsed.password:
        raise HubError("INVALID_REDIRECT_URI")
    scheme = parsed.scheme.lower()
    if not scheme or scheme in FORBIDDEN_SCHEMES:
        raise HubError("INVALID_REDIRECT_URI")
    if scheme == "https":
        if not parsed.hostname:
            raise HubError("INVALID_REDIRECT_URI")
        return uri
    if scheme == "http":
        host = (parsed.hostname or "").lower()
        if host not in LOOPBACK_HOSTS:
            raise HubError("INVALID_REDIRECT_URI")
        return uri
    custom_allow = allowed_custom_schemes or frozenset()
    if scheme not in custom_allow:
        raise HubError("INVALID_REDIRECT_URI")
    if not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
        raise HubError("INVALID_REDIRECT_URI")
    return uri


def _now() -> int:
    return int(time.time())


@dataclass
class AuthCode:
    code_hash: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    scope: str
    expires_at: int
    used: bool = False


class OAuthServer:
    def __init__(self, config: HubConfig, audit: AuditLog):
        self.config = config
        self.audit = audit
        self._lock = RLock()
        self._codes: dict[str, AuthCode] = {}
        self._max_codes = MAX_PENDING_CODES
        self._login_failures = 0
        self._locked_until = 0
        self._clients = self._load_json(CLIENTS_FILE, {"clients": {}})
        self._refresh = self._load_json(REFRESH_FILE, {"tokens": {}})

    def _load_json(self, name: str, default: dict) -> dict:
        path = self.config.path(name)
        if not path.is_file():
            write_private_file(path, json.dumps(default, indent=2) + "\n")
            return default
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default
        return data if isinstance(data, dict) else default

    def _save_json(self, name: str, data: dict) -> None:
        write_private_file(self.config.path(name), json.dumps(data, indent=2, sort_keys=True) + "\n")

    def protected_resource_metadata(self, *, mcp_resource: bool = False) -> dict:
        del mcp_resource
        return {
            "resource": self.config.mcp_resource,
            "authorization_servers": [self.config.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
            "resource_documentation": self.config.issuer + "/healthz",
        }

    def authorization_server_metadata(self) -> dict:
        issuer = self.config.issuer
        return {
            "issuer": issuer,
            "authorization_endpoint": issuer + "/oauth/authorize",
            "token_endpoint": issuer + "/oauth/token",
            "registration_endpoint": issuer + "/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": ["mcp"],
            "authorization_response_iss_parameter_supported": True,
            "revocation_endpoint_auth_methods_supported": ["none"],
        }

    def www_authenticate(self) -> str:
        metadata = self.config.issuer + "/.well-known/oauth-protected-resource/mcp"
        return f'Bearer resource_metadata="{metadata}", scope="mcp"'

    def register_client(self, body: dict) -> dict:
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > 8:
            raise HubError("INVALID_REDIRECT_URI")
        validated = [
            validate_redirect_uri(uri, allowed_custom_schemes=self.config.allowed_custom_redirect_schemes)
            for uri in redirect_uris
        ]
        auth_method = body.get("token_endpoint_auth_method", "none")
        if auth_method not in TOKEN_AUTH_METHODS:
            raise HubError("INVALID_CLIENT_METADATA")
        grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
        response_types = body.get("response_types", ["code"])
        if grant_types in (None, []):
            grant_types = ["authorization_code", "refresh_token"]
        if response_types in (None, []):
            response_types = ["code"]
        if not isinstance(grant_types, list) or not all(isinstance(item, str) for item in grant_types):
            raise HubError("INVALID_CLIENT_METADATA")
        if not isinstance(response_types, list) or not all(isinstance(item, str) for item in response_types):
            raise HubError("INVALID_CLIENT_METADATA")
        if set(grant_types) - SUPPORTED_GRANT_TYPES:
            raise HubError("INVALID_CLIENT_METADATA")
        if set(response_types) - SUPPORTED_RESPONSE_TYPES or "code" not in response_types:
            raise HubError("INVALID_CLIENT_METADATA")
        client_id = secrets.token_urlsafe(24)
        client_secret = secrets.token_urlsafe(32) if auth_method in {"client_secret_post", "client_secret_basic"} else None
        record = {
            "client_id": client_id,
            "client_id_issued_at": _now(),
            "redirect_uris": validated,
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": str(body.get("client_name") or "mcp-client")[:80],
        }
        if client_secret:
            record["client_secret"] = client_secret
        with self._lock:
            clients = self._clients.setdefault("clients", {})
            if len(clients) >= MAX_CLIENTS:
                raise HubError("CLIENT_LIMIT", status=429)
            clients[client_id] = record
            self._save_json(CLIENTS_FILE, self._clients)
        self.audit.write("oauth.client_registered", client_id=client_id, client_name=record["client_name"])
        response = {
            "client_id": client_id,
            "client_id_issued_at": record["client_id_issued_at"],
            "redirect_uris": validated,
            "token_endpoint_auth_method": auth_method,
            "grant_types": record["grant_types"],
            "response_types": record["response_types"],
            "client_name": record["client_name"],
        }
        if client_secret:
            response["client_secret"] = client_secret
            response["client_secret_expires_at"] = 0
        return response

    def _client(self, client_id: object) -> dict:
        if not isinstance(client_id, str):
            raise HubError("INVALID_CLIENT", status=401)
        client = self._clients.get("clients", {}).get(client_id)
        if not isinstance(client, dict):
            raise HubError("INVALID_CLIENT", status=401)
        return client

    def _accepted_resource(self, resource: object) -> str:
        if resource in {None, ""}:
            return self.config.resource
        if resource in {self.config.resource, self.config.mcp_resource}:
            return str(resource)
        raise HubError("INVALID_RESOURCE")

    def authorize_form(self, query: dict[str, list[str]]) -> dict:
        params = {key: values[0] for key, values in query.items() if values}
        if params.get("response_type") != "code":
            raise HubError("UNSUPPORTED_RESPONSE_TYPE")
        client = self._client(params.get("client_id"))
        redirect_uri = validate_redirect_uri(
            params.get("redirect_uri"),
            allowed_custom_schemes=self.config.allowed_custom_redirect_schemes,
        )
        if redirect_uri not in client["redirect_uris"]:
            raise HubError("INVALID_REDIRECT_URI")
        if params.get("code_challenge_method") != "S256":
            raise HubError("PKCE_S256_REQUIRED")
        challenge = params.get("code_challenge", "")
        if not isinstance(challenge, str) or not re.fullmatch(r"^[A-Za-z0-9_-]{43,128}$", challenge):
            raise HubError("PKCE_S256_REQUIRED")
        resource = self._accepted_resource(params.get("resource"))
        scope = params.get("scope") or "mcp"
        if scope != "mcp":
            raise HubError("INVALID_SCOPE")
        return {
            "client_id": client["client_id"],
            "client_name": client.get("client_name", "mcp-client"),
            "redirect_uri": redirect_uri,
            "state": params.get("state", ""),
            "code_challenge": challenge,
            "resource": resource,
            "scope": scope,
        }

    def _check_login_lock(self) -> None:
        if _now() < self._locked_until:
            raise HubError("OWNER_LOGIN_LOCKED", status=429)

    def complete_authorization(self, form: dict[str, str], *, session_ok: bool = False) -> str:
        self._check_login_lock()
        request = self.authorize_form({
            key: [value] for key, value in form.items()
            if key not in {"passphrase", "remember", "approve", "username", "session_mode"}
        })
        passphrase = form.get("passphrase", "")
        approved = session_ok and form.get("approve") == "1"
        owner = json.loads(self.config.path("owner.json").read_text(encoding="utf-8"))
        if not approved and not verify_passphrase(passphrase, owner):
            with self._lock:
                self._login_failures += 1
                if self._login_failures >= MAX_LOGIN_FAILURES:
                    self._locked_until = _now() + LOGIN_LOCK_SECONDS
                    self._login_failures = 0
            self.audit.write("oauth.owner_login_failed")
            raise HubError("OWNER_AUTH_FAILED", status=401)
        with self._lock:
            self._login_failures = 0
        code = secrets.token_urlsafe(32)
        record = AuthCode(
            code_hash=sha256_hex(code),
            client_id=request["client_id"],
            redirect_uri=request["redirect_uri"],
            code_challenge=request["code_challenge"],
            resource=request["resource"],
            scope=request["scope"],
            expires_at=_now() + CODE_TTL_SECONDS,
        )
        with self._lock:
            self._prune_codes()
            self._codes[record.code_hash] = record
        self.audit.write("oauth.authorization_granted", client_id=request["client_id"])
        query = {"code": code, "iss": self.config.issuer}
        if request["state"]:
            query["state"] = request["state"]
        parsed = urlsplit(request["redirect_uri"])
        existing = parsed.query
        encoded = urlencode(query)
        new_query = f"{existing}&{encoded}" if existing else encoded
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))

    def _prune_codes(self) -> None:
        """Drop used/expired authorization codes and bound the in-memory store.

        Caller holds the lock. When still at capacity after pruning, the
        oldest codes (earliest expiry) are evicted first.
        """
        now = _now()
        for key in [k for k, rec in self._codes.items() if rec.used or rec.expires_at < now]:
            self._codes.pop(key, None)
        overflow = len(self._codes) - self._max_codes + 1
        if overflow > 0:
            oldest = sorted(self._codes.items(), key=lambda item: item[1].expires_at)[:overflow]
            for key, _ in oldest:
                self._codes.pop(key, None)

    def _issue_tokens(self, *, client_id: str, resource: str, scope: str) -> dict:
        now = _now()
        access = sign_payload({
            "typ": "access",
            "iss": self.config.issuer,
            "aud": resource,
            "sub": "owner",
            "cid": client_id,
            "scope": scope,
            "iat": now,
            "exp": now + ACCESS_TTL_SECONDS,
            "jti": secrets.token_hex(16),
        }, self.config.signing_key)
        refresh = secrets.token_urlsafe(32)
        refresh_hash = sha256_hex(refresh)
        with self._lock:
            self._refresh = self._load_json(REFRESH_FILE, {"tokens": {}})
            tokens = self._refresh.setdefault("tokens", {})
            tokens[refresh_hash] = {
                "client_id": client_id,
                "resource": resource,
                "scope": scope,
                "exp": now + REFRESH_TTL_SECONDS,
            }
            self._save_json(REFRESH_FILE, self._refresh)
        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECONDS,
            "refresh_token": refresh,
            "scope": scope,
        }

    def _authenticate_client(self, form: dict[str, str], authorization: str | None = None) -> dict:
        basic = parse_basic_authorization(authorization)
        client_id = basic[0] if basic else form.get("client_id")
        client = self._client(client_id)
        method = client.get("token_endpoint_auth_method", "none")
        expected = str(client.get("client_secret") or "")
        if method == "client_secret_basic":
            if basic is None:
                raise HubError("INVALID_CLIENT", status=401)
            presented = basic[1]
            if not expected or not hmac.compare_digest(presented, expected):
                raise HubError("INVALID_CLIENT", status=401)
            form_client_id = form.get("client_id")
            if form_client_id and form_client_id != client["client_id"]:
                raise HubError("INVALID_CLIENT", status=401)
        elif method == "client_secret_post":
            secret = form.get("client_secret", "")
            if not secret or not expected or not hmac.compare_digest(secret, expected):
                raise HubError("INVALID_CLIENT", status=401)
        elif method != "none":
            raise HubError("INVALID_CLIENT", status=401)
        return client

    def token(self, form: dict[str, str], *, authorization: str | None = None) -> dict:
        grant_type = form.get("grant_type")
        client = self._authenticate_client(form, authorization=authorization)
        if grant_type == "authorization_code":
            return self._token_from_code(client, form)
        if grant_type == "refresh_token":
            return self._token_from_refresh(client, form)
        raise HubError("UNSUPPORTED_GRANT_TYPE")

    def _token_from_code(self, client: dict, form: dict[str, str]) -> dict:
        code = form.get("code", "")
        verifier = form.get("code_verifier", "")
        redirect_uri = form.get("redirect_uri", "")
        if not CODE_VERIFIER.fullmatch(verifier or ""):
            raise HubError("INVALID_CODE_VERIFIER")
        record = None
        with self._lock:
            record = self._codes.get(sha256_hex(code))
            if record is None or record.used or record.expires_at < _now():
                raise HubError("INVALID_GRANT", status=400)
            if record.client_id != client["client_id"] or record.redirect_uri != redirect_uri:
                raise HubError("INVALID_GRANT", status=400)
            if pkce_s256(verifier) != record.code_challenge:
                raise HubError("INVALID_CODE_VERIFIER")
            requested = form.get("resource")
            if requested not in {None, ""}:
                accepted = self._accepted_resource(requested)
                allowed = {self.config.resource, self.config.mcp_resource, record.resource}
                if accepted not in allowed:
                    raise HubError("INVALID_RESOURCE")
            record.used = True
        self.audit.write("oauth.token_issued", client_id=client["client_id"], grant="authorization_code")
        return self._issue_tokens(client_id=client["client_id"], resource=record.resource, scope=record.scope)

    def _token_from_refresh(self, client: dict, form: dict[str, str]) -> dict:
        refresh = form.get("refresh_token", "")
        refresh_hash = sha256_hex(refresh)
        with self._lock:
            self._refresh = self._load_json(REFRESH_FILE, {"tokens": {}})
            tokens = self._refresh.setdefault("tokens", {})
            record = tokens.get(refresh_hash)
            if not isinstance(record, dict) or record.get("client_id") != client["client_id"]:
                raise HubError("INVALID_GRANT", status=400)
            if int(record.get("exp", 0)) < _now():
                tokens.pop(refresh_hash, None)
                self._save_json(REFRESH_FILE, self._refresh)
                raise HubError("INVALID_GRANT", status=400)
            tokens.pop(refresh_hash, None)
            self._save_json(REFRESH_FILE, self._refresh)
        self.audit.write("oauth.token_refreshed", client_id=client["client_id"])
        return self._issue_tokens(
            client_id=client["client_id"],
            resource=str(record.get("resource") or self.config.resource),
            scope=str(record.get("scope") or "mcp"),
        )

    def revoke_all_grants(self) -> None:
        with self._lock:
            self._refresh = {"tokens": {}}
            self._codes.clear()
            self._save_json(REFRESH_FILE, self._refresh)

    def verify_access_token(self, token: str) -> dict:
        payload = verify_signed_payload(token, self.config.signing_key)
        if payload is None:
            raise HubError("INVALID_TOKEN", status=401)
        if payload.get("typ") != "access" or payload.get("iss") != self.config.issuer:
            raise HubError("INVALID_TOKEN", status=401)
        if payload.get("aud") not in {self.config.resource, self.config.mcp_resource}:
            raise HubError("INVALID_TOKEN", status=401)
        if int(payload.get("exp", 0)) < _now():
            raise HubError("INVALID_TOKEN", status=401)
        if payload.get("scope") != "mcp":
            raise HubError("INVALID_TOKEN", status=401)
        client_id = payload.get("cid")
        if not isinstance(client_id, str) or client_id not in self._clients.get("clients", {}):
            raise HubError("INVALID_TOKEN", status=401)
        return payload

    def list_clients_public(self) -> list[dict]:
        with self._lock:
            self._clients = self._load_json(CLIENTS_FILE, {"clients": {}})
            self._refresh = self._load_json(REFRESH_FILE, {"tokens": {}})
            refresh_counts: dict[str, int] = {}
            for record in self._refresh.get("tokens", {}).values():
                if isinstance(record, dict) and isinstance(record.get("client_id"), str):
                    refresh_counts[record["client_id"]] = refresh_counts.get(record["client_id"], 0) + 1
            rows = []
            for client_id, client in self._clients.get("clients", {}).items():
                if not isinstance(client, dict):
                    continue
                hosts = []
                for uri in client.get("redirect_uris") or []:
                    if isinstance(uri, str):
                        host = urlsplit(uri).hostname or uri
                        if host not in hosts:
                            hosts.append(host)
                rows.append({
                    "client_id": client_id,
                    "client_name": str(client.get("client_name") or "mcp-client"),
                    "redirect_hosts": hosts,
                    "created_at": int(client.get("client_id_issued_at") or 0),
                    "refresh_token_count": refresh_counts.get(client_id, 0),
                })
            rows.sort(key=lambda item: item["created_at"], reverse=True)
            return rows

    def revoke_client(self, client_id: str) -> None:
        if not isinstance(client_id, str) or not client_id:
            raise HubError("INVALID_CLIENT", status=404)
        with self._lock:
            self._clients = self._load_json(CLIENTS_FILE, {"clients": {}})
            clients = self._clients.setdefault("clients", {})
            if client_id not in clients:
                raise HubError("INVALID_CLIENT", status=404)
            clients.pop(client_id, None)
            self._save_json(CLIENTS_FILE, self._clients)
            self._refresh = self._load_json(REFRESH_FILE, {"tokens": {}})
            tokens = self._refresh.setdefault("tokens", {})
            remaining = {
                key: record
                for key, record in tokens.items()
                if not (isinstance(record, dict) and record.get("client_id") == client_id)
            }
            self._refresh["tokens"] = remaining
            self._save_json(REFRESH_FILE, self._refresh)
            stale_codes = [key for key, record in self._codes.items() if record.client_id == client_id]
            for key in stale_codes:
                self._codes.pop(key, None)
        self.audit.write("oauth.client_revoked", client_id=client_id)

    @staticmethod
    def parse_form(raw: bytes) -> dict[str, str]:
        parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items() if values}


def parse_basic_authorization(header: str | None) -> tuple[str, str] | None:
    if not header:
        return None
    scheme, _, remainder = header.partition(" ")
    if scheme.lower() != "basic" or not remainder.strip():
        return None
    try:
        decoded = base64.b64decode(remainder.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise HubError("INVALID_CLIENT", status=401) from exc
    if ":" not in decoded:
        raise HubError("INVALID_CLIENT", status=401)
    raw_id, raw_secret = decoded.split(":", 1)
    return unquote(raw_id), unquote(raw_secret)
