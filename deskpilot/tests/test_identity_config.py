from __future__ import annotations

import pytest

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.identity_providers.redirect import validate_redirect_uri
from conftest import IDENTITY_ENV, generic_oidc_config, github_config, google_config


def test_google_github_and_generic_configs_load():
    google = load_identity_config(google_config(), env=IDENTITY_ENV)
    github = load_identity_config(github_config(), env=IDENTITY_ENV)
    generic = load_identity_config(generic_oidc_config(), env=IDENTITY_ENV)
    assert google.providers["google"].kind == "google_oidc"
    assert github.providers["github"].kind == "github_oauth"
    assert generic.providers["sso"].discovery_url.endswith("/.well-known/openid-configuration")
    assert "google-client-secret" not in str(google.providers["google"].redirect_uris)


def test_missing_secret_and_allowlist_fail_closed():
    with pytest.raises(DeskPilotError) as missing:
        load_identity_config(google_config(), env={})
    assert missing.value.code == "IDENTITY_SECRET_MISSING"

    broken = google_config(allowed_domains=[], allowed_emails=[])
    with pytest.raises(DeskPilotError) as allow:
        load_identity_config(broken, env=IDENTITY_ENV)
    assert allow.value.code == "IDENTITY_ALLOWLIST_REQUIRED"


def test_unsupported_kind_and_duplicate_ids():
    payload = google_config()
    payload["identity_providers"][0]["kind"] = "saml"
    with pytest.raises(DeskPilotError) as kind:
        load_identity_config(payload, env=IDENTITY_ENV)
    assert kind.value.code == "IDENTITY_PROVIDER_KIND_UNSUPPORTED"

    dup = google_config()
    dup["identity_providers"].append(dict(dup["identity_providers"][0]))
    with pytest.raises(DeskPilotError) as duplicate:
        load_identity_config(dup, env=IDENTITY_ENV)
    assert duplicate.value.code == "IDENTITY_PROVIDER_DUPLICATE"


def test_redirect_allowlist_is_exact_and_rejects_unsafe_uris():
    allowed = frozenset({"https://deskpilot.example.test/auth/callback/google"})
    assert validate_redirect_uri("https://deskpilot.example.test/auth/callback/google", allowed)
    with pytest.raises(DeskPilotError) as mismatch:
        validate_redirect_uri("https://evil.example.test/callback", allowed)
    assert mismatch.value.code == "REDIRECT_URI_NOT_ALLOWED"
    with pytest.raises(DeskPilotError):
        validate_redirect_uri("http://deskpilot.example.test/auth/callback/google", allowed)
    with pytest.raises(DeskPilotError):
        validate_redirect_uri("javascript:alert(1)", allowed)
    with pytest.raises(DeskPilotError):
        validate_redirect_uri("https://user:pass@deskpilot.example.test/callback", allowed)
