"""Pluggable OAuth 2.0 / OIDC identity adapters for DeskPilot cloud deployments."""

from deskpilot.identity_providers.adapter import AuthenticatedIdentity, IdentityAdapter
from deskpilot.identity_providers.config import IdentityProviderConfig, IdentityRuntimeConfig, load_identity_config
from deskpilot.identity_providers.jwks import fetch_jwks, verify_id_token
from deskpilot.identity_providers.pkce import generate_code_verifier, pkce_s256
from deskpilot.identity_providers.redirect import validate_redirect_uri

__all__ = [
    "AuthenticatedIdentity",
    "IdentityAdapter",
    "IdentityProviderConfig",
    "IdentityRuntimeConfig",
    "fetch_jwks",
    "generate_code_verifier",
    "load_identity_config",
    "pkce_s256",
    "validate_redirect_uri",
    "verify_id_token",
]
