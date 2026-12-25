"""Typed Stripe Customer Portal session request builder. Does not call Stripe."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from deskpilot.errors import DeskPilotError

PORTAL_SESSION_URL = "https://api.stripe.com/v1/billing_portal/sessions"


def _require_https_return_url(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise DeskPilotError("PORTAL_RETURN_URL_INVALID", status=400)
    parsed = urlsplit(value)
    loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme == "https" and parsed.netloc and not parsed.username and not parsed.password:
        return value
    if parsed.scheme == "http" and loopback and parsed.netloc:
        return value
    raise DeskPilotError("PORTAL_RETURN_URL_INVALID", status=400)


def _require_customer_id(value: object) -> str:
    if not isinstance(value, str) or not value.startswith("cus_") or len(value) < 8:
        raise DeskPilotError("PORTAL_CUSTOMER_INVALID", status=400)
    return value


@dataclass(frozen=True)
class CustomerPortalSessionRequest:
    customer: str
    return_url: str
    configuration: str | None = None

    def form_fields(self) -> dict[str, str]:
        fields = {"customer": self.customer, "return_url": self.return_url}
        if self.configuration:
            fields["configuration"] = self.configuration
        return fields

    def as_dict(self) -> dict:
        return {
            "body": self.form_fields(),
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "method": "POST",
            "url": PORTAL_SESSION_URL,
        }


def build_customer_portal_session_request(
    *,
    customer_id: str,
    return_url: str,
    configuration_id: str | None = None,
) -> CustomerPortalSessionRequest:
    configuration = None
    if configuration_id is not None:
        if not isinstance(configuration_id, str) or not configuration_id.startswith("bpc_"):
            raise DeskPilotError("PORTAL_CONFIGURATION_INVALID", status=400)
        configuration = configuration_id
    return CustomerPortalSessionRequest(
        customer=_require_customer_id(customer_id),
        return_url=_require_https_return_url(return_url),
        configuration=configuration,
    )
