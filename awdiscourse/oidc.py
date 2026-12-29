"""OpenID Connect configuration builder and idempotent IdP client registration.

Discourse bundles OpenID Connect directly in core (`openid_connect_*` site settings).
This module:
1. Emits the exact Discourse site settings dictionary for any OIDC issuer
   (including AitherIdentity `https://idp.aitherium.com/identity` or a tenant's
   `zeroauthy` instance), keeping secrets out of rendered summaries.
2. Optionally calls an IdP's `/internal/oidc/clients/ensure` endpoint to register
   or reconcile the Discourse OIDC client idempotently with grow-only redirect URIs.
"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any

from .models import OidcConfig


def build_discourse_oidc_settings(
    config: OidcConfig,
    *,
    client_secret: str | None = None,
    groups_claim: str = "roles",
    use_pkce: bool = True,
    claims_json: str = "",
) -> dict[str, Any]:
    """Build Discourse core `openid_connect_*` site settings (verified against Discourse 2026.12)."""
    secret_val = (
        client_secret
        if client_secret is not None
        else (config.client_secret_ref or "<SET_FROM_SECRET_STORE>")
    )
    settings: dict[str, Any] = {
        "openid_connect_enabled": True,
        "openid_connect_discovery_document": config.discovery_url(),
        "openid_connect_client_id": config.client_id,
        "openid_connect_client_secret": secret_val,
        "openid_connect_authorize_scope": " ".join(config.scopes),
        "openid_connect_use_pkce": use_pkce,
        "openid_connect_groups_claim": groups_claim,
        "openid_connect_match_by_email": config.match_by_email,
        "openid_connect_overrides_email": config.overrides_email,
        "openid_connect_allow_association_change": False,
        "openid_connect_rp_initiated_logout": config.rp_initiated_logout,
        "openid_connect_rp_initiated_logout_redirect": (
            f"https://{config.hostname.strip().removeprefix('https://').removeprefix('http://').rstrip('/')}/"
        ),
        "force_https": True,
        "enable_local_logins": config.enable_local_logins,
    }
    if claims_json:
        settings["openid_connect_claims"] = claims_json
    return settings


def ensure_oidc_client(
    identity_base_url: str,
    *,
    internal_secret: str,
    client_id: str,
    client_secret: str,
    redirect_uris: list[str],
    client_name: str = "Aither Discourse Forum",
    scopes: list[str] | None = None,
    token_endpoint_auth_method: str = "client_secret_basic",
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Idempotently register or reconcile a Discourse OIDC client via `/internal/oidc/clients/ensure`.

    Never logs or returns `client_secret` or `internal_secret`.
    """
    base = identity_base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError(f"identity_base_url must be http(s), got {identity_base_url!r}")
    if not internal_secret:
        raise ValueError("internal_secret is required to call /internal/oidc/clients/ensure")
    if not client_id or not client_secret or not redirect_uris:
        raise ValueError("client_id, client_secret, and redirect_uris are required")

    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
        "client_name": client_name,
        "redirect_uris": list(redirect_uris),
        "scopes": list(scopes or ["openid", "profile", "email", "roles"]),
        "token_endpoint_auth_method": token_endpoint_auth_method,
    }
    req = urllib.request.Request(
        f"{base}/internal/oidc/clients/ensure",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Internal-Token": internal_secret,
            "User-Agent": "awdiscourse-oidc/0.1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"status": resp.status}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        raise RuntimeError(
            f"OIDC client ensure failed (HTTP {exc.code}): {body[:300]}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OIDC identity service unreachable: {exc.reason}") from exc
