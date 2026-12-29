"""awdiscourse — Aither World Discourse.

Standalone, zero-dependency client, CLI, MCP server, HMAC-verified webhook receiver,
fail-closed write gate, OpenID Connect configurator, and Podman Quadlet generator
for driving any Discourse forum safely from an agent.
"""
from __future__ import annotations

from .client import DiscourseClient, DiscourseError, DiscourseRateLimitError
from .gate import WriteGate, WriteGateDenied, WriteGateVerdict
from .models import (
    Category,
    ChatChannel,
    ChatMessage,
    DraftReply,
    OidcConfig,
    Post,
    SearchHit,
    SiteInfo,
    Topic,
    WebhookEvent,
)
from .oidc import build_discourse_oidc_settings, ensure_oidc_client
from .quadlet import QuadletBundle, render_quadlets
from .safeguards import (
    DEFAULT_ALLOW_HOSTS,
    DEFAULT_DENY_HOSTS,
    compile_annual_report,
    revoke_zeroauthy_user,
    verify_egress_lock,
    verify_oidc_revocation,
    verify_seal_evidence,
)
from .signx import (
    SIGNX_ROLES_CLAIM,
    SignXEvent,
    SignXSignatureError,
    SignXWebhookServer,
    build_signx_decision_card,
    build_signx_oidc_settings,
    compute_signx_signature,
    draft_signx_thread_note,
    log_signx_event_to_discourse,
    parse_signx_event,
    render_signx_anb_receipt,
    verify_signx_signature,
)
from .webhooks import (
    FluxForwarder,
    WebhookServer,
    WebhookSignatureError,
    parse_event,
    verify_signature,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Category",
    "ChatChannel",
    "ChatMessage",
    "DEFAULT_ALLOW_HOSTS",
    "DEFAULT_DENY_HOSTS",
    "DiscourseClient",
    "DiscourseError",
    "DiscourseRateLimitError",
    "DraftReply",
    "FluxForwarder",
    "OidcConfig",
    "Post",
    "QuadletBundle",
    "SIGNX_ROLES_CLAIM",
    "SearchHit",
    "SignXEvent",
    "SignXSignatureError",
    "SignXWebhookServer",
    "SiteInfo",
    "Topic",
    "WebhookEvent",
    "WebhookServer",
    "WebhookSignatureError",
    "WriteGate",
    "WriteGateDenied",
    "WriteGateVerdict",
    "build_discourse_oidc_settings",
    "build_signx_decision_card",
    "build_signx_oidc_settings",
    "compile_annual_report",
    "compute_signx_signature",
    "draft_signx_thread_note",
    "ensure_oidc_client",
    "log_signx_event_to_discourse",
    "parse_event",
    "parse_signx_event",
    "render_quadlets",
    "render_signx_anb_receipt",
    "revoke_zeroauthy_user",
    "verify_egress_lock",
    "verify_oidc_revocation",
    "verify_seal_evidence",
    "verify_signature",
    "verify_signx_signature",
]
