"""sign-x-line HMAC-SHA256 webhook receiver, OIDC config, Decision Card, and .anb receipts.

Zero-dependency stdlib-only integration hook for self-hosted e-signature events
(``sign-x-line``) inside firm-controlled AitherOS accounting workflows.
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import sys
import tempfile
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .client import DiscourseClient
from .gate import WriteGateDenied
from .models import DraftReply

DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_RECEIVED_HISTORY = 256
SIGNX_ROLES_CLAIM = "https://doikayt.org/claims/roles"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DEDUPE_SAFE_RE = re.compile(r"[^A-Za-z0-9:._@+-]+")
_SUBJECT_SAFE_RE = re.compile(r"[^A-Za-z0-9._/@:-]+")


class SignXSignatureError(PermissionError):
    """Raised when a sign-x-line webhook fails HMAC-SHA256 verification."""


@dataclass(frozen=True)
class SignXEvent:
    event_id: str
    event_type: str
    document_id: str
    document_title: str
    signer_email: str
    signer_name: str = ""
    client_ref: str = ""
    discourse_topic_id: int | None = None
    signed_at: str = ""
    sha256_digest: str = ""
    verified: bool = False
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_signx_signature(body: bytes, secret: str) -> str:
    """Compute ``sha256=<lowercase hex>`` HMAC-SHA256 signature over ``body``."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signx_signature(body: bytes, signature_header: str, secret: str) -> bool:
    """Constant-time check against ``X-SignX-Signature`` / ``X-Webhook-Signature``."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()
    if not sig.lower().startswith("sha256="):
        return False
    expected = compute_signx_signature(body, secret)
    return hmac.compare_digest(sig.lower(), expected.lower())


def _header(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return str(v)
    return ""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_signx_event(
    headers: Mapping[str, str],
    body: bytes,
    *,
    secret: str | None = None,
) -> SignXEvent:
    """Verify (when ``secret`` is provided) and normalize a ``sign-x-line`` webhook."""
    verified = False
    if secret is not None:
        if not secret.strip():
            raise SignXSignatureError("Webhook secret must not be empty.")
        sig = _header(headers, "X-SignX-Signature") or _header(headers, "X-Webhook-Signature")
        if not verify_signx_signature(body, sig, secret):
            raise SignXSignatureError(
                "Invalid or missing X-SignX-Signature / X-Webhook-Signature header."
            )
        verified = True

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"sign-x-line body is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("sign-x-line JSON payload must be an object.")

    doc = payload.get("document") if isinstance(payload.get("document"), dict) else {}
    env = payload.get("envelope") if isinstance(payload.get("envelope"), dict) else {}
    signer = payload.get("signer") if isinstance(payload.get("signer"), dict) else {}

    event_type = str(
        payload.get("event_type")
        or payload.get("event")
        or _header(headers, "X-SignX-Event")
        or ""
    ).strip()
    if not event_type:
        raise ValueError("sign-x-line payload missing required 'event_type'.")

    document_id = str(
        payload.get("document_id")
        or doc.get("id")
        or env.get("id")
        or ""
    ).strip()
    if not document_id:
        raise ValueError("sign-x-line payload missing required 'document_id'.")

    event_id = str(
        payload.get("event_id")
        or payload.get("id")
        or _header(headers, "X-SignX-Event-Id")
        or ""
    ).strip()
    if not event_id:
        digest = hashlib.sha256(body).hexdigest()[:12]
        event_id = f"signx-{digest}"

    document_title = str(
        payload.get("document_title")
        or doc.get("title")
        or env.get("title")
        or ""
    ).strip()
    signer_email = str(
        payload.get("signer_email")
        or signer.get("email")
        or ""
    ).strip()
    signer_name = str(
        payload.get("signer_name")
        or signer.get("name")
        or ""
    ).strip()
    client_ref = str(
        payload.get("client_ref")
        or env.get("client_ref")
        or ""
    ).strip()

    raw_tid = payload.get("discourse_topic_id")
    if raw_tid is None:
        raw_tid = env.get("discourse_topic_id")
    topic_id: int | None = None
    if raw_tid is not None and str(raw_tid).strip() != "":
        try:
            topic_id = int(raw_tid)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid discourse_topic_id: {raw_tid!r}") from exc

    signed_at = str(payload.get("signed_at") or env.get("signed_at") or "").strip()
    sha256_digest = str(
        payload.get("sha256_digest")
        or doc.get("sha256_digest")
        or payload.get("sha256")
        or ""
    ).strip()

    return SignXEvent(
        event_id=event_id,
        event_type=event_type,
        document_id=document_id,
        document_title=document_title,
        signer_email=signer_email,
        signer_name=signer_name,
        client_ref=client_ref,
        discourse_topic_id=topic_id,
        signed_at=signed_at,
        sha256_digest=sha256_digest,
        verified=verified,
        payload=payload,
    )


def build_signx_oidc_settings(
    *,
    hostname: str,
    issuer: str,
    client_id: str = "sign-x-line",
    client_secret_ref: str = "<SET_FROM_SECRET_STORE>",
) -> dict[str, Any]:
    """Build OIDC RP settings for ``sign-x-line`` with ZeroAuthy roles claim."""
    host = hostname.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    if not host:
        raise ValueError("hostname must not be empty")
    iss = issuer.strip().rstrip("/")
    if not iss.startswith(("http://", "https://")):
        raise ValueError(f"issuer must be http(s), got {issuer!r}")
    cid = client_id.strip()
    if not cid:
        raise ValueError("client_id must not be empty")

    return {
        "issuer": iss,
        "discovery_url": f"{iss}/.well-known/openid-configuration",
        "client_id": cid,
        "client_secret": client_secret_ref,
        "redirect_uri": f"https://{host}/auth/oidc/callback",
        "post_logout_redirect_uri": f"https://{host}/",
        "scopes": ["openid", "profile", "email"],
        "roles_claim": SIGNX_ROLES_CLAIM,
        "use_pkce": True,
        "rp_initiated_logout": True,
    }


def build_signx_decision_card(
    event: SignXEvent,
    *,
    state_dir: str = "",
) -> dict[str, Any]:
    """Build an ``awdesk`` Decision Card dict compatible with ``DecisionCard.from_dict()``."""
    seed = f"{event.event_id}:{event.document_id}:{event.event_type}"
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    card_id = "d-" + "".join(_ID_ALPHABET[b % len(_ID_ALPHABET)] for b in digest[:8])

    title_label = event.document_title or event.document_id
    ev_lower = event.event_type.lower()
    is_alert = any(tok in ev_lower for tok in ("declined", "voided", "expired", "failed"))
    is_signed = "signed" in ev_lower or "completed" in ev_lower
    urgency = "high" if is_alert else "normal"

    signer_disp = event.signer_name or event.signer_email or "unknown signer"
    if event.signer_name and event.signer_email:
        signer_disp = f"{event.signer_name} <{event.signer_email}>"

    facts = [
        f"Event: {event.event_type} (id={event.event_id})",
        f"Document: {event.document_id}"
        + (f" — {event.document_title}" if event.document_title else ""),
        f"Signer: {signer_disp}",
        f"Signature verified: {'yes' if event.verified else 'no'}",
        "Cloud egress: 0 bytes (local-first)",
    ]
    if event.client_ref:
        facts.append(f"Client Ref: {event.client_ref}")
    if event.sha256_digest:
        facts.append(f"Document SHA-256: {event.sha256_digest}")
    if event.discourse_topic_id is not None:
        facts.append(f"Discourse Topic: #{event.discourse_topic_id}")

    dedupe_raw = f"signx:{event.document_id}:{event.event_type}:{event.event_id}"
    dedupe_key = _DEDUPE_SAFE_RE.sub("-", dedupe_raw)[:160]
    subject_doc = _SUBJECT_SAFE_RE.sub("-", event.document_id) or "unknown"
    subject = f"signx:{subject_doc}"[:160]

    return {
        "id": card_id,
        "title": f"Sign-X-Line {event.event_type}: {title_label}",
        "summary": (
            f"Document {event.document_id} received {event.event_type} from {signer_disp}."
        ),
        "detail": (
            f"Event ID: {event.event_id}\n"
            f"Event Type: {event.event_type}\n"
            f"Document ID: {event.document_id}\n"
            f"Document Title: {event.document_title or 'N/A'}\n"
            f"Signer: {signer_disp}\n"
            f"Client Ref: {event.client_ref or 'N/A'}\n"
            f"Signed At: {event.signed_at or 'N/A'}\n"
            f"Document SHA-256: {event.sha256_digest or 'N/A'}"
        ),
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "approve_archive_engagement",
                "label": "Approve and archive signed engagement",
                "consequence": (
                    "Records signed engagement in firm archive and seals .anb receipt."
                ),
                "recommended": is_signed and event.verified,
            },
            {
                "key": "hold_compliance_review",
                "label": "Hold for compliance review",
                "consequence": (
                    "Pauses archival until firm partner reviews signer identity and digest."
                ),
                "recommended": not is_alert and not (is_signed and event.verified),
            },
            {
                "key": "void_and_reissue",
                "label": "Void and reissue envelope",
                "consequence": (
                    "Marks envelope voided and prepares a fresh signing request."
                ),
                "recommended": is_alert,
            },
        ],
        "default_key": "hold_compliance_review",
        "facts": facts,
        "notes": [],
        "source": {
            "session_id": f"signx:{event.document_id}",
            "agent": "awdiscourse-signx",
            "cwd": state_dir,
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "steer_channel": "",
        },
        "created_at": time.time(),
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": dedupe_key,
        "subject": subject,
    }


def _yaml_str(value: Any) -> str:
    return json.dumps("" if value is None else str(value), ensure_ascii=False)


def render_signx_anb_receipt(
    event: SignXEvent,
    *,
    decision_card: dict[str, Any] | None = None,
    discourse_post: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Render a deterministic SHA-256 sealed ``.anb`` receipt (0 cloud egress)."""
    card_id = str((decision_card or {}).get("id") or "")
    card_status = str((decision_card or {}).get("status") or "pending")
    post_meta = discourse_post or {}
    post_id = ""
    if isinstance(post_meta.get("post"), dict):
        post_id = str(post_meta["post"].get("id") or "")
    elif post_meta.get("id") is not None:
        post_id = str(post_meta.get("id") or "")

    canonical_obj = {
        "schema": "awdiscourse.signx.receipt.v1",
        "event_id": event.event_id,
        "event_type": event.event_type,
        "document_id": event.document_id,
        "document_title": event.document_title,
        "signer_email": event.signer_email,
        "signer_name": event.signer_name,
        "client_ref": event.client_ref,
        "discourse_topic_id": event.discourse_topic_id,
        "signed_at": event.signed_at,
        "sha256_digest": event.sha256_digest,
        "verified": event.verified,
        "decision_card_id": card_id,
        "decision_status": card_status,
        "discourse_post_id": post_id,
        "local_only": True,
        "cloud_egress_bytes": 0,
    }
    sha256_hex = hashlib.sha256(
        json.dumps(canonical_obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    topic_val = str(event.discourse_topic_id) if event.discourse_topic_id is not None else "null"
    anb_text = (
        "apiVersion: aitheros.ai/v1\n"
        "kind: AgentNotebook\n\n"
        "metadata:\n"
        f"  name: {_yaml_str(f'Sign-X-Line Receipt — {event.document_id}')}\n"
        f"  description: {_yaml_str(f'{event.event_type} audit receipt for {event.document_id}')}\n"
        '  tags: ["sign-x-line", "smb", "accounting", "receipt", "local-first"]\n'
        '  template_id: "receipt_signx_webhook"\n'
        '  created_by: "awdiscourse-signx"\n'
        f"  receipt_sha256: {_yaml_str(sha256_hex)}\n"
        "  local_only: true\n"
        "  cloud_egress_bytes: 0\n\n"
        "spec:\n"
        '  execution_mode: "sequential"\n'
        "  cost_budget:\n"
        "    max_usd: 0.00\n"
        "  variables:\n"
        f"    event_id: {_yaml_str(event.event_id)}\n"
        f"    event_type: {_yaml_str(event.event_type)}\n"
        f"    document_id: {_yaml_str(event.document_id)}\n"
        f"    signer_email: {_yaml_str(event.signer_email)}\n"
        f"    client_ref: {_yaml_str(event.client_ref)}\n"
        f"    decision_card_id: {_yaml_str(card_id)}\n"
        f"    discourse_topic_id: {topic_val}\n"
        f"    discourse_post_id: {_yaml_str(post_id)}\n\n"
        "cells:\n"
        '  - id: "cell_signx_event"\n'
        '    type: "webhook_event"\n'
        '    name: "Verified Sign-X-Line Webhook"\n'
        "    position: 0\n"
        "    recorded_output:\n"
        f"      event_id: {_yaml_str(event.event_id)}\n"
        f"      event_type: {_yaml_str(event.event_type)}\n"
        f"      document_id: {_yaml_str(event.document_id)}\n"
        f"      document_title: {_yaml_str(event.document_title)}\n"
        f"      signer_email: {_yaml_str(event.signer_email)}\n"
        f"      signed_at: {_yaml_str(event.signed_at)}\n"
        f"      sha256_digest: {_yaml_str(event.sha256_digest)}\n"
        f"      verified: {'true' if event.verified else 'false'}\n"
        f"      receipt_sha256: {_yaml_str(sha256_hex)}\n"
        "      cloud_egress_bytes: 0\n"
    )
    return anb_text, sha256_hex


def _format_signx_note_markdown(event: SignXEvent, *, receipt_sha256: str = "") -> str:
    signer = event.signer_name or event.signer_email or "unknown"
    if event.signer_name and event.signer_email:
        signer = f"{event.signer_name} ({event.signer_email})"
    lines = [
        f"**Sign-X-Line Event:** `{event.event_type}`",
        f"- **Document:** `{event.document_id}`"
        + (f" ({event.document_title})" if event.document_title else ""),
        f"- **Signer:** {signer}",
        f"- **Event ID:** `{event.event_id}`",
        f"- **Signature Verified:** `{'true' if event.verified else 'false'}`",
    ]
    if event.client_ref:
        lines.append(f"- **Client Ref:** `{event.client_ref}`")
    if event.signed_at:
        lines.append(f"- **Signed At:** `{event.signed_at}`")
    if event.sha256_digest:
        lines.append(f"- **Document SHA-256:** `{event.sha256_digest}`")
    if receipt_sha256:
        lines.append(f"- **Receipt SHA-256:** `{receipt_sha256}`")
    return "\n".join(lines)


def draft_signx_thread_note(
    client: DiscourseClient,
    event: SignXEvent,
    *,
    receipt_sha256: str = "",
) -> DraftReply:
    """Compose a non-mutating ``DraftReply`` for a ``sign-x-line`` event."""
    if event.discourse_topic_id is None:
        raise ValueError("event.discourse_topic_id is required to draft a Discourse thread note.")
    body = _format_signx_note_markdown(event, receipt_sha256=receipt_sha256)
    return client.draft_reply(event.discourse_topic_id, body)


def log_signx_event_to_discourse(
    client: DiscourseClient,
    event: SignXEvent,
    *,
    approval_id: str = "",
    receipt_sha256: str = "",
) -> dict[str, Any]:
    """Log a ``sign-x-line`` event to Discourse, fail-closed behind ``WriteGate``."""
    if event.discourse_topic_id is None:
        raise ValueError("event.discourse_topic_id is required to log a Discourse thread note.")
    raw = _format_signx_note_markdown(event, receipt_sha256=receipt_sha256)
    return client.create_post(
        event.discourse_topic_id,
        raw,
        approval_id=approval_id,
    )


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError as exc:
            sys.stderr.write(f"awdiscourse-signx: cleanup failed for {tmp_name}: {exc}\n")
        raise


class SignXWebhookServer:
    """Threaded stdlib HTTP server receiving HMAC-verified ``sign-x-line`` webhooks."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8379,
        *,
        secret: str,
        on_event: Callable[[SignXEvent], Any] | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        receipt_dir: str | Path | None = None,
        discourse_client: DiscourseClient | None = None,
        discourse_approval_id: str = "",
        max_received_history: int = DEFAULT_MAX_RECEIVED_HISTORY,
    ) -> None:
        if not secret or len(secret.strip()) < 12:
            raise ValueError(
                "SignX webhook secret must be at least 12 characters "
                "(refusing unsigned webhook listener)."
            )
        hist_len = int(max_received_history)
        if hist_len < 0:
            raise ValueError("max_received_history must be >= 0")
        self.host = host
        self.port = int(port)
        self.secret = secret
        self.on_event = on_event
        self.max_body_bytes = int(max_body_bytes)
        self.receipt_dir = Path(receipt_dir) if receipt_dir else None
        self.discourse_client = discourse_client
        self.discourse_approval_id = discourse_approval_id
        self.max_received_history = hist_len
        self.received: deque[SignXEvent] = deque(maxlen=hist_len)
        self._httpd = self._build_server()

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self._httpd.server_address
        return (str(addr[0]), int(addr[1]))

    def _write_receipt(self, event: SignXEvent, anb_text: str) -> str:
        if self.receipt_dir is None:
            return ""
        safe_id = _SAFE_FILENAME_RE.sub("-", f"{event.document_id}-{event.event_id}").strip("-")
        if not safe_id:
            safe_id = "signx-receipt"
        target = self.receipt_dir / f"{safe_id[:120]}.anb"
        _atomic_write_text(target, anb_text)
        return str(target)

    def _build_server(self) -> http.server.ThreadingHTTPServer:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _reply(self, status: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.rstrip("/") == "/health":
                    self._reply(200, {"status": "ok", "service": "awdiscourse-signx"})
                else:
                    self._reply(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path.rstrip("/") != "/webhook/sign-x-line":
                    self._reply(404, {"error": "not_found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._reply(400, {"error": "invalid_content_length"})
                    return
                if length <= 0:
                    self._reply(400, {"error": "empty_body"})
                    return
                if length > parent.max_body_bytes:
                    self._reply(413, {"error": "payload_too_large"})
                    return
                body = self.rfile.read(length)
                hdrs = {k: v for k, v in self.headers.items()}
                try:
                    event = parse_signx_event(hdrs, body, secret=parent.secret)
                except SignXSignatureError as exc:
                    self._reply(403, {"error": "signature_invalid", "detail": str(exc)})
                    return
                except ValueError as exc:
                    self._reply(400, {"error": "invalid_payload", "detail": str(exc)})
                    return

                parent.received.append(event)
                decision_card = build_signx_decision_card(
                    event,
                    state_dir=str(parent.receipt_dir or ""),
                )

                discourse_result: dict[str, Any] | None = None
                if parent.discourse_client is not None and event.discourse_topic_id is not None:
                    try:
                        discourse_result = log_signx_event_to_discourse(
                            parent.discourse_client,
                            event,
                            approval_id=parent.discourse_approval_id,
                        )
                    except WriteGateDenied as exc:
                        discourse_result = {
                            "logged": False,
                            "denied": True,
                            "reason": str(exc),
                        }

                anb_text, receipt_sha256 = render_signx_anb_receipt(
                    event,
                    decision_card=decision_card,
                    discourse_post=discourse_result,
                )
                receipt_path = parent._write_receipt(event, anb_text)

                on_event_result = None
                if parent.on_event is not None:
                    on_event_result = parent.on_event(event)

                self._reply(
                    200,
                    {
                        "accepted": True,
                        "event_id": event.event_id,
                        "event_type": event.event_type,
                        "document_id": event.document_id,
                        "decision_card_id": decision_card["id"],
                        "decision_card": decision_card,
                        "receipt_sha256": receipt_sha256,
                        "receipt_path": receipt_path,
                        "discourse": discourse_result,
                        "on_event": on_event_result,
                        "timestamp": _utc_now_iso(),
                    },
                )

        return http.server.ThreadingHTTPServer((self.host, self.port), _Handler)

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
