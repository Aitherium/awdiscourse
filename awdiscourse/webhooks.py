"""HMAC-SHA256 verified Discourse webhook parser, HTTP receiver, and event forwarder.

Discourse signs every webhook payload with:
    X-Discourse-Event-Signature: sha256=<lowercase hex hmac-sha256(secret, raw_body)>

Verification is fail-closed: when a secret is configured, a missing, malformed,
or mismatched signature raises `WebhookSignatureError` and returns HTTP 403.
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import ssl
import threading
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping

from .client import strip_html
from .models import WebhookEvent

DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB


class WebhookSignatureError(PermissionError):
    """Raised when a Discourse webhook fails HMAC-SHA256 verification."""


def compute_signature(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body: bytes, signature_header: str, secret: str) -> bool:
    """Constant-time check against Discourse's `X-Discourse-Event-Signature`."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()
    if not sig.startswith("sha256="):
        return False
    expected = compute_signature(body, secret)
    return hmac.compare_digest(sig.lower(), expected.lower())


def _header(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return str(v)
    return ""


def parse_event(
    headers: Mapping[str, str],
    body: bytes,
    *,
    secret: str | None = None,
) -> WebhookEvent:
    """Verify (when secret is provided) and normalize a Discourse webhook payload."""
    verified = False
    if secret:
        sig = _header(headers, "X-Discourse-Event-Signature")
        if not verify_signature(body, sig, secret):
            raise WebhookSignatureError(
                "Invalid or missing X-Discourse-Event-Signature header."
            )
        verified = True

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Webhook body is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Webhook JSON payload must be an object.")

    event_type = _header(headers, "X-Discourse-Event-Type") or "unknown"
    event_name = _header(headers, "X-Discourse-Event") or "unknown"
    event_id = _header(headers, "X-Discourse-Event-Id") or ""
    instance = _header(headers, "X-Discourse-Instance").rstrip("/")

    post = payload.get("post") if isinstance(payload.get("post"), dict) else {}
    topic = payload.get("topic") if isinstance(payload.get("topic"), dict) else {}
    user = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    chat_root = payload.get("chat_message") if isinstance(payload.get("chat_message"), dict) else payload
    chat_msg = chat_root.get("message") if isinstance(chat_root.get("message"), dict) else {}
    chat_ch = chat_root.get("channel") if isinstance(chat_root.get("channel"), dict) else {}
    chat_user = chat_msg.get("user") if isinstance(chat_msg.get("user"), dict) else {}

    topic_id = post.get("topic_id") or topic.get("id")
    post_id = post.get("id")
    chat_channel_id = chat_ch.get("id") or chat_msg.get("chat_channel_id")
    chat_message_id = chat_msg.get("id")
    username = str(
        post.get("username")
        or chat_user.get("username")
        or chat_msg.get("username")
        or (topic.get("created_by") or {}).get("username")
        or user.get("username")
        or ""
    )
    title = str(
        post.get("topic_title")
        or topic.get("title")
        or chat_ch.get("title")
        or chat_ch.get("name")
        or ""
    )
    raw_or_cooked = str(
        post.get("raw")
        or strip_html(str(post.get("cooked") or ""))
        or chat_msg.get("message")
        or strip_html(str(chat_msg.get("cooked") or ""))
        or ""
    )
    excerpt = raw_or_cooked.strip()[:280]

    url = ""
    if instance:
        slug = str(post.get("topic_slug") or topic.get("slug") or "")
        chat_slug = str(chat_ch.get("slug") or "-")
        if chat_channel_id and chat_message_id:
            url = f"{instance}/chat/c/{chat_slug}/{chat_channel_id}/{chat_message_id}"
        elif chat_channel_id:
            url = f"{instance}/chat/c/{chat_slug}/{chat_channel_id}"
        elif topic_id and post.get("post_number"):
            url = f"{instance}/t/{slug or 'topic'}/{topic_id}/{post['post_number']}"
        elif topic_id:
            url = f"{instance}/t/{slug or 'topic'}/{topic_id}"
        elif username:
            url = f"{instance}/u/{username}"

    return WebhookEvent(
        event_type=event_type,
        event_name=event_name,
        event_id=event_id,
        instance=instance,
        verified=verified,
        payload=payload,
        topic_id=int(topic_id) if topic_id is not None else None,
        post_id=int(post_id) if post_id is not None else None,
        username=username,
        title=title,
        excerpt=excerpt,
        url=url,
        chat_channel_id=int(chat_channel_id) if chat_channel_id is not None else None,
        chat_message_id=int(chat_message_id) if chat_message_id is not None else None,
    )


class FluxForwarder:
    """Forwards verified Discourse webhook envelopes to an HTTP event sink (e.g. AitherFlux)."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        bearer_token: str = "",
        timeout: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        url = (endpoint_url or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"Flux endpoint_url must be http(s), got {endpoint_url!r}")
        self.endpoint_url = url
        self._bearer_token = bearer_token.strip()
        self.timeout = float(timeout)
        self._ssl_context = ssl_context

    def send(self, event: WebhookEvent) -> dict[str, Any]:
        envelope = event.to_flux_envelope()
        data = json.dumps(envelope).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "awdiscourse-webhook/0.1.0",
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        req = urllib.request.Request(
            self.endpoint_url, data=data, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self._ssl_context
            ) as resp:
                return {"forwarded": True, "status": resp.status, "event_id": event.event_id}
        except urllib.error.HTTPError as exc:
            return {"forwarded": False, "status": exc.code, "event_id": event.event_id}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            return {"forwarded": False, "error": str(reason), "event_id": event.event_id}


class WebhookServer:
    """Threaded stdlib HTTP server receiving HMAC-verified Discourse webhooks."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8378,
        *,
        secret: str,
        on_event: Callable[[WebhookEvent], Any] | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_received: int = 1000,
    ) -> None:
        if not secret or len(secret.strip()) < 12:
            raise ValueError(
                "Webhook secret must be at least 12 characters (refusing unsigned webhook listener)."
            )
        self.host = host
        self.port = int(port)
        self.secret = secret
        self.on_event = on_event
        self.max_body_bytes = int(max_body_bytes)
        self.max_received = max(0, int(max_received))
        self.received: list[WebhookEvent] = []
        self._lock = threading.Lock()
        self._httpd = self._build_server()

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self._httpd.server_address
        return (str(addr[0]), int(addr[1]))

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
                    self._reply(200, {"status": "ok", "service": "awdiscourse-webhook"})
                else:
                    self._reply(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path.rstrip("/") != "/webhook":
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
                    event = parse_event(hdrs, body, secret=parent.secret)
                except WebhookSignatureError as exc:
                    self._reply(403, {"error": "signature_invalid", "detail": str(exc)})
                    return
                except ValueError as exc:
                    self._reply(400, {"error": "invalid_payload", "detail": str(exc)})
                    return

                if parent.max_received > 0:
                    with parent._lock:
                        parent.received.append(event)
                        if len(parent.received) > parent.max_received:
                            del parent.received[: len(parent.received) - parent.max_received]
                forward_result = None
                if parent.on_event is not None:
                    forward_result = parent.on_event(event)
                self._reply(
                    200,
                    {
                        "accepted": True,
                        "event_type": event.event_type,
                        "event_name": event.event_name,
                        "event_id": event.event_id,
                        "forward": forward_result,
                    },
                )

        return http.server.ThreadingHTTPServer((self.host, self.port), _Handler)

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
