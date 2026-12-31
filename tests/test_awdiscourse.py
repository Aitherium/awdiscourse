"""Comprehensive test suite for awdiscourse."""
from __future__ import annotations

import http.server
import io
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from awdiscourse.cli import main as cli_main
from awdiscourse.cli import self_test
from awdiscourse.client import (
    DiscourseClient,
    DiscourseError,
    DiscourseRateLimitError,
    strip_html,
)
from awdiscourse.gate import WriteGate, WriteGateDenied
from awdiscourse.mcp_server import DiscourseMCPServer
from awdiscourse.models import OidcConfig
from awdiscourse.oidc import build_discourse_oidc_settings, ensure_oidc_client
from awdiscourse.quadlet import render_quadlets
from awdiscourse.webhooks import (
    FluxForwarder,
    WebhookServer,
    WebhookSignatureError,
    compute_signature,
    parse_event,
    verify_signature,
)


class _FixtureDiscourse:
    """In-process mock Discourse + Identity + Flux server for deterministic tests."""

    def __init__(self) -> None:
        self.created_posts: list[dict[str, Any]] = []
        self.chat_sent: list[dict[str, Any]] = []
        self.chat_edited: list[dict[str, Any]] = []
        self.chat_deleted: list[tuple[int, int]] = []
        self.chat_reactions: list[dict[str, Any]] = []
        self.ensure_calls: list[dict[str, Any]] = []
        self.flux_events: list[dict[str, Any]] = []
        self.site_settings: dict[str, Any] = {}
        self.rate_limit_remaining = 0
        self.last_headers: dict[str, str] = {}

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                parent.last_headers = {k.lower(): v for k, v in self.headers.items()}
                if parent.rate_limit_remaining > 0:
                    parent.rate_limit_remaining -= 1
                    self._send(
                        429,
                        {"errors": ["slow down"], "extras": {"wait_seconds": 0.1}},
                        {"Retry-After": "0.1"},
                    )
                    return
                if self.path.startswith("/about.json"):
                    self._send(
                        200,
                        {
                            "about": {
                                "title": "Aitherium Community",
                                "description": "Sovereign forum",
                                "version": "2026.12.0",
                                "stats": {
                                    "topics_count": 12,
                                    "posts_count": 88,
                                    "users_count": 19,
                                    "active_users_7_days": 9,
                                },
                            }
                        },
                    )
                elif self.path.startswith("/categories.json"):
                    self._send(
                        200,
                        {
                            "category_list": {
                                "categories": [
                                    {
                                        "id": 1,
                                        "name": "General",
                                        "slug": "general",
                                        "description_text": "Human discussion",
                                        "topic_count": 7,
                                        "subcategory_list": [
                                            {
                                                "id": 9,
                                                "name": "Bot Sandbox",
                                                "slug": "bot-sandbox",
                                                "parent_category_id": 1,
                                                "topic_count": 2,
                                            }
                                        ],
                                    },
                                    {
                                        "id": 2,
                                        "name": "RFCs",
                                        "slug": "rfcs",
                                        "topic_count": 5,
                                    },
                                ]
                            }
                        },
                    )
                elif self.path.startswith("/latest.json") or self.path.startswith("/c/rfcs"):
                    self._send(
                        200,
                        {
                            "topic_list": {
                                "topics": [
                                    {
                                        "id": 77,
                                        "title": "OIDC federation with AitherIdentity",
                                        "slug": "oidc-federation",
                                        "category_id": 2,
                                        "posts_count": 3,
                                        "views": 140,
                                        "has_accepted_answer": True,
                                        "tags": ["oidc", "security"],
                                    }
                                ]
                            }
                        },
                    )
                elif self.path.startswith("/t/77.json"):
                    self._send(
                        200,
                        {
                            "id": 77,
                            "title": "OIDC federation with AitherIdentity",
                            "slug": "oidc-federation",
                            "category_id": 2,
                            "posts_count": 2,
                            "views": 140,
                            "accepted_answer": {"post_number": 2},
                            "post_stream": {
                                "posts": [
                                    {
                                        "id": 501,
                                        "post_number": 1,
                                        "username": "david",
                                        "created_at": "2026-12-08T10:00:00Z",
                                        "raw": "How should we wire core OIDC?",
                                        "cooked": "<p>How should we wire core OIDC?</p>",
                                        "trust_level": 4,
                                        "actions_summary": [{"id": 2, "count": 4}],
                                    },
                                    {
                                        "id": 502,
                                        "post_number": 2,
                                        "username": "lyra",
                                        "created_at": "2026-12-08T11:00:00Z",
                                        "cooked": "<p>Point <code>openid_connect_discovery_document</code> at idp.</p>",
                                        "trust_level": 3,
                                        "actions_summary": [{"id": 2, "count": 9}],
                                    },
                                ]
                            },
                        },
                    )
                elif self.path.startswith("/t/88.json"):
                    self._send(
                        200,
                        {
                            "id": 88,
                            "title": "Sandbox Thread",
                            "slug": "sandbox-thread",
                            "category_id": 9,
                            "posts_count": 1,
                            "post_stream": {"posts": []},
                        },
                    )
                elif self.path.startswith("/search.json"):
                    self._send(
                        200,
                        {
                            "topics": [
                                {
                                    "id": 77,
                                    "title": "OIDC federation with AitherIdentity",
                                    "slug": "oidc-federation",
                                }
                            ],
                            "posts": [
                                {
                                    "id": 502,
                                    "topic_id": 77,
                                    "post_number": 2,
                                    "username": "lyra",
                                    "blurb": "Point openid_connect_discovery_document at idp.",
                                    "like_count": 9,
                                }
                            ],
                        },
                    )
                elif self.path.startswith("/u/lyra.json"):
                    self._send(
                        200,
                        {
                            "user": {
                                "id": 12,
                                "username": "lyra",
                                "name": "Lyra",
                                "trust_level": 3,
                                "groups": [{"name": "researchers"}],
                            }
                        },
                    )
                elif self.path.startswith("/mcp"):
                    self._send(401, {"error": "oauth_required"})
                elif self.path.startswith("/chat/api/channels/2/messages"):
                    self._send(
                        200,
                        {
                            "messages": [
                                {
                                    "id": 701,
                                    "chat_channel_id": 2,
                                    "message": "Hello from Discourse Chat!",
                                    "cooked": "<p>Hello from Discourse Chat!</p>",
                                    "created_at": "2026-12-15T12:00:00Z",
                                    "user": {"id": 5, "username": "alice"},
                                }
                            ]
                        },
                    )
                elif self.path.startswith("/chat/api/channels/2"):
                    self._send(
                        200,
                        {
                            "channel": {
                                "id": 2,
                                "title": "General",
                                "slug": "general",
                                "status": "open",
                                "chatable_type": "Category",
                                "chatable_id": 1,
                                "threading_enabled": True,
                                "chatable": {"read_restricted": False},
                            }
                        },
                    )
                elif self.path.startswith("/chat/api/channels"):
                    self._send(
                        200,
                        {
                            "channels": [
                                {
                                    "id": 2,
                                    "title": "General",
                                    "slug": "general",
                                    "status": "open",
                                    "chatable_type": "Category",
                                    "chatable_id": 1,
                                    "threading_enabled": True,
                                    "chatable": {"read_restricted": False},
                                }
                            ]
                        },
                    )
                else:
                    self._send(404, {"errors": ["not found"]})

            def do_POST(self) -> None:  # noqa: N802
                parent.last_headers = {k.lower(): v for k, v in self.headers.items()}
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/posts.json":
                    parent.created_posts.append(body)
                    self._send(200, {"id": 900 + len(parent.created_posts), "topic_id": body.get("topic_id", 99), "post_number": 3})
                elif self.path == "/internal/oidc/clients/ensure":
                    if self.headers.get("X-Internal-Token") != "internal-secret-xyz":
                        self._send(403, {"detail": "unauthorized"})
                        return
                    parent.ensure_calls.append(body)
                    self._send(200, {"client_id": body["client_id"], "created": True})
                elif self.path == "/events":
                    parent.flux_events.append(body)
                    self._send(202, {"queued": True})
                elif self.path.startswith("/chat/"):
                    cid = int(self.path.split("/")[2].split("?")[0])
                    parent.chat_sent.append({"channel_id": cid, **body})
                    self._send(200, {"success": "OK", "message_id": 800 + len(parent.chat_sent)})
                else:
                    self._send(404, {"errors": ["unknown post"]})

            def do_PUT(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path.startswith("/admin/site_settings/"):
                    key = self.path.split("/")[-1]
                    parent.site_settings[key] = body.get(key)
                    self._send(200, {"ok": True})
                elif "/messages/" in self.path and self.path.startswith("/chat/api/channels/"):
                    parent.chat_edited.append({"path": self.path, **body})
                    self._send(200, {"success": "OK"})
                elif "/react/" in self.path and self.path.startswith("/chat/"):
                    parent.chat_reactions.append({"path": self.path, **body})
                    self._send(200, {"success": "OK"})
                else:
                    self._send(404, {"errors": ["unknown put"]})

            def do_DELETE(self) -> None:  # noqa: N802
                if "/messages/" in self.path and self.path.startswith("/chat/api/channels/"):
                    parts = self.path.strip("/").split("/")
                    parent.chat_deleted.append((int(parts[3]), int(parts[5])))
                    self._send(200, {"success": "OK"})
                else:
                    self._send(404, {"errors": ["unknown delete"]})

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def mock_discourse():
    srv = _FixtureDiscourse()
    try:
        yield srv
    finally:
        srv.close()


def test_strip_html():
    assert strip_html("<p>Hello<br>world &amp; <code>code</code></p>") == "Hello\nworld & code"


def test_client_reads_and_rate_limit_retry(mock_discourse: _FixtureDiscourse):
    mock_discourse.rate_limit_remaining = 1
    client = DiscourseClient(mock_discourse.base_url, max_retries=2)
    info = client.about()
    assert info.title == "Aitherium Community"
    assert info.topic_count == 12

    cats = client.categories()
    assert [c.slug for c in cats] == ["general", "bot-sandbox", "rfcs"]

    latest = client.latest_topics(category_slug="rfcs")
    assert latest[0].id == 77 and latest[0].has_accepted_answer

    topic = client.topic(77)
    assert len(topic.posts) == 2
    assert topic.posts[0].like_count == 4
    assert topic.posts[1].accepted_answer is True
    assert "openid_connect_discovery_document" in topic.posts[1].text

    hits = client.search("oidc")
    assert hits[0].post_id == 502 and hits[0].username == "lyra"

    user = client.user("@lyra")
    assert user["trust_level"] == 3 and "researchers" in user["groups"]

    mcp_probe = client.probe_builtin_mcp()
    assert mcp_probe["reachable"] is True and mcp_probe["status"] == 401


def test_rate_limit_exhausted_raises(mock_discourse: _FixtureDiscourse):
    mock_discourse.rate_limit_remaining = 3
    client = DiscourseClient(mock_discourse.base_url, max_retries=1)
    with pytest.raises(DiscourseRateLimitError):
        client.about()


def test_write_gate_fail_closed_allowlist_and_approval(mock_discourse: _FixtureDiscourse):
    gate = WriteGate(allow_categories=frozenset({"bot-sandbox"}))
    client = DiscourseClient(
        mock_discourse.base_url,
        api_key="k-123",
        api_username="aither",
        write_gate=gate,
    )

    # Human category rfcs MUST fail closed without approval_id
    with pytest.raises(WriteGateDenied):
        client.create_post(77, "Uninvited post")
    assert mock_discourse.created_posts == []

    # Invalid approval_id MUST fail closed
    with pytest.raises(WriteGateDenied):
        client.create_post(77, "Bad id", approval_id="!!")

    # Valid approval_id succeeds
    res = client.create_post(77, "Approved post", approval_id="dec-2026-42")
    assert res["post"]["id"] == 901
    assert mock_discourse.last_headers["api-key"] == "k-123"
    assert mock_discourse.last_headers["api-username"] == "aither"

    # Allowlisted category bot-sandbox succeeds without approval_id
    res2 = client.create_post(88, "Sandbox update")
    assert res2["post"]["id"] == 902

    # Site setting updates are gated under _admin
    with pytest.raises(WriteGateDenied):
        client.update_site_setting("openid_connect_enabled", True)
    client.update_site_setting("openid_connect_enabled", True, approval_id="dec-admin-1")
    assert mock_discourse.site_settings["openid_connect_enabled"] is True


def test_user_api_key_headers_and_missing_creds(mock_discourse: _FixtureDiscourse):
    anon = DiscourseClient(
        mock_discourse.base_url,
        write_gate=WriteGate(explicit_operator_mode=True),
    )
    with pytest.raises(DiscourseError, match="no Discourse credentials"):
        anon.create_post(77, "No creds")

    user_client = DiscourseClient(
        mock_discourse.base_url,
        user_api_key="uak-secret",
        user_api_client_id="awdiscourse-client",
        write_gate=WriteGate(explicit_operator_mode=True),
    )
    user_client.create_post(77, "User key post")
    assert mock_discourse.last_headers["user-api-key"] == "uak-secret"
    assert mock_discourse.last_headers["user-api-client-id"] == "awdiscourse-client"


def test_webhook_hmac_verification_server_and_flux_forward(mock_discourse: _FixtureDiscourse):
    secret = "super-secret-webhook-key"
    body = json.dumps(
        {
            "post": {
                "id": 502,
                "topic_id": 77,
                "topic_slug": "oidc-federation",
                "topic_title": "OIDC federation with AitherIdentity",
                "post_number": 2,
                "username": "lyra",
                "cooked": "<p>Solved!</p>",
            }
        }
    ).encode("utf-8")
    sig = compute_signature(body, secret)
    assert verify_signature(body, sig, secret) is True
    assert verify_signature(body, "sha256=0000", secret) is False

    with pytest.raises(WebhookSignatureError):
        parse_event({"X-Discourse-Event-Signature": "sha256=bad"}, body, secret=secret)

    forwarder = FluxForwarder(f"{mock_discourse.base_url}/events")
    srv = WebhookServer("127.0.0.1", 0, secret=secret, on_event=forwarder.send, max_body_bytes=4096)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    addr = srv.server_address
    try:
        # Health check
        with urllib.request.urlopen(f"http://{addr[0]}:{addr[1]}/health", timeout=5) as r:
            assert r.status == 200

        # Valid signed webhook forwards to Flux
        req = urllib.request.Request(
            f"http://{addr[0]}:{addr[1]}/webhook",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Discourse-Event-Type": "post",
                "X-Discourse-Event": "post_created",
                "X-Discourse-Event-Id": "evt-77",
                "X-Discourse-Instance": "https://forums.aitherium.com",
                "X-Discourse-Event-Signature": sig,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
            assert r.status == 200 and data["accepted"] is True
            assert data["forward"]["forwarded"] is True
        assert len(mock_discourse.flux_events) == 1
        assert mock_discourse.flux_events[0]["url"] == "https://forums.aitherium.com/t/oidc-federation/77/2"

        # Tampered signature -> 403
        bad = urllib.request.Request(
            f"http://{addr[0]}:{addr[1]}/webhook",
            data=body,
            headers={"Content-Type": "application/json", "X-Discourse-Event-Signature": "sha256=tampered"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad, timeout=5)
        assert exc_info.value.code == 403

        # Oversized body -> 413
        big = urllib.request.Request(
            f"http://{addr[0]}:{addr[1]}/webhook",
            data=b"x" * 5000,
            headers={"Content-Type": "application/json", "X-Discourse-Event-Signature": sig},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_big:
            urllib.request.urlopen(big, timeout=5)
        assert exc_big.value.code == 413
    finally:
        srv.shutdown()


def test_mcp_server_stdio_and_security_invariants(mock_discourse: _FixtureDiscourse):
    client = DiscourseClient(
        mock_discourse.base_url,
        api_key="mcp-key",
        api_username="aither",
        write_gate=WriteGate(allow_categories=frozenset()),
    )
    server = DiscourseMCPServer(client)

    # None of the MCP tools accept a caller-supplied URL or API key
    tools_res = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert tools_res is not None
    for tool in tools_res["result"]["tools"]:
        props = tool["inputSchema"]["properties"]
        assert "url" not in props and "base_url" not in props and "api_key" not in props

    # Round-trip over stdio stream
    lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "discourse_draft_reply", "arguments": {"topic_id": 77, "body": "Draft text."}},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "discourse_post_reply", "arguments": {"topic_id": 77, "body": "Unapproved"}},
            }),
        ]
    ) + "\n"
    out = io.StringIO()
    assert server.serve_stdio(io.StringIO(lines), out) == 0
    responses = [json.loads(line) for line in out.getvalue().strip().splitlines()]
    assert len(responses) == 3  # notification produces no response
    assert responses[1]["result"]["isError"] is False
    assert responses[2]["result"]["isError"] is True  # fail-closed write gate


def test_oidc_settings_and_ensure_client(mock_discourse: _FixtureDiscourse):
    cfg = OidcConfig(
        hostname="forums.aitherium.com",
        issuer="https://idp.aitherium.com/identity",
        client_id="awdiscourse-forums",
    )
    assert cfg.callback_url() == "https://forums.aitherium.com/auth/oidc/callback"
    settings = build_discourse_oidc_settings(cfg)
    assert settings["openid_connect_discovery_document"] == "https://idp.aitherium.com/identity/.well-known/openid-configuration"
    assert settings["enable_local_logins"] is False

    res = ensure_oidc_client(
        mock_discourse.base_url,
        internal_secret="internal-secret-xyz",
        client_id="awdiscourse-forums",
        client_secret="top-secret-client-val",
        redirect_uris=[cfg.callback_url()],
    )
    assert res["created"] is True
    assert mock_discourse.ensure_calls[0]["redirect_uris"] == ["https://forums.aitherium.com/auth/oidc/callback"]


def test_quadlet_render_standalone_and_shared_infra(tmp_path: Path):
    standalone = render_quadlets(
        hostname="forums.aitherium.com",
        developer_emails="david@aitherium.com",
        mode="standalone",
    )
    assert "aither-discourse-pg.container" in standalone.files
    assert "aither-discourse-valkey.container" in standalone.files
    assert "aither-discourse.container" in standalone.files
    assert "valkey/valkey:8-alpine" in standalone.files["aither-discourse-valkey.container"]

    shared = render_quadlets(
        hostname="forums.aitherium.com",
        developer_emails="david@aitherium.com",
        mode="shared-infra",
    )
    assert "aither-discourse-pg.container" not in shared.files
    assert "Network=aither-network.network" in shared.files["aither-discourse.container"]
    assert "DISCOURSE_DB_HOST=aitheros-postgres" in shared.files["aither-discourse.container"]
    written = shared.write(tmp_path)
    assert len(written) == 3


def test_cli_self_test():
    assert self_test() == 0
    assert cli_main(["self-test"]) == 0


def test_discourse_chat_api_webhooks_and_mcp(mock_discourse: _FixtureDiscourse):
    locked = DiscourseClient(
        mock_discourse.base_url,
        api_key="chat-key",
        api_username="relay_bridge",
        write_gate=WriteGate(allow_categories=frozenset()),
    )
    chs = locked.chat_channels()
    assert len(chs) == 1 and chs[0].id == 2 and chs[0].slug == "general" and chs[0].read_restricted is False
    msgs = locked.chat_messages(2, page_size=10)
    assert len(msgs) == 1 and msgs[0].id == 701 and msgs[0].username == "alice"

    with pytest.raises(WriteGateDenied):
        locked.send_chat_message(2, "Blocked message")

    sent = locked.send_chat_message(2, "Hello from bridge", approval_id="apr-chat-1")
    assert sent["message_id"] == 801
    assert mock_discourse.chat_sent[0]["message"] == "Hello from bridge"

    locked.edit_chat_message(2, 801, "Edited message", approval_id="apr-chat-2")
    assert mock_discourse.chat_edited[0]["message"] == "Edited message"

    locked.react_chat_message(2, 801, ":rocket:", approval_id="apr-chat-3")
    assert mock_discourse.chat_reactions[0]["emoji"] == "rocket"

    locked.delete_chat_message(2, 801, approval_id="apr-chat-4")
    assert mock_discourse.chat_deleted == [(2, 801)]

    secret = "chat-wh-secret"
    chat_body = json.dumps(
        {
            "chat_message": {
                "message": {
                    "id": 709,
                    "chat_channel_id": 2,
                    "message": "Anyone testing mobile chat?",
                    "user": {"id": 5, "username": "alice"},
                },
                "channel": {
                    "id": 2,
                    "title": "General",
                    "slug": "general",
                    "chatable_type": "Category",
                    "chatable": {"read_restricted": False},
                },
            }
        }
    ).encode("utf-8")
    sig = compute_signature(chat_body, secret)
    ev = parse_event(
        {
            "X-Discourse-Event-Type": "chat_message",
            "X-Discourse-Event": "chat_message_created",
            "X-Discourse-Event-Id": "evt-chat-709",
            "X-Discourse-Instance": "https://forums.example.org",
            "X-Discourse-Event-Signature": sig,
        },
        chat_body,
        secret=secret,
    )
    assert ev.verified is True
    assert ev.chat_channel_id == 2
    assert ev.chat_message_id == 709
    assert ev.username == "alice"
    assert ev.url == "https://forums.example.org/chat/c/general/2/709"
    assert ev.to_flux_envelope()["chat_message_id"] == 709

    srv = DiscourseMCPServer(locked)
    mcp_chs = srv.call_tool("discourse_chat_channels", {})
    assert mcp_chs["channels"][0]["id"] == 2
    mcp_msgs = srv.call_tool("discourse_chat_messages", {"channel_id": 2})
    assert mcp_msgs["messages"][0]["id"] == 701
    with pytest.raises(WriteGateDenied):
        srv.call_tool("discourse_send_chat_message", {"channel_id": 2, "message": "nope"})


def test_mcp_server_handles_malformed_frames_without_crashing(mock_discourse: _FixtureDiscourse):
    client = DiscourseClient(mock_discourse.base_url)
    srv = DiscourseMCPServer(client)

    assert srv.handle_message(None)["error"]["code"] == -32600  # type: ignore[index]
    assert srv.handle_message([1, 2])["error"]["code"] == -32600  # type: ignore[index]
    assert srv.handle_message({"jsonrpc": "2.0", "id": 1})["error"]["code"] == -32600  # type: ignore[index]
    bad_params = srv.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["not-a-dict"]}
    )
    assert bad_params is not None and bad_params["error"]["code"] == -32602
    bad_args = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "discourse_topic", "arguments": "not-a-dict"},
        }
    )
    assert bad_args is not None and bad_args["error"]["code"] == -32602
    bad_type = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "discourse_topic", "arguments": {"topic_id": None}},
        }
    )
    assert bad_type is not None and bad_type["result"]["isError"] is True


def test_webhook_received_history_is_bounded_and_flux_url_validated():
    with pytest.raises(ValueError, match="http"):
        FluxForwarder("file:///etc/passwd")

    secret = "bounded-webhook-secret-key"
    srv = WebhookServer("127.0.0.1", 0, secret=secret, max_received=2)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    addr = srv.server_address
    try:
        for i in range(4):
            body = json.dumps({"post": {"id": i + 1, "topic_id": 10, "username": "u"}}).encode()
            req = urllib.request.Request(
                f"http://{addr[0]}:{addr[1]}/webhook",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Discourse-Event-Id": f"e-{i}",
                    "X-Discourse-Event-Signature": compute_signature(body, secret),
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.status == 200
        assert [ev.event_id for ev in srv.received] == ["e-2", "e-3"]
    finally:
        srv.shutdown()


def test_quadlet_rejects_crlf_injection_and_cli_supports_self_test_flag():
    with pytest.raises(ValueError, match="CR or LF"):
        render_quadlets(
            hostname="forums.example.com\nExec=/bin/evil",
            developer_emails="admin@example.com",
        )
    assert cli_main(["--self-test"]) == 0


def test_standalone_safeguards_egress_and_annual_report(tmp_path):
    from awdiscourse.safeguards import (
        DEFAULT_ALLOW_HOSTS,
        compile_annual_report,
        verify_egress_lock,
    )

    policy_file = tmp_path / "policy.json"
    rules = [
        {"pattern": host, "rule_type": "exact", "description": "local"}
        for host in DEFAULT_ALLOW_HOSTS
    ]
    policy_file.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    egress = verify_egress_lock(policy_file)
    assert egress["ok"] is True
    assert egress["denied_violations"] == []

    leaky = tmp_path / "leaky.json"
    leaky.write_text(
        json.dumps({"rules": [*rules, {"pattern": "api.openai.com", "rule_type": "exact"}]}),
        encoding="utf-8",
    )
    bad = verify_egress_lock(leaky)
    assert bad["ok"] is False
    assert "api.openai.com" in bad["denied_violations"]

    md = compile_annual_report(
        firm_name="Acme CPA LLP",
        period="2026",
        access_review={"ok": True, "revoked_users": ["seasonal-1"], "checks": [{"passed": True}]},
        egress_check=egress,
    )
    assert "Acme CPA LLP" in md and "16 CFR" in md

