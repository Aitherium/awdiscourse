"""Zero-dependency stdio MCP server for awdiscourse.

Run with:
    AWDISCOURSE_URL=https://forums.aitherium.com awdiscourse mcp

Security invariant:
The target Discourse URL and credentials (`AWDISCOURSE_URL`, `AWDISCOURSE_API_KEY`,
`AWDISCOURSE_API_USERNAME`, `AWDISCOURSE_USER_API_KEY`,
`AWDISCOURSE_BOT_ALLOW_CATEGORIES`) are fixed at server start from environment
variables — NEVER supplied as per-call tool arguments — so a prompt-injected
tool call can never redirect credentials to an attacker host.

All write tools (`discourse_post_reply`, `discourse_create_topic`) pass through
`WriteGate` and fail closed unless an explicit `approval_id` is provided or the
target category is operator-allowlisted.
"""
from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .client import DiscourseClient, DiscourseError
from .gate import WriteGateDenied
from .safeguards import compile_annual_report, verify_egress_lock, verify_seal_evidence
from .signx import SignXEvent, build_signx_oidc_settings, draft_signx_thread_note

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "discourse_about",
        "description": "Return site metadata, version, and topic/post/user statistics for the configured Discourse forum.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_categories",
        "description": "List Discourse categories and subcategories with slugs and topic counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_subcategories": {
                    "type": "boolean",
                    "default": True,
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_latest",
        "description": "List the latest Discourse topics, optionally filtered by category slug.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category_slug": {"type": "string"},
                "page": {"type": "integer", "minimum": 0, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_topic",
        "description": "Read a Discourse topic and its posts with plain-text bodies, like counts, accepted answers, and canonical URLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "integer", "minimum": 1},
                "max_posts": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "required": ["topic_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_search",
        "description": "Search Discourse topics and posts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "page": {"type": "integer", "minimum": 1, "default": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_user",
        "description": "Inspect a Discourse user's public profile, trust level, and groups.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "minLength": 1},
            },
            "required": ["username"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_draft_reply",
        "description": "Compose a cited Markdown reply draft for a topic WITHOUT posting anything to the forum.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "integer", "minimum": 1},
                "body": {"type": "string", "minLength": 1},
                "reply_to_post_number": {"type": "integer", "minimum": 1},
                "citations": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
            "required": ["topic_id", "body"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_post_reply",
        "description": "Publish a reply to a Discourse topic. Fail-closed unless approval_id is supplied or the category is allowlisted in AWDISCOURSE_BOT_ALLOW_CATEGORIES.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "integer", "minimum": 1},
                "body": {"type": "string", "minLength": 1},
                "reply_to_post_number": {"type": "integer", "minimum": 1},
                "approval_id": {"type": "string"},
            },
            "required": ["topic_id", "body"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_create_topic",
        "description": "Create a new Discourse topic. Fail-closed unless approval_id is supplied or the category is allowlisted in AWDISCOURSE_BOT_ALLOW_CATEGORIES.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "minLength": 1},
                "body": {"type": "string", "minLength": 1},
                "category_slug": {"type": "string"},
                "tags": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "approval_id": {"type": "string"},
            },
            "required": ["title", "body"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_signx_oidc_config",
        "description": "Emit sign-x-line OIDC RP configuration matching ZeroAuthy/AitherIdentity roles claims (zero secrets returned).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hostname": {"type": "string", "minLength": 1},
                "issuer": {"type": "string", "minLength": 1},
                "client_id": {"type": "string", "default": "sign-x-line"},
            },
            "required": ["hostname", "issuer"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_signx_draft_note",
        "description": "Draft a cited Markdown audit note for a sign-x-line e-signature event on a Discourse topic WITHOUT posting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "integer", "minimum": 1},
                "event_id": {"type": "string", "minLength": 1},
                "event_type": {"type": "string", "default": "document.signed"},
                "document_id": {"type": "string", "minLength": 1},
                "document_title": {"type": "string", "minLength": 1},
                "signer_email": {"type": "string", "minLength": 1},
                "signer_name": {"type": "string", "default": ""},
                "client_ref": {"type": "string", "default": ""},
                "receipt_sha256": {"type": "string", "default": ""},
            },
            "required": ["topic_id", "event_id", "document_id", "document_title", "signer_email"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_safeguards_verify_egress",
        "description": "Verify an awwall fail-closed egress policy for FTC 16 CFR 314.4(d)(1) zero-AI-egress compliance.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_path": {"type": "string", "minLength": 1},
            },
            "required": ["policy_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_safeguards_verify_seal",
        "description": "Verify awseal Ed25519 evidence artifacts in a local safeguards directory for FTC 16 CFR 314.4(c)(7).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence_dir": {"type": "string", "minLength": 1},
                "expect_key": {"type": "string"},
            },
            "required": ["evidence_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_safeguards_annual_report",
        "description": "Compile a Markdown FTC 16 CFR 314.4(i) annual safeguards report from access review, egress check, and seal verification dicts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "firm_name": {"type": "string", "minLength": 1},
                "period": {"type": "string", "minLength": 1},
                "access_review": {"type": "object"},
                "egress_check": {"type": "object"},
                "seal_status": {"type": "object"},
            },
            "required": ["firm_name", "period", "access_review", "egress_check"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_chat_channels",
        "description": "List accessible Discourse Chat channels (built-in real-time chat).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "default": "open"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_chat_messages",
        "description": "Read recent messages from a Discourse Chat channel.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel_id": {"type": "integer", "minimum": 1},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 50, "default": 30},
                "target_message_id": {"type": "integer", "minimum": 1},
                "direction": {"type": "string", "enum": ["", "future", "past"], "default": ""},
            },
            "required": ["channel_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discourse_send_chat_message",
        "description": "Send a message to a Discourse Chat channel. FAIL-CLOSED: requires approval_id or allowlisted category_slug.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel_id": {"type": "integer", "minimum": 1},
                "message": {"type": "string", "minLength": 1},
                "thread_id": {"type": "integer", "minimum": 1},
                "in_reply_to_id": {"type": "integer", "minimum": 1},
                "category_slug": {"type": "string", "default": ""},
                "approval_id": {"type": "string", "default": ""},
            },
            "required": ["channel_id", "message"],
            "additionalProperties": False,
        },
    },
]


class DiscourseMCPServer:
    """Stdio JSON-RPC 2.0 MCP server backed by a fixed DiscourseClient."""

    def __init__(self, client: DiscourseClient) -> None:
        self.client = client

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        if name == "discourse_about":
            return self.client.about().to_dict()
        if name == "discourse_categories":
            cats = self.client.categories(
                include_subcategories=bool(args.get("include_subcategories", True))
            )
            return {"categories": [c.to_dict() for c in cats]}
        if name == "discourse_latest":
            topics = self.client.latest_topics(
                category_slug=args.get("category_slug"),
                page=int(args.get("page", 0)),
                limit=int(args.get("limit", 20)),
            )
            return {"topics": [t.to_dict() for t in topics]}
        if name == "discourse_topic":
            topic = self.client.topic(
                int(args["topic_id"]),
                max_posts=int(args.get("max_posts", 30)),
            )
            return topic.to_dict()
        if name == "discourse_search":
            hits = self.client.search(
                str(args["query"]),
                page=int(args.get("page", 1)),
                limit=int(args.get("limit", 20)),
            )
            return {"hits": [h.to_dict() for h in hits]}
        if name == "discourse_user":
            return self.client.user(str(args["username"]))
        if name == "discourse_draft_reply":
            draft = self.client.draft_reply(
                int(args["topic_id"]),
                str(args["body"]),
                reply_to_post_number=args.get("reply_to_post_number"),
                citations=args.get("citations"),
            )
            return draft.to_dict()
        if name == "discourse_post_reply":
            return self.client.create_post(
                int(args["topic_id"]),
                str(args["body"]),
                reply_to_post_number=args.get("reply_to_post_number"),
                approval_id=str(args.get("approval_id") or ""),
            )
        if name == "discourse_create_topic":
            return self.client.create_topic(
                str(args["title"]),
                str(args["body"]),
                category_slug=str(args.get("category_slug") or ""),
                tags=args.get("tags"),
                approval_id=str(args.get("approval_id") or ""),
            )
        if name == "discourse_signx_oidc_config":
            return build_signx_oidc_settings(
                hostname=str(args["hostname"]),
                issuer=str(args["issuer"]),
                client_id=str(args.get("client_id") or "sign-x-line"),
            )
        if name == "discourse_signx_draft_note":
            ev = SignXEvent(
                event_id=str(args["event_id"]),
                event_type=str(args.get("event_type") or "document.signed"),
                document_id=str(args["document_id"]),
                document_title=str(args["document_title"]),
                signer_email=str(args["signer_email"]),
                signer_name=str(args.get("signer_name") or ""),
                client_ref=str(args.get("client_ref") or ""),
                discourse_topic_id=int(args["topic_id"]),
                verified=True,
            )
            return draft_signx_thread_note(
                self.client,
                ev,
                receipt_sha256=str(args.get("receipt_sha256") or ""),
            ).to_dict()
        if name == "discourse_safeguards_verify_egress":
            return verify_egress_lock(str(args["policy_path"]))
        if name == "discourse_safeguards_verify_seal":
            return verify_seal_evidence(
                str(args["evidence_dir"]),
                expect_key=args.get("expect_key"),
            )
        if name == "discourse_safeguards_annual_report":
            return {
                "report_markdown": compile_annual_report(
                    firm_name=str(args["firm_name"]),
                    period=str(args["period"]),
                    access_review=dict(args["access_review"]),
                    egress_check=dict(args["egress_check"]),
                    seal_status=args.get("seal_status"),
                )
            }
        if name == "discourse_chat_channels":
            chs = self.client.chat_channels(
                status=str(args.get("status") or "open"),
                limit=int(args.get("limit", 50)),
            )
            return {"channels": [c.to_dict() for c in chs]}
        if name == "discourse_chat_messages":
            msgs = self.client.chat_messages(
                int(args["channel_id"]),
                page_size=int(args.get("page_size", 30)),
                target_message_id=args.get("target_message_id"),
                direction=str(args.get("direction") or ""),
            )
            return {"messages": [m.to_dict() for m in msgs]}
        if name == "discourse_send_chat_message":
            return self.client.send_chat_message(
                int(args["channel_id"]),
                str(args["message"]),
                thread_id=args.get("thread_id"),
                in_reply_to_id=args.get("in_reply_to_id"),
                category_slug=str(args.get("category_slug") or ""),
                approval_id=str(args.get("approval_id") or ""),
            )
        raise KeyError(f"Unknown tool: {name!r}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: frame must be a JSON object",
                },
            }
        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params")
        if params is None:
            params = {}

        # Notifications carry no id and expect no response.
        if (
            (is_notification or req_id is None)
            and isinstance(method, str)
            and method.startswith("notifications/")
        ):
            return None

        if not isinstance(method, str):
            return None if is_notification else {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "awdiscourse", "version": "0.1.0"},
                    "instructions": (
                        "Read and search Discourse threads safely. Use discourse_draft_reply "
                        "to prepare cited replies without writing; discourse_post_reply and "
                        "discourse_create_topic are fail-closed unless approval_id is supplied "
                        "or the category is allowlisted."
                    ),
                },
            }

        if method == "ping":
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            if not isinstance(params, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
                }
            tname = str(params.get("name") or "")
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            if not isinstance(targs, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: arguments must be a JSON object",
                    },
                }
            try:
                result = self.call_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(result, indent=2)}
                        ],
                        "isError": False,
                    },
                }
            except (WriteGateDenied, DiscourseError, ValueError, KeyError, TypeError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                }

        return None if is_notification else {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method!r}"},
        }

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out.write(json.dumps(resp) + "\n")
                out.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()
        return 0
