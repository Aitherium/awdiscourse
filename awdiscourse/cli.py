"""CLI entrypoint for awdiscourse."""
from __future__ import annotations

import argparse
import http.server
import json
import os
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any

from .bootstrap import backup_postgres, bootstrap_container
from .client import DiscourseClient, DiscourseError
from .gate import WriteGate, WriteGateDenied
from .mcp_server import DiscourseMCPServer
from .models import OidcConfig
from .oidc import build_discourse_oidc_settings, ensure_oidc_client
from .quadlet import render_quadlets
from .safeguards import (
    compile_annual_report,
    verify_egress_lock,
    verify_seal_evidence,
)
from .signx import SignXWebhookServer, build_signx_oidc_settings
from .webhooks import (
    FluxForwarder,
    WebhookServer,
    compute_signature,
)


def _dump(obj: Any, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(obj, indent=2, ensure_ascii=False))


def _client_from_args(args: argparse.Namespace, *, operator: bool = False) -> DiscourseClient:
    return DiscourseClient.from_env(
        base_url=getattr(args, "url", None),
        explicit_operator_mode=operator,
        timeout=float(getattr(args, "timeout", 20.0)),
    )


def _cmd_info(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    info = client.about().to_dict()
    if args.probe_mcp:
        info["builtin_mcp"] = client.probe_builtin_mcp()
    _dump(info, as_json=True)
    return 0


def _cmd_categories(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    cats = [c.to_dict() for c in client.categories()]
    if args.json:
        print(json.dumps(cats, indent=2))
        return 0
    for c in cats:
        print(f"{c['id']:>4}  {c['slug']:<28}  topics={c['topic_count']:<6}  {c['name']}")
    return 0


def _cmd_latest(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    topics = client.latest_topics(
        category_slug=args.category,
        page=args.page,
        limit=args.limit,
    )
    if args.json:
        print(json.dumps([t.to_dict() for t in topics], indent=2))
        return 0
    for t in topics:
        solved = " [SOLVED]" if t.has_accepted_answer else ""
        cat = t.category_slug or "-"
        print(f"#{t.id:<6} [{cat:<14}] ({t.posts_count}p/{t.views}v){solved} {t.title}")
        print(f"         {t.url}")
    return 0


def _cmd_topic(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    t = client.topic(args.topic_id, max_posts=args.limit)
    if args.json:
        print(json.dumps(t.to_dict(), indent=2))
        return 0
    print(f"# {t.title} (#{t.id})")
    print(f"URL: {t.url}  Category: {t.category_slug or t.category_id}  Posts: {t.posts_count}")
    for p in t.posts:
        tag = " [ACCEPTED ANSWER]" if p.accepted_answer else ""
        hdr = f"--- #{p.post_number} @{p.username} (TL{p.trust_level}, {p.like_count} likes){tag}"
        print(f"\n{hdr} ---")
        print(p.text)
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    hits = client.search(args.query, page=args.page, limit=args.limit)
    if args.json:
        print(json.dumps([h.to_dict() for h in hits], indent=2))
        return 0
    for h in hits:
        print(f"#{h.topic_id}/{h.post_number} @{h.username} — {h.topic_title}")
        print(f"  {h.blurb}")
        print(f"  {h.url}")
    return 0


def _cmd_draft_reply(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    draft = client.draft_reply(
        args.topic_id,
        args.body,
        reply_to_post_number=args.reply_to,
        citations=args.cite or [],
    )
    if args.json:
        print(json.dumps(draft.to_dict(), indent=2))
    else:
        print(draft.rendered_markdown())
    return 0


def _cmd_post(args: argparse.Namespace) -> int:
    client = _client_from_args(args, operator=bool(args.yes))
    res = client.create_post(
        args.topic_id,
        args.body,
        reply_to_post_number=args.reply_to,
        approval_id=args.approval_id or "",
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_create_topic(args: argparse.Namespace) -> int:
    client = _client_from_args(args, operator=bool(args.yes))
    res = client.create_topic(
        args.title,
        args.body,
        category_slug=args.category or "",
        tags=args.tags or [],
        approval_id=args.approval_id or "",
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    client = DiscourseClient.from_env(base_url=args.url)
    server = DiscourseMCPServer(client)
    return server.serve_stdio()


def _cmd_webhook_serve(args: argparse.Namespace) -> int:
    secret = (args.secret or os.environ.get("AWDISCOURSE_WEBHOOK_SECRET", "")).strip()
    if not secret:
        print(
            "awdiscourse webhook serve: AWDISCOURSE_WEBHOOK_SECRET (or --secret) is required.",
            file=sys.stderr,
        )
        return 2
    forwarder = None
    flux_url = (args.flux_url or os.environ.get("AITHER_FLUX_URL", "")).strip()
    if flux_url:
        token = os.environ.get("AITHER_FLUX_TOKEN", "")
        forwarder = FluxForwarder(flux_url, bearer_token=token)

    def _on_event(ev: Any) -> Any:
        if forwarder is not None:
            return forwarder.send(ev)
        return {"logged": True}

    srv = WebhookServer(args.host, args.port, secret=secret, on_event=_on_event)
    addr = srv.server_address
    print(f"awdiscourse-webhook listening on http://{addr[0]}:{addr[1]}/webhook", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


def _cmd_oidc_config(args: argparse.Namespace) -> int:
    cfg = OidcConfig(
        hostname=args.hostname,
        issuer=args.issuer,
        client_id=args.client_id,
        enable_local_logins=bool(args.enable_local_logins),
    )
    settings = build_discourse_oidc_settings(cfg, groups_claim=args.groups_claim)
    out: dict[str, Any] = {
        "oidc_config": cfg.to_dict(),
        "discourse_site_settings": settings,
    }
    if args.ensure_identity_url:
        internal_secret = os.environ.get("AITHER_INTERNAL_SECRET", "").strip()
        client_secret = os.environ.get("DISCOURSE_OIDC_CLIENT_SECRET", "").strip()
        out["ensure_result"] = ensure_oidc_client(
            args.ensure_identity_url,
            internal_secret=internal_secret,
            client_id=args.client_id,
            client_secret=client_secret,
            redirect_uris=[cfg.callback_url()],
        )
    print(json.dumps(out, indent=2))
    return 0


def _cmd_bootstrap_admin(args: argparse.Namespace) -> int:
    res = bootstrap_container(
        container=args.container,
        engine=args.engine,
        hostname=args.hostname,
        email=args.email,
        username=args.username,
        name=args.name or args.username,
        title=args.title,
        env_file=args.env_file,
        oidc_issuer=args.oidc_issuer,
        oidc_client_id=args.oidc_client_id,
        oidc_button_name=args.oidc_button_name,
        enable_local_logins=bool(args.enable_local_logins),
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_backup_pg(args: argparse.Namespace) -> int:
    res = backup_postgres(
        container=args.container,
        engine=args.engine,
        database=args.database,
        user=args.user,
        backup_dir=args.backup_dir,
        retain_days=args.retain_days,
        status_url=args.status_url,
        verify_status=not bool(args.no_status_check),
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_quadlet_render(args: argparse.Namespace) -> int:
    bundle = render_quadlets(
        hostname=args.hostname,
        developer_emails=args.admin_email,
        mode=args.mode,
        listen_port=args.port,
        network_name=args.network,
        oidc_issuer=args.oidc_issuer,
        oidc_client_id=args.oidc_client_id,
        smtp_host=args.smtp_host,
        smtp_port=args.smtp_port,
        data_root=args.data_root,
    )
    if args.out:
        written = bundle.write(args.out)
        print(json.dumps({"written": [str(p) for p in written], "mode": bundle.mode}, indent=2))
    else:
        for name, content in sorted(bundle.files.items()):
            print(f"=== {name} ===")
            print(content)
    return 0


def _cmd_signx_serve(args: argparse.Namespace) -> int:
    secret = (
        args.secret
        or os.environ.get("AWDISCOURSE_SIGNX_SECRET", "")
        or os.environ.get("SIGNX_WEBHOOK_SECRET", "")
        or os.environ.get("AWDISCOURSE_WEBHOOK_SECRET", "")
    ).strip()
    if not secret:
        print(
            "awdiscourse signx serve: AWDISCOURSE_SIGNX_SECRET (or --secret) is required.",
            file=sys.stderr,
        )
        return 2
    discourse_client = None
    if getattr(args, "url", None) or os.environ.get("AWDISCOURSE_URL", "").strip():
        discourse_client = _client_from_args(args)
    srv = SignXWebhookServer(
        args.host,
        args.port,
        secret=secret,
        receipt_dir=args.receipt_dir or None,
        discourse_client=discourse_client,
        discourse_approval_id=args.discourse_approval_id or "",
    )
    addr = srv.server_address
    print(
        f"awdiscourse-signx listening on http://{addr[0]}:{addr[1]}/webhook/sign-x-line",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


def _cmd_signx_oidc_config(args: argparse.Namespace) -> int:
    settings = build_signx_oidc_settings(
        hostname=args.hostname,
        issuer=args.issuer,
        client_id=args.client_id,
    )
    print(json.dumps(settings, indent=2))
    return 0


def _load_access_review(path_str: str) -> tuple[dict[str, Any], bool, bool]:
    """Load optional access-review JSON; returns ``(doc, supplied, readable)``."""
    raw = (path_str or "").strip()
    if not raw:
        return (
            {
                "ok": None,
                "status": "NOT_PROVIDED",
                "revoked_users": [],
                "checks": [],
            },
            False,
            True,
        )
    path = Path(raw)
    if not path.is_file():
        return (
            {
                "ok": None,
                "status": "UNREADABLE",
                "error": f"access-review file not found: {path}",
                "revoked_users": [],
                "checks": [],
            },
            True,
            False,
        )
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("access-review JSON must be an object")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return (
            {
                "ok": None,
                "status": "UNREADABLE",
                "error": f"Failed to parse access-review {path}: {exc}",
                "revoked_users": [],
                "checks": [],
            },
            True,
            False,
        )
    return doc, True, True


def _run_safeguards_checks(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    egress = verify_egress_lock(args.awwall_policy)
    seal_res: dict[str, Any] | None = None
    if args.seal_dir:
        seal_res = verify_seal_evidence(args.seal_dir, expect_key=args.expect_key or None)
    access_review, access_supplied, access_readable = _load_access_review(
        getattr(args, "access_review_json", "")
    )

    unreadable = (
        not egress.get("readable", False)
        or (seal_res is not None and not seal_res.get("readable", False))
        or not access_readable
    )
    passed = (
        not unreadable
        and bool(egress.get("ok"))
        and (seal_res is None or bool(seal_res.get("ok")))
        and (not access_supplied or access_review.get("ok") is True)
    )
    payload: dict[str, Any] = {
        "ok": passed,
        "readable": not unreadable,
        "egress": egress,
        "seal": seal_res,
        "access_review": access_review,
    }
    if unreadable:
        return 2, payload
    return (0 if passed else 1), payload


def _cmd_safeguards_verify(args: argparse.Namespace) -> int:
    code, payload = _run_safeguards_checks(args)
    if args.out and payload["readable"]:
        report_md = compile_annual_report(
            firm_name=args.firm,
            period=args.period,
            access_review=payload["access_review"],
            egress_check=payload["egress"],
            seal_status=payload["seal"],
        )
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_md, encoding="utf-8")
        payload["report_path"] = str(out_path)

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status_word = "UNREADABLE" if code == 2 else ("PASS" if code == 0 else "FAIL")
        print(f"awdiscourse safeguards verify: {status_word}")
        if payload["egress"].get("error"):
            print(f"  egress error: {payload['egress']['error']}", file=sys.stderr)
        else:
            print(
                f"  egress rules={payload['egress'].get('rule_count', 0)} "
                f"allow_failures={len(payload['egress'].get('allow_failures', []))} "
                f"denied_violations={len(payload['egress'].get('denied_violations', []))}"
            )
        if payload["seal"] is not None:
            print(f"  seal ok={payload['seal'].get('ok')} error={payload['seal'].get('error', '')}")
        if payload["access_review"].get("error"):
            print(f"  access-review error: {payload['access_review']['error']}", file=sys.stderr)
    return code


def _cmd_safeguards_report(args: argparse.Namespace) -> int:
    code, payload = _run_safeguards_checks(args)
    if code == 2:
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            err = (
                payload["egress"].get("error")
                or (payload["seal"] or {}).get("error")
                or payload["access_review"].get("error")
                or "error"
            )
            print(f"awdiscourse safeguards report: {err}", file=sys.stderr)
        return 2

    overall_ok = bool(payload["ok"])
    report_md = compile_annual_report(
        firm_name=args.firm,
        period=args.period,
        access_review=payload["access_review"],
        egress_check=payload["egress"],
        seal_status=payload["seal"],
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_md, encoding="utf-8")
        if args.json:
            print(json.dumps({"ok": overall_ok, "report_path": str(out_path)}, indent=2))
        else:
            print(f"Wrote FTC §314.4 report to {out_path}")
    elif args.json:
        print(json.dumps({"ok": overall_ok, "report_markdown": report_md}, indent=2))
    else:
        print(report_md)
    return 0 if overall_ok else 1


def self_test() -> int:
    """Run a hermetic end-to-end verification against an in-process mock Discourse server."""
    posts_created: list[dict[str, Any]] = []

    class _MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/about.json"):
                self._send(
                    200,
                    {
                        "about": {
                            "title": "Mock Forum",
                            "description": "Self-test",
                            "version": "2026.12",
                            "stats": {"topics_count": 1, "posts_count": 2, "users_count": 3},
                        }
                    },
                )
            elif self.path.startswith("/categories.json"):
                cats = [{"id": 5, "name": "RFCs", "slug": "rfcs", "topic_count": 1}]
                self._send(200, {"category_list": {"categories": cats}})
            elif self.path.startswith("/latest.json"):
                topics = [
                    {
                        "id": 42,
                        "title": "Adopt OIDC",
                        "slug": "adopt-oidc",
                        "category_id": 5,
                        "posts_count": 2,
                        "views": 99,
                    }
                ]
                self._send(200, {"topic_list": {"topics": topics}})
            elif self.path.startswith("/t/42.json"):
                post = {
                    "id": 100,
                    "post_number": 1,
                    "username": "alice",
                    "created_at": "2026-12-08T00:00:00Z",
                    "cooked": "<p>Use core OIDC.</p>",
                    "trust_level": 3,
                }
                self._send(
                    200,
                    {
                        "id": 42,
                        "title": "Adopt OIDC",
                        "slug": "adopt-oidc",
                        "category_id": 5,
                        "posts_count": 1,
                        "post_stream": {"posts": [post]},
                    },
                )
            elif self.path.startswith("/search.json"):
                self._send(
                    200,
                    {
                        "topics": [{"id": 42, "title": "Adopt OIDC", "slug": "adopt-oidc"}],
                        "posts": [
                            {
                                "id": 100,
                                "topic_id": 42,
                                "post_number": 1,
                                "username": "alice",
                                "blurb": "Use core OIDC.",
                            }
                        ],
                    },
                )
            else:
                self._send(404, {"errors": ["not found"]})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            posts_created.append(body)
            self._send(200, {"id": 101, "topic_id": body.get("topic_id", 42), "post_number": 2})

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"

    secret = "test-webhook-secret-9999"
    wh = WebhookServer("127.0.0.1", 0, secret=secret)
    wt = threading.Thread(target=wh.serve_forever, daemon=True)
    wt.start()
    wh_url = f"http://127.0.0.1:{wh.server_address[1]}/webhook"

    try:
        client = DiscourseClient(
            base_url,
            api_key="test-key",
            api_username="bot",
            write_gate=WriteGate(allow_categories=frozenset()),
        )
        assert client.about().title == "Mock Forum"
        assert client.categories()[0].slug == "rfcs"
        assert client.latest_topics()[0].id == 42
        assert client.search("oidc")[0].topic_id == 42
        draft = client.draft_reply(42, "Looks solid.")
        assert not draft.published and base_url in draft.rendered_markdown()

        # Fail-closed write gate must refuse unapproved posts
        refused = False
        try:
            client.create_post(42, "Uninvited reply")
        except WriteGateDenied:
            refused = True
        assert refused, "WriteGate failed to refuse unapproved post"
        assert len(posts_created) == 0

        # Explicit approval_id permits the write
        posted = client.create_post(42, "Approved reply", approval_id="dec-selftest-001")
        assert posted["post"]["id"] == 101 and len(posts_created) == 1

        # MCP server protocol check
        mcp = DiscourseMCPServer(client)
        init_res = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_res and init_res["result"]["serverInfo"]["name"] == "awdiscourse"
        list_res = mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_res and len(list_res["result"]["tools"]) >= 8
        call_res = mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "discourse_search", "arguments": {"query": "oidc"}},
        })
        assert call_res and not call_res["result"]["isError"]

        # Webhook HMAC accept & reject
        payload = json.dumps(
            {
                "post": {
                    "id": 100,
                    "topic_id": 42,
                    "post_number": 1,
                    "username": "alice",
                    "topic_title": "Adopt OIDC",
                    "cooked": "<p>hi</p>",
                }
            }
        ).encode("utf-8")
        good_req = urllib.request.Request(
            wh_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Discourse-Event-Type": "post",
                "X-Discourse-Event": "post_created",
                "X-Discourse-Event-Id": "evt-1",
                "X-Discourse-Instance": base_url,
                "X-Discourse-Event-Signature": compute_signature(payload, secret),
            },
            method="POST",
        )
        with urllib.request.urlopen(good_req, timeout=5) as resp:
            assert resp.status == 200
        assert len(wh.received) == 1 and wh.received[0].verified

        bad_req = urllib.request.Request(
            wh_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Discourse-Event-Signature": "sha256=deadbeef",
            },
            method="POST",
        )
        bad_rejected = False
        try:
            urllib.request.urlopen(bad_req, timeout=5)
        except urllib.error.HTTPError as exc:
            bad_rejected = exc.code == 403
        assert bad_rejected, "WebhookServer failed to reject tampered signature"

        # OIDC & Quadlet generation check
        oidc_map = build_discourse_oidc_settings(
            OidcConfig(
                hostname="forums.example.com",
                issuer="https://idp.example.com/identity",
                client_id="awdiscourse-forums",
            )
        )
        assert oidc_map["openid_connect_enabled"] is True
        with tempfile.TemporaryDirectory(prefix="awdiscourse-st-") as td:
            bundle = render_quadlets(
                hostname="forums.example.com",
                developer_emails="admin@example.com",
            )
            written = bundle.write(td)
            assert any(Path(p).name == "aither-discourse.container" for p in written)

        print("awdiscourse self-test: PASS (client, write-gate, mcp, hmac-webhook, oidc, quadlets)")
        return 0
    finally:
        wh.shutdown()
        httpd.shutdown()
        httpd.server_close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awdiscourse",
        description="Aither World Discourse CLI & MCP server.",
    )
    p.add_argument("--url", help="Discourse base URL (defaults to AWDISCOURSE_URL)")
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--self-test", action="store_true", help="Run hermetic end-to-end self-test")
    sub = p.add_subparsers(dest="command")

    p_st = sub.add_parser("self-test", help="Run hermetic end-to-end self-test")
    p_st.set_defaults(func=lambda _a: self_test())

    p_info = sub.add_parser("info", help="Fetch site metadata and stats")
    p_info.add_argument("--probe-mcp", action="store_true")
    p_info.set_defaults(func=_cmd_info)

    p_cat = sub.add_parser("categories", help="List categories")
    p_cat.add_argument("--json", action="store_true")
    p_cat.set_defaults(func=_cmd_categories)

    p_lat = sub.add_parser("latest", help="List latest topics")
    p_lat.add_argument("--category", default=None)
    p_lat.add_argument("--page", type=int, default=0)
    p_lat.add_argument("--limit", type=int, default=20)
    p_lat.add_argument("--json", action="store_true")
    p_lat.set_defaults(func=_cmd_latest)

    p_top = sub.add_parser("topic", help="Read one topic and its posts")
    p_top.add_argument("topic_id", type=int)
    p_top.add_argument("--limit", type=int, default=30)
    p_top.add_argument("--json", action="store_true")
    p_top.set_defaults(func=_cmd_topic)

    p_s = sub.add_parser("search", help="Search topics and posts")
    p_s.add_argument("query")
    p_s.add_argument("--page", type=int, default=1)
    p_s.add_argument("--limit", type=int, default=20)
    p_s.add_argument("--json", action="store_true")
    p_s.set_defaults(func=_cmd_search)

    p_dr = sub.add_parser("draft-reply", help="Compose a cited reply without publishing")
    p_dr.add_argument("topic_id", type=int)
    p_dr.add_argument("--body", required=True)
    p_dr.add_argument("--reply-to", type=int, default=None)
    p_dr.add_argument("--cite", action="append", default=[])
    p_dr.add_argument("--json", action="store_true")
    p_dr.set_defaults(func=_cmd_draft_reply)

    p_post = sub.add_parser("post", help="Publish a reply (fail-closed behind WriteGate)")
    p_post.add_argument("topic_id", type=int)
    p_post.add_argument("--body", required=True)
    p_post.add_argument("--reply-to", type=int, default=None)
    p_post.add_argument("--approval-id", default="")
    p_post.add_argument("--yes", action="store_true", help="Explicit operator approval")
    p_post.set_defaults(func=_cmd_post)

    p_ct = sub.add_parser("create-topic", help="Create a topic (fail-closed behind WriteGate)")
    p_ct.add_argument("--title", required=True)
    p_ct.add_argument("--body", required=True)
    p_ct.add_argument("--category", default="")
    p_ct.add_argument("--tag", dest="tags", action="append", default=[])
    p_ct.add_argument("--approval-id", default="")
    p_ct.add_argument("--yes", action="store_true", help="Explicit operator approval")
    p_ct.set_defaults(func=_cmd_create_topic)

    p_mcp = sub.add_parser("mcp", help="Run stdio JSON-RPC MCP server")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_wh = sub.add_parser("webhook", help="HMAC-verified Discourse webhook listener")
    wh_sub = p_wh.add_subparsers(dest="webhook_cmd")
    p_whs = wh_sub.add_parser("serve", help="Start webhook HTTP listener")
    p_whs.add_argument("--host", default="127.0.0.1")
    p_whs.add_argument("--port", type=int, default=8378)
    p_whs.add_argument("--secret", default="")
    p_whs.add_argument("--flux-url", default="")
    p_whs.set_defaults(func=_cmd_webhook_serve)

    p_oidc = sub.add_parser(
        "oidc-config",
        help="Render Discourse core OIDC settings and optionally register client",
    )
    p_oidc.add_argument("--hostname", required=True)
    p_oidc.add_argument("--issuer", default="https://idp.aitherium.com/identity")
    p_oidc.add_argument("--client-id", default="awdiscourse-forums")
    p_oidc.add_argument("--groups-claim", default="roles")
    p_oidc.add_argument("--enable-local-logins", action="store_true")
    p_oidc.add_argument("--ensure-identity-url", default="")
    p_oidc.set_defaults(func=_cmd_oidc_config)

    p_ba = sub.add_parser(
        "bootstrap-admin",
        help="Bootstrap Discourse admin account + core OIDC via stdin (zero secrets on argv)",
    )
    p_ba.add_argument("--container", default="aither-discourse")
    p_ba.add_argument("--engine", choices=("podman", "docker"), default="podman")
    p_ba.add_argument("--hostname", required=True)
    p_ba.add_argument("--email", required=True)
    p_ba.add_argument("--username", required=True)
    p_ba.add_argument("--name", default="")
    p_ba.add_argument("--title", default="Aitherium Community")
    p_ba.add_argument("--env-file", default="/etc/aither/aither-discourse.env")
    p_ba.add_argument("--oidc-issuer", default="https://idp.aitherium.com/identity")
    p_ba.add_argument("--oidc-client-id", default="awdiscourse-forums")
    p_ba.add_argument("--oidc-button-name", default="Aitherium")
    p_ba.add_argument("--enable-local-logins", action="store_true")
    p_ba.set_defaults(func=_cmd_bootstrap_admin)

    p_bk = sub.add_parser("backup-pg", help="Dump Discourse Postgres to gzipped backup, prune old dumps, and verify /srv/status")
    p_bk.add_argument("--container", default="aither-discourse-pg")
    p_bk.add_argument("--engine", choices=("podman", "docker"), default="podman")
    p_bk.add_argument("--database", default="discourse")
    p_bk.add_argument("--user", default="discourse")
    p_bk.add_argument("--backup-dir", default="/var/lib/aither/backups/discourse")
    p_bk.add_argument("--retain-days", type=int, default=14)
    p_bk.add_argument("--status-url", default="https://forums.aitherium.com/srv/status")
    p_bk.add_argument("--no-status-check", action="store_true")
    p_bk.set_defaults(func=_cmd_backup_pg)

    p_q = sub.add_parser("quadlet-render", help="Render sovereign Podman Quadlets for Discourse")
    p_q.add_argument("--hostname", required=True)
    p_q.add_argument("--admin-email", required=True)
    p_q.add_argument("--mode", choices=("standalone", "shared-infra"), default="standalone")
    p_q.add_argument("--port", type=int, default=8377)
    p_q.add_argument("--network", default="discourse.network")
    p_q.add_argument("--oidc-issuer", default="https://idp.aitherium.com/identity")
    p_q.add_argument("--oidc-client-id", default="awdiscourse-forums")
    p_q.add_argument("--smtp-host", default="host.docker.internal")
    p_q.add_argument("--smtp-port", type=int, default=1025)
    p_q.add_argument("--data-root", default="/var/lib/aither/discourse")
    p_q.add_argument("--out", default="")
    p_q.set_defaults(func=_cmd_quadlet_render)

    p_sx = sub.add_parser("signx", help="sign-x-line HMAC webhook receiver and OIDC helpers")
    sx_sub = p_sx.add_subparsers(dest="signx_cmd")
    p_sxs = sx_sub.add_parser("serve", help="Start sign-x-line webhook HTTP listener")
    p_sxs.add_argument("--host", default="127.0.0.1")
    p_sxs.add_argument("--port", type=int, default=8379)
    p_sxs.add_argument("--secret", default="")
    p_sxs.add_argument("--receipt-dir", default="")
    p_sxs.add_argument("--discourse-approval-id", default="")
    p_sxs.set_defaults(func=_cmd_signx_serve)

    p_sxo = sx_sub.add_parser("oidc-config", help="Render sign-x-line OIDC RP settings")
    p_sxo.add_argument("--hostname", required=True)
    p_sxo.add_argument("--issuer", required=True)
    p_sxo.add_argument("--client-id", default="sign-x-line")
    p_sxo.set_defaults(func=_cmd_signx_oidc_config)

    p_sg = sub.add_parser("safeguards", help="FTC 16 CFR §314.4 safeguards checks and reporting")
    sg_sub = p_sg.add_subparsers(dest="safeguards_cmd")
    p_sgv = sg_sub.add_parser("verify", help="Verify fail-closed awwall egress and optional seal")
    p_sgv.add_argument("--awwall-policy", required=True)
    p_sgv.add_argument("--seal-dir", default="")
    p_sgv.add_argument("--expect-key", default="")
    p_sgv.add_argument("--access-review-json", default="")
    p_sgv.add_argument("--firm", default="Accounting Firm")
    p_sgv.add_argument("--period", default="2026")
    p_sgv.add_argument("--out", default="")
    p_sgv.add_argument("--json", action="store_true")
    p_sgv.set_defaults(func=_cmd_safeguards_verify)

    p_sgr = sg_sub.add_parser("report", help="Compile FTC 16 CFR §314.4(i) annual report")
    p_sgr.add_argument("--firm", required=True)
    p_sgr.add_argument("--period", required=True)
    p_sgr.add_argument("--awwall-policy", required=True)
    p_sgr.add_argument("--seal-dir", default="")
    p_sgr.add_argument("--expect-key", default="")
    p_sgr.add_argument("--access-review-json", default="")
    p_sgr.add_argument("--out", default="")
    p_sgr.add_argument("--json", action="store_true")
    p_sgr.set_defaults(func=_cmd_safeguards_report)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "self_test", False):
        return self_test()
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return int(args.func(args))
    except (WriteGateDenied, DiscourseError, ValueError, RuntimeError) as exc:
        print(f"awdiscourse: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
