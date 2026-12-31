"""Black-box acceptance & FTC 16 CFR §314.4 verification tests (M4).

Hermetic offline verification covering:
1. Doikayt.org x AitherOS SMB accounting bundle artifacts on disk.
2. sign-x-line HMAC-SHA256 webhook server, OIDC RP config, Decision Card,
   .anb receipt, and fail-closed Discourse WriteGate logging.
3. FTC 16 CFR §314.4(c)(1) April seasonal roll-off & ZeroAuthy OIDC revocation.
4. FTC §314.4(d)(1) awwall fail-closed egress denial & CLI exit codes.
5. awbrain survival across seasonal roll-off & awseal Ed25519 §314.4(i) verification.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
BUNDLE_DIR = REPO_ROOT / ".DEPLOYMENT" / "standalone" / "doikayt-smb-accounting"
_AWDISCOURSE_PKG = REPO_ROOT / "AitherOS" / "packages" / "awdiscourse"
_AWWALL_PKG = REPO_ROOT / "AitherOS" / "packages" / "awwall"

# Support running `pytest` standalone against `AitherOS/packages/awdiscourse` without
# requiring callers to pre-populate PYTHONPATH with every sibling monorepo package.
for _sibling in (
    REPO_ROOT / "AitherOS" / "packages" / "awbrain",
    REPO_ROOT / "AitherOS" / "packages" / "awrise",
    REPO_ROOT / "AitherOS" / "packages" / "awrouter",
    REPO_ROOT / "AitherOS" / "packages" / "awseal",
    _AWWALL_PKG,
    REPO_ROOT / "awdk",
):
    if _sibling.is_dir() and str(_sibling) not in sys.path:
        sys.path.insert(0, str(_sibling))

yaml = pytest.importorskip("yaml")
awbrain_engine = pytest.importorskip("awbrain.engine")
awbrain_harvest = awbrain_engine.harvest
awbrain_verify = awbrain_engine.verify

from awdiscourse.cli import main as cli_main  # noqa: E402
from awdiscourse.client import DiscourseClient  # noqa: E402
from awdiscourse.gate import WriteGate, WriteGateDenied  # noqa: E402
from awdiscourse.models import OidcConfig  # noqa: E402
from awdiscourse.oidc import build_discourse_oidc_settings  # noqa: E402
from awdiscourse.quadlet import render_quadlets  # noqa: E402
from awdiscourse.safeguards import (  # noqa: E402
    compile_annual_report,
    revoke_zeroauthy_user,
    verify_egress_lock,
    verify_oidc_revocation,
    verify_seal_evidence,
)
from awdiscourse.signx import (  # noqa: E402
    DEFAULT_MAX_BODY_BYTES,
    SIGNX_ROLES_CLAIM,
    SignXWebhookServer,
    build_signx_decision_card,
    build_signx_oidc_settings,
    compute_signx_signature,
    log_signx_event_to_discourse,
    parse_signx_event,
)

awrise_store = pytest.importorskip("awrise.store")
awrise_validate_record = awrise_store.validate_record
awrouter_cli = pytest.importorskip("awrouter.cli")
awrouter_load_config = awrouter_cli.load_config
awrouter_resolver = pytest.importorskip("awrouter.resolver")
RefusalError = awrouter_resolver.RefusalError
Resolver = awrouter_resolver.Resolver
awseal_keys = pytest.importorskip("awseal.keys")
awseal_seal = pytest.importorskip("awseal.seal")
AwwallPolicy = pytest.importorskip("awwall").Policy
adk_decisions = pytest.importorskip("adk.decisions.store")
DecisionCard = adk_decisions.DecisionCard
DecisionStore = adk_decisions.DecisionStore


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    pp = os.pathsep.join([str(_AWDISCOURSE_PKG), str(_AWWALL_PKG)])
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{pp}{os.pathsep}{existing}" if existing else pp
    return env


def _is_loopback_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in ("http", "https") and parsed.hostname in (
        "127.0.0.1",
        "localhost",
        "::1",
    )


# --------------------------------------------------------------------------- #
# 1. Bundle artifact & contract validation (against real M2 files on disk)
# --------------------------------------------------------------------------- #


_SKIP_NO_BUNDLE = pytest.mark.skipif(
    not BUNDLE_DIR.is_dir(),
    reason="monorepo doikayt-smb-accounting deployment bundle not present in standalone checkout",
)


@_SKIP_NO_BUNDLE
def test_bundle_discourse_quadlets_match_render_quadlets():
    expected = render_quadlets(
        hostname="portal.firm.example",
        developer_emails="admin@firm.example",
        mode="standalone",
        listen_port=8377,
        network_name="discourse.network",
        oidc_issuer="https://auth.firm.example",
        oidc_client_id="awdiscourse-forums",
    )
    quadlets_dir = BUNDLE_DIR / "quadlets"
    rendered_names = (
        "discourse.network",
        "aither-discourse-pg.container",
        "aither-discourse-valkey.container",
        "aither-discourse.container",
        "aither-discourse.env.example",
    )
    for name in rendered_names:
        disk_text = (quadlets_dir / name).read_text(encoding="utf-8")
        assert disk_text == expected.files[name], f"Drift in {name}"

    ca_dropin = quadlets_dir / "aither-discourse.container.d" / "10-ca-trust.conf"
    assert ca_dropin.is_file()
    dropin_text = ca_dropin.read_text(encoding="utf-8")
    assert "SSL_CERT_FILE=" in dropin_text
    assert "aither-zeroauthy.service" in dropin_text


@_SKIP_NO_BUNDLE
def test_bundle_zeroauthy_quadlet_containerfiles_and_compose():
    quadlets_dir = BUNDLE_DIR / "quadlets"
    za_text = (quadlets_dir / "aither-zeroauthy.container").read_text(encoding="utf-8")
    assert "Image=ghcr.io/occupysaas/zeroauthy:1.0.0-rc.3.2" in za_text
    assert "User=1000:1000" in za_text
    assert "/etc/zeroauthy/master.key:ro" in za_text
    assert "/etc/zeroauthy/seed.yaml:ro" in za_text
    assert "ZEROAUTHY_SERVER__SYSTEM_HOST=" in za_text
    assert "ZEROAUTHY_SERVER__TLS_" in za_text

    bridge_cf = BUNDLE_DIR / "Containerfile.bridge"
    router_cf = BUNDLE_DIR / "Containerfile.router"
    assert bridge_cf.is_file()
    assert router_cf.is_file()
    bridge_text = bridge_cf.read_text(encoding="utf-8")
    router_text = router_cf.read_text(encoding="utf-8")
    assert "COPY AitherOS/packages/awdiscourse" in bridge_text
    assert "COPY AitherOS/packages/awwall" in bridge_text
    assert "--no-deps" in bridge_text
    assert "COPY AitherOS/packages/awrouter" in router_text
    assert (REPO_ROOT / "AitherOS" / "packages" / "awdiscourse").is_dir()
    assert (REPO_ROOT / "AitherOS" / "packages" / "awwall").is_dir()
    assert (REPO_ROOT / "AitherOS" / "packages" / "awrouter").is_dir()

    compose_text = (BUNDLE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    compose = yaml.safe_load(compose_text)
    assert isinstance(compose, dict)
    services = compose.get("services") or {}
    for svc_name in (
        "zeroauthy",
        "discourse-pg",
        "discourse-valkey",
        "discourse",
        "awrouter",
        "awdiscourse-webhooks",
        "awdiscourse-signx",
        "sign-x-line",
        "awwall-check",
    ):
        assert svc_name in services

    assert services["zeroauthy"]["image"] == "ghcr.io/occupysaas/zeroauthy:1.0.0-rc.3.2"
    for svc_name, svc in services.items():
        for port_spec in svc.get("ports") or []:
            assert str(port_spec).startswith("127.0.0.1:"), (
                f"{svc_name} port {port_spec!r} must bind to 127.0.0.1"
            )

    # Zero hardcoded factory-default secrets: ${VAR:-...} is forbidden on secret vars.
    default_expr_re = re.compile(r"\$\{([A-Z0-9_]+):-([^}]+)\}")
    for svc_name, svc in services.items():
        env_map = svc.get("environment") or {}
        if isinstance(env_map, dict):
            for env_key, env_val in env_map.items():
                if any(tok in env_key for tok in ("PASSWORD", "SECRET", "API_KEY")):
                    val_str = str(env_val)
                    assert not default_expr_re.search(val_str), (
                        f"{svc_name}.{env_key} uses forbidden :- default: {val_str!r}"
                    )
                    assert ":?" in val_str, (
                        f"{svc_name}.{env_key} must require env var via :?"
                    )


@_SKIP_NO_BUNDLE
def test_bundle_zeroauthy_seed_and_discourse_oidc_settings():
    seed_text = (BUNDLE_DIR / "zeroauthy" / "seed.yaml.example").read_text(encoding="utf-8")
    non_comment_lines = "\n".join(
        line for line in seed_text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "<HOST>" not in non_comment_lines
    assert "${" not in non_comment_lines
    seed = yaml.safe_load(seed_text)
    tenants = seed.get("tenants") or []
    assert len(tenants) == 1
    tenant = tenants[0]

    domains = tenant.get("domains") or []
    assert any(d.endswith(".firm.example") for d in domains)

    clients = {c["client_id"]: c for c in (tenant.get("clients") or [])}
    assert {"awdiscourse-forums", "sign-x-line", "aw-ops-m2m"} <= set(clients)
    for cid in ("awdiscourse-forums", "sign-x-line"):
        for cb in clients[cid]["callbacks"]:
            assert ".firm.example/" in cb

    grants = {g["client_id"]: g for g in (tenant.get("client_grants") or [])}
    assert "aw-ops-m2m" in grants
    m2m_scopes = set(grants["aw-ops-m2m"]["scopes"])
    assert {"read:role_members", "delete:role_members"} <= m2m_scopes

    roles = {r["name"] for r in (tenant.get("roles") or [])}
    assert {
        "firm-partner",
        "staff-preparer",
        "seasonal-preparer",
        "client-portal-user",
    } <= roles

    actions = tenant.get("actions") or []
    assert any(
        "https://doikayt.org/claims/roles" in str(a.get("code", ""))
        and any(t.get("id") == "post-login" for t in (a.get("supported_triggers") or []))
        for a in actions
    )

    oidc_doc = json.loads(
        (BUNDLE_DIR / "discourse" / "oidc-settings.json").read_text(encoding="utf-8")
    )
    expected_settings = build_discourse_oidc_settings(
        OidcConfig(
            hostname="portal.firm.example",
            issuer="https://auth.firm.example",
            client_id="awdiscourse-forums",
        ),
        groups_claim=SIGNX_ROLES_CLAIM,
    )
    disk_settings = oidc_doc["discourse_site_settings"]
    assert disk_settings == expected_settings
    assert disk_settings["enable_local_logins"] is False
    assert disk_settings["openid_connect_use_pkce"] is True
    assert disk_settings["openid_connect_groups_claim"] == SIGNX_ROLES_CLAIM


@_SKIP_NO_BUNDLE
def test_bundle_awrouter_two_tier_profiles_and_context_refusal():
    tier_a_path = BUNDLE_DIR / "awrouter" / "tier-a-cpu.json"
    tier_b_path = BUNDLE_DIR / "awrouter" / "tier-b-gpu.json"

    reg_a, fallbacks_a = awrouter_load_config(str(tier_a_path))
    reg_b, fallbacks_b = awrouter_load_config(str(tier_b_path))
    assert fallbacks_a == {}
    assert fallbacks_b.get("aitherzeal-35b") == "bonsai2.5-27b"

    raw_a = json.loads(tier_a_path.read_text(encoding="utf-8"))
    raw_b = json.loads(tier_b_path.read_text(encoding="utf-8"))
    for raw_cfg in (raw_a, raw_b):
        for entry in raw_cfg["backends"]:
            assert _is_loopback_url(entry["base_url"])
            assert _is_loopback_url(entry["health_url"])
            assert entry["cost_per_1k_input"] == 0.0
            assert entry["cost_per_1k_output"] == 0.0

    # Make loaded health probes hermetic after verifying load_config wired them.
    for backend in reg_a.serving("firm-assistant"):
        assert backend.health_check is not None
        backend.health_check = lambda: True
    for alias in ("firm-assistant", "heavy-doc", "bonsai2.5-27b"):
        for backend in reg_b.serving(alias):
            assert backend.health_check is not None
            backend.health_check = lambda: True

    res_a = Resolver(reg_a).resolve("firm-assistant", prompt_chars=256)
    assert res_a.backend.id == "cpu-bonsai-4b"
    assert res_a.backend.cost_per_1k_input == 0.0

    res_b_assist = Resolver(reg_b).resolve("firm-assistant", prompt_chars=256)
    assert res_b_assist.backend.id == "gpu-aitherzeal-35b"
    res_b_heavy = Resolver(reg_b).resolve("heavy-doc", prompt_chars=256)
    assert res_b_heavy.backend.id == "gpu-aitherzeal-35b"

    # Oversized prompts MUST raise RefusalError (zero silent truncation/cloud fallback).
    with pytest.raises(RefusalError):
        Resolver(reg_a).resolve("firm-assistant", prompt_chars=40_000)
    with pytest.raises(RefusalError):
        Resolver(reg_b).resolve("heavy-doc", prompt_chars=200_000)


@_SKIP_NO_BUNDLE
def test_bundle_awrise_schedules_validate():
    doc = json.loads(
        (BUNDLE_DIR / "awrise" / "safeguards-schedules.json").read_text(encoding="utf-8")
    )
    jobs = doc.get("jobs") or {}
    assert {"access-review", "retention-check", "safeguards-verify"} <= set(jobs)
    for name, spec in jobs.items():
        validated = awrise_validate_record(name, spec)
        assert validated["enabled"] is True
        assert validated["report"]["relay"] == "#decisions"


# --------------------------------------------------------------------------- #
# 2. sign-x-line webhook/OIDC hook + DecisionCard + .anb + WriteGate
# --------------------------------------------------------------------------- #


class _MockDiscoursePosts:
    def __init__(self) -> None:
        self.posts: list[dict[str, Any]] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/posts.json":
                    parent.posts.append(body)
                    raw = json.dumps(
                        {
                            "id": 400 + len(parent.posts),
                            "topic_id": body.get("topic_id"),
                            "post_number": len(parent.posts),
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def test_signx_webhook_server_anb_decision_card_oidc_and_writegate(tmp_path: Path):
    assert DEFAULT_MAX_BODY_BYTES == 1_048_576

    oidc = build_signx_oidc_settings(
        hostname="sign.firm.example",
        issuer="https://auth.firm.example",
    )
    assert oidc["roles_claim"] == "https://doikayt.org/claims/roles"
    assert oidc["use_pkce"] is True
    assert oidc["rp_initiated_logout"] is True
    assert oidc["redirect_uri"] == "https://sign.firm.example/auth/oidc/callback"

    mock_disc = _MockDiscoursePosts()
    receipt_dir = tmp_path / "receipts"
    secret = "signx-hmac-secret-2026"
    srv = SignXWebhookServer(
        "127.0.0.1",
        0,
        secret=secret,
        max_body_bytes=4096,
        receipt_dir=receipt_dir,
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    base = f"http://{host}:{port}"

    payload_dict = {
        "event_id": "evt-signx-101",
        "event_type": "envelope.signed",
        "document_id": "eng-2026-0042",
        "document_title": "2025 Form 1040 Engagement Letter",
        "signer_email": "client@example.com",
        "signer_name": "Jordan Client",
        "client_ref": "CLI-0042",
        "discourse_topic_id": 77,
        "signed_at": "2026-03-15T14:22:00Z",
        "sha256_digest": "a" * 64,
    }
    raw_body = json.dumps(payload_dict).encode("utf-8")
    sig = compute_signx_signature(raw_body, secret)

    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["status"] == "ok"

        # Valid signed request -> 200 + .anb receipt + DecisionCard
        req = urllib.request.Request(
            f"{base}/webhook/sign-x-line",
            data=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-SignX-Signature": sig,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            res_doc = json.loads(resp.read().decode("utf-8"))

        assert res_doc["accepted"] is True
        assert res_doc["event_id"] == "evt-signx-101"
        assert res_doc["receipt_sha256"]
        receipt_path = Path(res_doc["receipt_path"])
        assert receipt_path.is_file()
        anb_text = receipt_path.read_text(encoding="utf-8")
        assert "apiVersion: aitheros.ai/v1" in anb_text
        assert "kind: AgentNotebook" in anb_text
        assert "local_only: true" in anb_text
        assert "cloud_egress_bytes: 0" in anb_text

        # Tampered and missing signatures -> 403
        for bad_hdrs in (
            {"Content-Type": "application/json", "X-SignX-Signature": "sha256=deadbeef"},
            {"Content-Type": "application/json"},
        ):
            bad_req = urllib.request.Request(
                f"{base}/webhook/sign-x-line",
                data=raw_body,
                headers=bad_hdrs,
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(bad_req, timeout=5)
            assert exc_info.value.code == 403

        # Oversized body -> 413
        big_req = urllib.request.Request(
            f"{base}/webhook/sign-x-line",
            data=b"x" * 5000,
            headers={"Content-Type": "application/json", "X-SignX-Signature": sig},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_big:
            urllib.request.urlopen(big_req, timeout=5)
        assert exc_big.value.code == 413

        # Validate Decision Card against awdk DecisionCard.from_dict() and DecisionStore
        parsed_ev = parse_signx_event({"X-SignX-Signature": sig}, raw_body, secret=secret)
        card_dict = build_signx_decision_card(parsed_ev, state_dir=str(receipt_dir))
        card = DecisionCard.from_dict(card_dict)
        assert re.fullmatch(r"^d-[23456789abcdefghjkmnpqrstuvwxyz]{4,12}$", card.id)
        assert card.kind == "decision"
        assert card.subject == "signx:eng-2026-0042"
        assert {o.key for o in card.options} == {
            "approve_archive_engagement",
            "hold_compliance_review",
            "void_and_reissue",
        }
        store = DecisionStore(tmp_path / "decisions")
        created_card = store.create(card)
        assert created_card.id == card.id
        assert (tmp_path / "decisions" / f"{card.id}.json").is_file()
        loaded_card = store.get(card.id)
        assert loaded_card is not None
        assert loaded_card.subject == "signx:eng-2026-0042"

        # Discourse thread logging MUST fail closed without approval_id/allowlist
        client = DiscourseClient(
            mock_disc.base_url,
            api_key="disc-test-key",
            api_username="bot",
            write_gate=WriteGate(allow_categories=frozenset()),
        )
        with pytest.raises(WriteGateDenied):
            log_signx_event_to_discourse(client, parsed_ev)
        assert mock_disc.posts == []

        posted = log_signx_event_to_discourse(
            client,
            parsed_ev,
            approval_id="dec-signx-001",
            receipt_sha256=res_doc["receipt_sha256"],
        )
        assert posted["post"]["id"] == 401
        assert len(mock_disc.posts) == 1
    finally:
        srv.shutdown()
        mock_disc.close()


# --------------------------------------------------------------------------- #
# 3. FTC 16 CFR §314.4(c)(1) April seasonal roll-off (in-process HTTP mock)
# --------------------------------------------------------------------------- #


class _MockZeroAuthyAndRPs:
    """In-process ZeroAuthy Mgmt/OIDC + Discourse + sign-x-line RP mock."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.users: dict[str, dict[str, Any]] = {
            "usr_seasonal_01": {
                "blocked": False,
                "sessions_active": True,
                "refresh_active": True,
                "roles": [{"id": "rol_seasonal", "name": "seasonal-preparer"}],
            },
            "usr_empty_roles": {
                "blocked": False,
                "sessions_active": True,
                "refresh_active": True,
                "roles": [],
            },
        }
        self.token_to_user = {
            "tok_seasonal_access": "usr_seasonal_01",
            "tok_empty_access": "usr_empty_roles",
        }
        self.refresh_to_user = {
            "rt_seasonal_01": "usr_seasonal_01",
        }
        self.buggy_keep_userinfo_alive = False

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> Any:
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0:
                    return None
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def _auth_user(self) -> dict[str, Any] | None:
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Bearer "):
                    return None
                tok = auth.removeprefix("Bearer ").strip()
                uid = parent.token_to_user.get(tok)
                return parent.users.get(uid) if uid else None

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/v2/users/") and self.path.endswith("/roles"):
                    uid = self.path.split("/")[4]
                    user = parent.users.get(uid)
                    if user is None:
                        self._send(404, {"error": "not_found"})
                        return
                    parent.calls.append(("GET", self.path, None))
                    self._send(200, {"roles": list(user["roles"])})
                elif self.path == "/userinfo":
                    user = self._auth_user()
                    if user is None:
                        self._send(401, {"error": "invalid_token"})
                        return
                    if parent.buggy_keep_userinfo_alive:
                        self._send(200, {"sub": "usr_seasonal_01"})
                        return
                    if user["blocked"] or not user["sessions_active"]:
                        self._send(401, {"error": "user_revoked"})
                        return
                    self._send(
                        200,
                        {
                            "sub": "usr_seasonal_01",
                            "https://doikayt.org/claims/roles": [
                                r["name"] for r in user["roles"]
                            ],
                        },
                    )
                elif self.path == "/discourse/session/current.json":
                    user = self._auth_user()
                    if user is None or user["blocked"] or not user["sessions_active"]:
                        self._send(403, {"error": "forbidden"})
                        return
                    self._send(200, {"current_user": {"username": "seasonal-preparer"}})
                elif self.path == "/signx/api/me":
                    user = self._auth_user()
                    if user is None or user["blocked"] or not user["sessions_active"]:
                        self._send(401, {"error": "unauthorized"})
                        return
                    self._send(200, {"user": "seasonal-preparer", "role": "seasonal-preparer"})
                else:
                    self._send(404, {"error": "not_found"})

            def do_PATCH(self) -> None:  # noqa: N802
                if self.path.startswith("/api/v2/users/"):
                    uid = self.path.split("/")[4]
                    body = self._read_json()
                    parent.calls.append(("PATCH", self.path, body))
                    user = parent.users.get(uid)
                    if user is None:
                        self._send(404, {"error": "not_found"})
                        return
                    user["blocked"] = bool((body or {}).get("blocked"))
                    self._send(200, {"user_id": uid, "blocked": user["blocked"]})
                else:
                    self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path == "/oauth/token":
                    length = int(self.headers.get("Content-Length") or "0")
                    form_raw = self.rfile.read(length).decode("utf-8")
                    params = urllib.parse.parse_qs(form_raw)
                    rt = (params.get("refresh_token") or [""])[0]
                    uid = parent.refresh_to_user.get(rt)
                    user = parent.users.get(uid) if uid else None
                    if user is None or user["blocked"] or not user["refresh_active"]:
                        self._send(401, {"error": "invalid_grant"})
                        return
                    self._send(200, {"access_token": "tok_new", "token_type": "Bearer"})
                else:
                    self._send(404, {"error": "not_found"})

            def do_DELETE(self) -> None:  # noqa: N802
                parts = self.path.split("/")
                if len(parts) == 6 and parts[:4] == ["", "api", "v2", "users"]:
                    uid, resource = parts[4], parts[5]
                    user = parent.users.get(uid)
                    if user is None:
                        self._send(404, {"error": "not_found"})
                        return
                    if resource == "sessions":
                        parent.calls.append(("DELETE", self.path, None))
                        user["sessions_active"] = False
                        self._send(204, {})
                    elif resource == "refresh-tokens":
                        parent.calls.append(("DELETE", self.path, None))
                        user["refresh_active"] = False
                        self._send(204, {})
                    elif resource == "roles":
                        body = self._read_json()
                        parent.calls.append(("DELETE", self.path, body))
                        if not isinstance(body, dict) or not body.get("roles"):
                            self._send(400, {"error": "roles array required"})
                            return
                        drop_ids = set(body["roles"])
                        user["roles"] = [r for r in user["roles"] if r["id"] not in drop_ids]
                        self._send(204, {})
                    else:
                        self._send(404, {"error": "not_found"})
                else:
                    self._send(404, {"error": "not_found"})

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def test_ftc_april_seasonal_rolloff_and_empty_roles_and_negative_probe():
    mock = _MockZeroAuthyAndRPs()
    try:
        base = mock.base_url
        hdrs = {"Authorization": "Bearer tok_seasonal_access"}
        for path in ("/userinfo", "/discourse/session/current.json", "/signx/api/me"):
            req = urllib.request.Request(f"{base}{path}", headers=hdrs, method="GET")
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200

        # Active refresh token succeeds before roll-off.
        rt_req = urllib.request.Request(
            f"{base}/oauth/token",
            data=urllib.parse.urlencode(
                {"grant_type": "refresh_token", "refresh_token": "rt_seasonal_01"}
            ).encode("utf-8"),
            method="POST",
        )
        with urllib.request.urlopen(rt_req, timeout=5) as resp:
            assert resp.status == 200

        rev = revoke_zeroauthy_user(
            base,
            management_token="mgmt-m2m-token-secret",
            user_id="usr_seasonal_01",
        )
        assert rev["ok"] is True
        assert rev["roles_delete_called"] is True
        assert rev["removed_roles"] == ["rol_seasonal"]

        # Verify strict API order and JSON {"roles": [...]} payload.
        assert mock.calls == [
            ("PATCH", "/api/v2/users/usr_seasonal_01", {"blocked": True}),
            ("DELETE", "/api/v2/users/usr_seasonal_01/sessions", None),
            ("DELETE", "/api/v2/users/usr_seasonal_01/refresh-tokens", None),
            ("GET", "/api/v2/users/usr_seasonal_01/roles", None),
            ("DELETE", "/api/v2/users/usr_seasonal_01/roles", {"roles": ["rol_seasonal"]}),
        ]

        # Empty-roles branch must skip DELETE /roles (preventing HTTP 400).
        mock.calls.clear()
        empty_rev = revoke_zeroauthy_user(
            base,
            management_token="mgmt-m2m-token-secret",
            user_id="usr_empty_roles",
        )
        assert empty_rev["ok"] is True
        assert empty_rev["roles_delete_called"] is False
        assert empty_rev["removed_roles"] == []
        assert all(
            not (m == "DELETE" and p.endswith("/roles")) for m, p, _ in mock.calls
        )

        # Verify all 4 probes report revoked -> ok=True.
        probe = verify_oidc_revocation(
            userinfo_url=f"{base}/userinfo",
            token_url=f"{base}/oauth/token",
            access_token="tok_seasonal_access",
            refresh_token="rt_seasonal_01",
            client_id="awdiscourse-forums",
            client_secret="client-sec-123",
            discourse_check_url=f"{base}/discourse/session/current.json",
            signx_check_url=f"{base}/signx/api/me",
        )
        assert probe["ok"] is True
        assert len(probe["checks"]) == 4
        assert all(c["passed"] for c in probe["checks"])

        # Negative test: broken IdP still returning 200 on /userinfo MUST return ok=False.
        mock.buggy_keep_userinfo_alive = True
        broken = verify_oidc_revocation(
            userinfo_url=f"{base}/userinfo",
            token_url=f"{base}/oauth/token",
            access_token="tok_seasonal_access",
            refresh_token="rt_seasonal_01",
            discourse_check_url=f"{base}/discourse/session/current.json",
            signx_check_url=f"{base}/signx/api/me",
        )
        assert broken["ok"] is False
        ui_check = next(c for c in broken["checks"] if c["check"] == "oidc_userinfo")
        assert ui_check["status"] == 200
        assert ui_check["passed"] is False

        # Live Discourse /session/current.json returns HTTP 404 when unauthenticated/revoked;
        # verify 404 passes for /session/current.json while a typoed URL returning 404 fails closed.
        mock.buggy_keep_userinfo_alive = False
        probe_404_ok = verify_oidc_revocation(
            userinfo_url=f"{base}/userinfo",
            token_url=f"{base}/oauth/token",
            access_token="tok_seasonal_access",
            discourse_check_url=f"{base}/unmapped/session/current.json",
        )
        assert probe_404_ok["ok"] is True
        disc_404 = next(
            c for c in probe_404_ok["checks"] if c["check"] == "discourse_session"
        )
        assert disc_404["status"] == 404
        assert disc_404["expected_statuses"] == [401, 403, 404]
        assert disc_404["passed"] is True

        probe_404_typo = verify_oidc_revocation(
            userinfo_url=f"{base}/userinfo",
            token_url=f"{base}/oauth/token",
            access_token="tok_seasonal_access",
            discourse_check_url=f"{base}/typo-not-a-session-endpoint",
        )
        assert probe_404_typo["ok"] is False
        typo_check = next(
            c for c in probe_404_typo["checks"] if c["check"] == "discourse_session"
        )
        assert typo_check["status"] == 404
        assert typo_check["passed"] is False
    finally:
        mock.close()


# --------------------------------------------------------------------------- #
# 4. FTC §314.4(d)(1) awwall fail-closed egress denial
# --------------------------------------------------------------------------- #


@_SKIP_NO_BUNDLE
def test_ftc_awwall_fail_closed_egress_and_cli_exit_codes(tmp_path: Path):
    policy_path = BUNDLE_DIR / "awwall" / "policy.json"
    policy_data = json.loads(policy_path.read_text(encoding="utf-8"))
    policy = AwwallPolicy.from_dict(policy_data)

    for external_host in (
        "api.openai.com",
        "api.anthropic.com",
        "openrouter.ai",
        "generativelanguage.googleapis.com",
        "api.deepseek.com",
        "huggingface.co",
    ):
        allowed, rule = policy.check(external_host)
        assert allowed is False and rule is None, f"{external_host} must be denied"

    for local_host in (
        "127.0.0.1",
        "localhost",
        "::1",
        "zeroauthy",
        "aither-discourse",
        "awrouter",
        "sign-x-line",
    ):
        allowed, rule = policy.check(local_host)
        assert allowed is True and rule is not None, f"{local_host} must be allowed"

    iptables_text = policy.to_iptables_format()
    assert "iptables -P OUTPUT DROP" in iptables_text

    egress_ok = verify_egress_lock(policy_path)
    assert egress_ok["ok"] is True
    assert egress_ok["denied_violations"] == []
    assert egress_ok["allow_failures"] == []

    # CLI exit 0 on valid policy
    res_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "awdiscourse",
            "safeguards",
            "verify",
            "--awwall-policy",
            str(policy_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_cli_env(),
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    # CLI exit 1 on tampered policy allowing api.openai.com
    tampered_path = tmp_path / "tampered-policy.json"
    tampered_data = {
        "rules": [
            *policy_data["rules"],
            {
                "pattern": "api.openai.com",
                "rule_type": "exact",
                "description": "forbidden external AI host",
            },
        ]
    }
    tampered_path.write_text(json.dumps(tampered_data), encoding="utf-8")
    res_bad = subprocess.run(
        [
            sys.executable,
            "-m",
            "awdiscourse",
            "safeguards",
            "verify",
            "--awwall-policy",
            str(tampered_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_cli_env(),
        check=False,
    )
    assert res_bad.returncode == 1
    bad_json = json.loads(res_bad.stdout)
    assert bad_json["ok"] is False
    assert "api.openai.com" in bad_json["egress"]["denied_violations"]

    # CLI exit 2 on missing policy file
    res_missing = subprocess.run(
        [
            sys.executable,
            "-m",
            "awdiscourse",
            "safeguards",
            "verify",
            "--awwall-policy",
            str(tmp_path / "nonexistent-policy.json"),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_cli_env(),
        check=False,
    )
    assert res_missing.returncode == 2
    assert json.loads(res_missing.stdout)["readable"] is False


# --------------------------------------------------------------------------- #
# 5. awbrain survival & awseal receipt verification ((c)(2), (c)(7), (i))
# --------------------------------------------------------------------------- #


@_SKIP_NO_BUNDLE
def test_awbrain_survival_and_awseal_annual_report_verification(tmp_path: Path):
    # Copy sample-sops into non-dot path (awbrain skips dot-prefixed components like .DEPLOYMENT).
    sops_src = BUNDLE_DIR / "awbrain" / "sample-sops"
    sops_dir = tmp_path / "firm_sops"
    shutil.copytree(sops_src, sops_dir)
    brain_dir = tmp_path / "firm_brain"

    manifest = awbrain_harvest(sops_dir, brain_dir)
    assert manifest["sources"] >= 2
    assert manifest["claims"] >= 2

    # Simulate April roll-off in ZeroAuthy mock while verifying Company Brain survives intact.
    mock = _MockZeroAuthyAndRPs()
    try:
        rev = revoke_zeroauthy_user(
            mock.base_url,
            management_token="mgmt-m2m-token-secret",
            user_id="usr_seasonal_01",
        )
        probe = verify_oidc_revocation(
            userinfo_url=f"{mock.base_url}/userinfo",
            token_url=f"{mock.base_url}/oauth/token",
            access_token="tok_seasonal_access",
            refresh_token="rt_seasonal_01",
        )
        assert rev["ok"] is True and probe["ok"] is True
    finally:
        mock.close()

    verified_claim = awbrain_verify("24 hours", brain_dir)
    assert verified_claim["found"] is True
    assert verified_claim["evidence"]["file"]
    assert verified_claim["evidence"]["span"]
    assert verified_claim["wiki"]

    # Compile FTC §314.4(i) annual report and seal evidence directory with Ed25519 awseal.
    egress_check = verify_egress_lock(BUNDLE_DIR / "awwall" / "policy.json")
    access_review = {
        "ok": True,
        "revoked_users": [{"user_id": "usr_seasonal_01", "action": "april_rolloff", "ok": True}],
        "checks": probe["checks"],
    }
    report_md = compile_annual_report(
        firm_name="Doikayt Demo CPA LLP",
        period="2026",
        access_review=access_review,
        egress_check=egress_check,
    )
    assert "§314.4(c)(1)" in report_md
    assert "§314.4(d)(1)" in report_md
    assert "§314.4(i)" in report_md
    assert "cloud_egress_bytes: 0" in report_md

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    report_file = evidence_dir / "ftc-314-4-report-2026.md"
    report_file.write_text(report_md, encoding="utf-8")

    key_path = tmp_path / "firm-signing.key"
    awseal_keys.generate(key_path)
    pub_hex = awseal_keys.public_key_hex(path=key_path)

    seal_obj = awseal_seal.sign(evidence_dir, key_path=key_path, subject="ftc-safeguards-2026")
    awseal_seal.write(seal_obj, evidence_dir)

    seal_res = verify_seal_evidence(evidence_dir, expect_key=pub_hex)
    assert seal_res["ok"] is True
    assert seal_res["signature_ok"] is True
    assert seal_res["content_ok"] is True
    assert seal_res["key_trusted"] is True

    # CLI safeguards verify with --seal-dir and --expect-key passes (exit 0)
    assert (
        cli_main(
            [
                "safeguards",
                "verify",
                "--awwall-policy",
                str(BUNDLE_DIR / "awwall" / "policy.json"),
                "--seal-dir",
                str(evidence_dir),
                "--expect-key",
                pub_hex,
                "--json",
            ]
        )
        == 0
    )

    # Wrong expected public key MUST fail verification
    other_key_path = tmp_path / "other-signing.key"
    awseal_keys.generate(other_key_path)
    other_pub_hex = awseal_keys.public_key_hex(path=other_key_path)
    wrong_key_res = verify_seal_evidence(evidence_dir, expect_key=other_pub_hex)
    assert wrong_key_res["ok"] is False
    assert wrong_key_res["key_trusted"] is False

    # Tampered report file MUST fail content verification
    report_file.write_text(report_md + "\nTAMPERED\n", encoding="utf-8")
    tampered_res = verify_seal_evidence(evidence_dir, expect_key=pub_hex)
    assert tampered_res["ok"] is False
    assert tampered_res["content_ok"] is False


# --------------------------------------------------------------------------- #
# 6. Gate 2 permanent regression tests
# --------------------------------------------------------------------------- #


def test_signx_webhook_server_bounded_received_history(tmp_path: Path):
    secret = "signx-bounded-history-secret"
    srv = SignXWebhookServer(
        "127.0.0.1",
        0,
        secret=secret,
        receipt_dir=tmp_path / "receipts",
        max_received_history=2,
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    try:
        for idx in range(1, 5):
            raw_body = json.dumps(
                {
                    "event_id": f"evt-hist-{idx}",
                    "event_type": "envelope.signed",
                    "document_id": f"doc-{idx}",
                    "signer_email": "client@example.com",
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/webhook/sign-x-line",
                data=raw_body,
                headers={
                    "Content-Type": "application/json",
                    "X-SignX-Signature": compute_signx_signature(raw_body, secret),
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200

        assert len(srv.received) == 2
        assert [ev.event_id for ev in srv.received] == ["evt-hist-3", "evt-hist-4"]
    finally:
        srv.shutdown()


@_SKIP_NO_BUNDLE
def test_safeguards_report_access_review_json_and_exit_codes(tmp_path: Path):
    policy_path = BUNDLE_DIR / "awwall" / "policy.json"

    # Without --access-review-json, §314.4(c)(1) must render NOT_VERIFIED (never PASS).
    unverified_out = tmp_path / "report-unverified.md"
    rc_unverified = cli_main(
        [
            "safeguards",
            "report",
            "--firm",
            "Doikayt Demo CPA LLP",
            "--period",
            "2026",
            "--awwall-policy",
            str(policy_path),
            "--out",
            str(unverified_out),
            "--json",
        ]
    )
    assert rc_unverified == 0
    unverified_md = unverified_out.read_text(encoding="utf-8")
    assert "NOT_VERIFIED" in unverified_md
    c1_section = unverified_md.split("## 1. Access Controls")[1].split("## 2.")[0]
    assert "NOT_VERIFIED" in c1_section
    assert "Verification Status:** PASS" not in c1_section

    # With valid --access-review-json -> PASS and exit 0
    review_ok_path = tmp_path / "access-review-ok.json"
    review_ok_path.write_text(
        json.dumps(
            {
                "ok": True,
                "revoked_users": [
                    {"user_id": "usr_seasonal_01", "action": "april_rolloff", "ok": True}
                ],
                "checks": [{"check": "oidc_userinfo", "passed": True}],
            }
        ),
        encoding="utf-8",
    )
    verified_out = tmp_path / "report-verified.md"
    rc_verified = cli_main(
        [
            "safeguards",
            "report",
            "--firm",
            "Doikayt Demo CPA LLP",
            "--period",
            "2026",
            "--awwall-policy",
            str(policy_path),
            "--access-review-json",
            str(review_ok_path),
            "--out",
            str(verified_out),
            "--json",
        ]
    )
    assert rc_verified == 0
    verified_md = verified_out.read_text(encoding="utf-8")
    assert "Overall Safeguards Status:** PASS" in verified_md
    assert "Verification Status:** PASS" in verified_md

    # With failed policy allowing api.openai.com -> safeguards report exits 1
    policy_data = json.loads(policy_path.read_text(encoding="utf-8"))
    bad_policy = tmp_path / "bad-policy.json"
    bad_policy.write_text(
        json.dumps(
            {
                "rules": [
                    *policy_data["rules"],
                    {
                        "pattern": "api.openai.com",
                        "rule_type": "exact",
                        "description": "forbidden",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    failed_out = tmp_path / "report-failed.md"
    rc_failed = cli_main(
        [
            "safeguards",
            "report",
            "--firm",
            "Doikayt Demo CPA LLP",
            "--period",
            "2026",
            "--awwall-policy",
            str(bad_policy),
            "--access-review-json",
            str(review_ok_path),
            "--out",
            str(failed_out),
            "--json",
        ]
    )
    assert rc_failed == 1
    assert "ACTION REQUIRED" in failed_out.read_text(encoding="utf-8")

    # With unreadable --access-review-json -> safeguards report exits 2
    rc_missing_review = cli_main(
        [
            "safeguards",
            "report",
            "--firm",
            "Doikayt Demo CPA LLP",
            "--period",
            "2026",
            "--awwall-policy",
            str(policy_path),
            "--access-review-json",
            str(tmp_path / "missing-access-review.json"),
            "--json",
        ]
    )
    assert rc_missing_review == 2


@_SKIP_NO_BUNDLE
def test_bundle_compose_quadlet_entrypoint_tls_env_and_awwall_parity(tmp_path: Path):
    compose = yaml.safe_load((BUNDLE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    for svc_name in ("awrouter", "awdiscourse-webhooks", "awdiscourse-signx", "awwall-check"):
        cmd = services[svc_name]["command"]
        assert isinstance(cmd, list) and cmd
        assert cmd[0] not in ("awrouter", "awdiscourse"), (
            f"{svc_name}.command must not repeat image ENTRYPOINT: {cmd!r}"
        )

    quadlets_dir = BUNDLE_DIR / "quadlets"
    for unit_name in (
        "aither-awrouter.container",
        "aither-awdiscourse-webhooks.container",
        "aither-signx-hook.container",
    ):
        unit_text = (quadlets_dir / unit_name).read_text(encoding="utf-8")
        exec_lines = [ln for ln in unit_text.splitlines() if ln.startswith("Exec=")]
        assert len(exec_lines) == 1
        exec_val = exec_lines[0].removeprefix("Exec=").strip()
        assert not exec_val.startswith(("awrouter ", "awdiscourse ")), (
            f"{unit_name} Exec= must not repeat image ENTRYPOINT: {exec_val!r}"
        )

    za_text = (quadlets_dir / "aither-zeroauthy.container").read_text(encoding="utf-8")
    assert "Environment=NODE_EXTRA_CA_CERTS=/data/zeroauthy-ca.pem" in za_text

    signx_env_path = quadlets_dir / "aither-signx.env.example"
    assert signx_env_path.is_file()
    signx_env_text = signx_env_path.read_text(encoding="utf-8")
    for key in ("AWDISCOURSE_SIGNX_SECRET=", "AWDISCOURSE_API_KEY=", "AWDISCOURSE_URL="):
        assert key in signx_env_text
    signx_unit_text = (quadlets_dir / "aither-signx-hook.container").read_text(encoding="utf-8")
    assert "EnvironmentFile=/etc/aither/aither-signx.env" in signx_unit_text

    policy_path = BUNDLE_DIR / "awwall" / "policy.json"
    policy = AwwallPolicy.from_dict(json.loads(policy_path.read_text(encoding="utf-8")))
    for svc_host in (
        "aither-discourse",
        "aither-discourse-pg",
        "aither-discourse-valkey",
        "aither-awdiscourse-webhooks",
        "aither-signx-hook",
        "discourse",
        "discourse-pg",
        "discourse-valkey",
        "awdiscourse-webhooks",
        "awdiscourse-signx",
    ):
        allowed, _ = policy.check(svc_host)
        assert allowed is True, f"awwall/policy.json must allow {svc_host}"

    # Subdomain bypasses and uppercase external AI hosts must be denied
    for bypass_host in (
        "api.openai.com.evil.example",
        "evil-api.openai.com",
        "API.OPENAI.COM",
    ):
        allowed, _ = policy.check(bypass_host)
        assert allowed is False, f"{bypass_host} must be denied"

    uppercase_check = verify_egress_lock(
        policy_path,
        deny_hosts=("API.OPENAI.COM", "api.openai.com.evil.example", "evil-api.openai.com"),
    )
    assert uppercase_check["ok"] is True

    # Empty rules and wildcard '*' policies must fail closed
    empty_policy = tmp_path / "empty-policy.json"
    empty_policy.write_text(json.dumps({"rules": []}), encoding="utf-8")
    assert verify_egress_lock(empty_policy)["ok"] is False

    wildcard_policy = tmp_path / "wildcard-policy.json"
    wildcard_policy.write_text(
        json.dumps({"rules": [{"pattern": "*", "rule_type": "glob", "description": "unsafe"}]}),
        encoding="utf-8",
    )
    wildcard_res = verify_egress_lock(wildcard_policy)
    assert wildcard_res["ok"] is False
    assert "api.openai.com" in wildcard_res["denied_violations"]
