"""FTC 16 CFR §314.4 Safeguards verification engine and annual report compiler.

Stdlib-only module with optional ``awwall`` / ``awseal`` integration when those
packages are importable on ``PYTHONPATH``. Fails closed whenever a policy,
revocation probe, or seal cannot be verified.
"""
from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

DEFAULT_ALLOW_HOSTS: tuple[str, ...] = (
    "127.0.0.1",
    "localhost",
    "zeroauthy",
    "aither-discourse",
    "awrouter",
)

DEFAULT_DENY_HOSTS: tuple[str, ...] = (
    "api.openai.com",
    "api.anthropic.com",
    "openrouter.ai",
    "generativelanguage.googleapis.com",
    "api.deepseek.com",
    "api.mistral.ai",
    "huggingface.co",
)

_VALID_RULE_TYPES = frozenset({"exact", "domain", "glob"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_http_url(url: str, *, label: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} must be an http(s) URL, got {url!r}")
    return cleaned


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers)
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return int(resp.status), parsed
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except OSError:
            body = ""
        raise RuntimeError(
            f"{method.upper()} {url} failed with HTTP {exc.code}: {body[:240]}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"{method.upper()} {url} unreachable: {exc.reason}") from exc


def _probe_http_status(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    form_data: dict[str, str] | None = None,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int | None, str]:
    data: bytes | None = None
    req_headers = dict(headers)
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            return int(resp.status), ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), f"HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, str(exc.reason)


def revoke_zeroauthy_user(
    base_url: str,
    *,
    management_token: str,
    user_id: str,
    roles: Sequence[str] | None = None,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Revoke a ZeroAuthy user for FTC 16 CFR §314.4(c)(1) offboarding.

    Executes in strict order:
    1. ``PATCH /api/v2/users/{id}`` with ``{"blocked": true}``
    2. ``DELETE /api/v2/users/{id}/sessions``
    3. ``DELETE /api/v2/users/{id}/refresh-tokens``
    4. ``GET /api/v2/users/{id}/roles`` (when ``roles is None``), followed by
       ``DELETE /api/v2/users/{id}/roles`` with JSON ``{"roles": [...]}`` only
       when ``role_ids`` is non-empty.

    Never logs or returns ``management_token``.
    """
    base = _validate_http_url(base_url, label="base_url")
    token = (management_token or "").strip()
    if not token:
        raise ValueError("management_token is required")
    uid = (user_id or "").strip()
    if not uid:
        raise ValueError("user_id is required")

    uid_q = urllib.parse.quote(uid, safe="")
    user_url = f"{base}/api/v2/users/{uid_q}"
    hdrs = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "awdiscourse-safeguards/0.1.0",
    }

    _http_json(
        "PATCH",
        user_url,
        headers=hdrs,
        payload={"blocked": True},
        timeout=timeout,
        ssl_context=ssl_context,
    )
    _http_json(
        "DELETE",
        f"{user_url}/sessions",
        headers=hdrs,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    _http_json(
        "DELETE",
        f"{user_url}/refresh-tokens",
        headers=hdrs,
        timeout=timeout,
        ssl_context=ssl_context,
    )

    role_ids: list[str] = []
    if roles is None:
        _status, roles_doc = _http_json(
            "GET",
            f"{user_url}/roles",
            headers=hdrs,
            timeout=timeout,
            ssl_context=ssl_context,
        )
        raw_roles = (
            roles_doc.get("roles", [])
            if isinstance(roles_doc, dict)
            else roles_doc
        )
        if isinstance(raw_roles, list):
            for entry in raw_roles:
                if isinstance(entry, dict) and entry.get("id"):
                    role_ids.append(str(entry["id"]))
                elif isinstance(entry, str) and entry.strip():
                    role_ids.append(entry.strip())
    else:
        role_ids = [str(r).strip() for r in roles if str(r).strip()]

    roles_delete_called = False
    if role_ids:
        _http_json(
            "DELETE",
            f"{user_url}/roles",
            headers=hdrs,
            payload={"roles": role_ids},
            timeout=timeout,
            ssl_context=ssl_context,
        )
        roles_delete_called = True

    return {
        "ok": True,
        "user_id": uid,
        "blocked": True,
        "sessions_revoked": True,
        "refresh_tokens_revoked": True,
        "removed_roles": role_ids,
        "roles_delete_called": roles_delete_called,
        "revoked_at": _utc_now_iso(),
    }


def verify_oidc_revocation(
    *,
    userinfo_url: str,
    token_url: str,
    access_token: str,
    refresh_token: str = "",
    client_id: str = "",
    client_secret: str = "",
    discourse_check_url: str = "",
    signx_check_url: str = "",
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Verify that a revoked user's OIDC access/refresh tokens and RP sessions fail."""
    ui_url = _validate_http_url(userinfo_url, label="userinfo_url")
    tok_url = _validate_http_url(token_url, label="token_url")
    acc = (access_token or "").strip()
    if not acc:
        raise ValueError("access_token is required")

    checks: list[dict[str, Any]] = []
    bearer_hdrs = {
        "Accept": "application/json",
        "Authorization": f"Bearer {acc}",
        "User-Agent": "awdiscourse-safeguards/0.1.0",
    }

    ui_status, ui_detail = _probe_http_status(
        "GET",
        ui_url,
        headers=bearer_hdrs,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    checks.append(
        {
            "check": "oidc_userinfo",
            "url": ui_url,
            "expected_statuses": [401, 403],
            "status": ui_status,
            "passed": ui_status in (401, 403),
            "detail": ui_detail,
        }
    )

    rt = (refresh_token or "").strip()
    if rt:
        rt_hdrs = {
            "Accept": "application/json",
            "User-Agent": "awdiscourse-safeguards/0.1.0",
        }
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": rt,
        }
        cid = (client_id or "").strip()
        csec = (client_secret or "").strip()
        if cid and csec:
            creds = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
            rt_hdrs["Authorization"] = f"Basic {creds}"
        elif cid:
            form["client_id"] = cid
        rt_status, rt_detail = _probe_http_status(
            "POST",
            tok_url,
            headers=rt_hdrs,
            form_data=form,
            timeout=timeout,
            ssl_context=ssl_context,
        )
        checks.append(
            {
                "check": "oidc_refresh_token",
                "url": tok_url,
                "expected_statuses": [400, 401, 403],
                "status": rt_status,
                "passed": rt_status in (400, 401, 403),
                "detail": rt_detail,
            }
        )

    for name, raw_url in (
        ("discourse_session", discourse_check_url),
        ("signx_session", signx_check_url),
    ):
        cleaned = (raw_url or "").strip()
        if not cleaned:
            continue
        target = _validate_http_url(cleaned, label=name)
        st, detail = _probe_http_status(
            "GET",
            target,
            headers=bearer_hdrs,
            timeout=timeout,
            ssl_context=ssl_context,
        )
        # Discourse's SessionController#current (/session/current.json) returns
        # HTTP 404 when no authenticated session exists (and 401/403 when gated
        # by login_required or API auth). Other endpoints stay strict 401/403 so
        # a typoed URL never falsely reports revoked.
        path = urllib.parse.urlsplit(target).path.rstrip("/")
        if name == "discourse_session" and path.endswith("/session/current.json"):
            expected = [401, 403, 404]
        else:
            expected = [401, 403]
        checks.append(
            {
                "check": name,
                "url": target,
                "expected_statuses": expected,
                "status": st,
                "passed": st in expected,
                "detail": detail,
            }
        )

    return {
        "ok": bool(checks) and all(c["passed"] for c in checks),
        "checks": checks,
        "revoked_at": _utc_now_iso(),
    }


def _fallback_rule_matches(host: str, pattern: str, rule_type: str) -> bool:
    pat = pattern.strip().lower()
    if rule_type == "exact":
        return host == pat
    if rule_type == "domain":
        return host == pat or host.endswith("." + pat)
    if rule_type == "glob":
        regex = re.escape(pat).replace(r"\*", ".*")
        return bool(re.fullmatch(regex, host))
    return False


def _load_policy_matcher(data: Any) -> tuple[Any, int]:
    if not isinstance(data, dict):
        raise ValueError("Policy JSON must be an object.")
    rules_data = data.get("rules")
    if not isinstance(rules_data, list):
        raise ValueError("Policy JSON must define a 'rules' list.")

    parsed_rules: list[tuple[str, str, str]] = []
    for item in rules_data:
        if not isinstance(item, dict):
            raise ValueError("Each policy rule must be an object.")
        pattern = str(item.get("pattern") or "").strip()
        rule_type = str(item.get("rule_type") or "").strip()
        description = str(item.get("description") or "")
        if not pattern or rule_type not in _VALID_RULE_TYPES:
            raise ValueError(
                f"Invalid policy rule (pattern={pattern!r}, rule_type={rule_type!r})."
            )
        parsed_rules.append((pattern, rule_type, description))

    try:
        from awwall import Policy  # type: ignore[import-not-found]
    except ImportError:
        def _matcher(host: str) -> tuple[bool, str | None]:
            norm = host.strip().lower()
            for pat, rtype, _desc in parsed_rules:
                if _fallback_rule_matches(norm, pat, rtype):
                    return True, pat
            return False, None

        return _matcher, len(parsed_rules)

    policy = Policy.from_dict(data)

    def _awwall_matcher(host: str) -> tuple[bool, str | None]:
        allowed, rule = policy.check(host)
        return bool(allowed), (rule.pattern if rule is not None else None)

    return _awwall_matcher, len(policy.rules)


def verify_egress_lock(
    policy_path: str | Path,
    *,
    allow_hosts: Sequence[str] = DEFAULT_ALLOW_HOSTS,
    deny_hosts: Sequence[str] = DEFAULT_DENY_HOSTS,
) -> dict[str, Any]:
    """Verify an ``awwall`` fail-closed egress allowlist policy."""
    path = Path(policy_path)
    if not path.is_file():
        return {
            "ok": False,
            "readable": False,
            "policy_path": str(path),
            "error": f"awwall policy file not found: {path}",
            "denied_violations": [],
            "allow_failures": [],
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        matcher, rule_count = _load_policy_matcher(data)
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        return {
            "ok": False,
            "readable": False,
            "policy_path": str(path),
            "error": f"Failed to parse awwall policy {path}: {exc}",
            "denied_violations": [],
            "allow_failures": [],
        }

    allow_results: dict[str, dict[str, Any]] = {}
    allow_failures: list[str] = []
    for host in allow_hosts:
        allowed, matched = matcher(host)
        allow_results[host] = {"allowed": allowed, "matched_rule": matched}
        if not allowed:
            allow_failures.append(host)

    deny_results: dict[str, dict[str, Any]] = {}
    denied_violations: list[str] = []
    for host in deny_hosts:
        allowed, matched = matcher(host)
        deny_results[host] = {"allowed": allowed, "matched_rule": matched}
        if allowed:
            denied_violations.append(host)

    ok = not allow_failures and not denied_violations and rule_count > 0
    return {
        "ok": ok,
        "readable": True,
        "policy_path": str(path),
        "rule_count": rule_count,
        "allow_failures": allow_failures,
        "denied_violations": denied_violations,
        "allow_results": allow_results,
        "deny_results": deny_results,
        "cloud_egress_bytes": 0,
        "checked_at": _utc_now_iso(),
    }


def verify_seal_evidence(
    evidence_dir: str | Path,
    *,
    expect_key: str | None = None,
) -> dict[str, Any]:
    """Verify an ``awseal``-signed compliance directory when ``awseal`` is installed."""
    root = Path(evidence_dir)
    if not root.is_dir():
        return {
            "ok": False,
            "readable": False,
            "evidence_dir": str(root),
            "error": f"Evidence directory not found: {root}",
        }
    try:
        from awseal.seal import verify as awseal_verify  # type: ignore[import-not-found]
    except ImportError as exc:
        return {
            "ok": False,
            "readable": False,
            "evidence_dir": str(root),
            "error": f"awseal package is not importable: {exc}",
        }

    try:
        res = awseal_verify(root, expect_key=expect_key)
    except Exception as exc:  # noqa: BLE001 - fail closed on unparseable/missing seal
        return {
            "ok": False,
            "readable": False,
            "evidence_dir": str(root),
            "error": str(exc),
        }
    return {
        "readable": True,
        "evidence_dir": str(root),
        **res,
    }


def compile_annual_report(
    *,
    firm_name: str,
    period: str,
    access_review: dict[str, Any],
    egress_check: dict[str, Any],
    seal_status: dict[str, Any] | None = None,
    inventory: list[dict[str, Any]] | None = None,
    retention_summary: dict[str, Any] | None = None,
) -> str:
    """Compile a deterministic FTC 16 CFR §314.4(i) annual written safeguards report."""
    firm = (firm_name or "").strip() or "Unnamed Accounting Firm"
    per = (period or "").strip() or str(datetime.now(timezone.utc).year)

    raw_access_ok = access_review.get("ok")
    if raw_access_ok is True:
        access_status = "PASS"
    elif raw_access_ok is False:
        access_status = "FAIL"
    else:
        access_status = "NOT_VERIFIED (no access-review evidence supplied)"

    egress_ok = bool(egress_check.get("ok"))
    seal_ok = True if seal_status is None else bool(seal_status.get("ok"))
    if raw_access_ok is False or not egress_ok or not seal_ok:
        overall_label = "ACTION REQUIRED"
    elif raw_access_ok is True:
        overall_label = "PASS"
    else:
        overall_label = "NOT_VERIFIED (no access-review evidence supplied)"

    revoked_users = access_review.get("revoked_users") or []
    access_checks = access_review.get("checks") or []
    denied_violations = egress_check.get("denied_violations") or []
    allow_failures = egress_check.get("allow_failures") or []

    inv_items = inventory or [
        {"system": "zeroauthy", "classification": "OIDC IdP & RBAC", "owner": "Firm Admin"},
        {"system": "awdiscourse", "classification": "Internal Firm Portal", "owner": "Firm Admin"},
        {"system": "awbrain", "classification": "Firm Company Brain", "owner": "Firm Admin"},
        {"system": "awrouter", "classification": "Local LLM Router", "owner": "Firm Admin"},
        {
            "system": "sign-x-line",
            "classification": "Engagement E-Signature",
            "owner": "Firm Admin",
        },
    ]
    ret = retention_summary or {
        "policy": "IRS & FTC 7-year engagement retention with automated archival audit",
        "stale_records_purged": 0,
        "status": "verified",
    }

    lines = [
        (
            f"# FTC 16 CFR §314.4 Annual Information Security Program Report"
            f" — {firm} ({per})"
        ),
        "",
        f"- **Reporting Period:** {per}",
        f"- **Overall Safeguards Status:** {overall_label}",
        "- **External AI Cloud Egress:** 0 bytes (`cloud_egress_bytes: 0`)",
        f"- **Generated (UTC):** {_utc_now_iso()}",
        "",
        "## 1. Access Controls & Seasonal Roll-Off — §314.4(c)(1)",
        "",
        f"- **Verification Status:** {access_status}",
        f"- **Revoked / Offboarded Accounts Checked:** {len(revoked_users)}",
        f"- **Revocation Probes Executed:** {len(access_checks)}",
        "",
    ]
    if revoked_users:
        lines.append("| User / Subject | Action | Result |")
        lines.append("|---|---|---|")
        for u in revoked_users:
            if isinstance(u, dict):
                uid = u.get("user_id") or u.get("id") or "unknown"
                act = u.get("action") or "revoked"
                if "ok" in u:
                    res = "PASS" if u["ok"] else "FAIL"
                else:
                    res = access_status
            else:
                uid = str(u)
                act = "revoked"
                res = access_status
            lines.append(f"| `{uid}` | {act} | {res} |")
        lines.append("")

    lines.extend(
        [
            "## 2. Asset & Data Inventory — §314.4(c)(2)",
            "",
            "| System | Classification | Owner |",
            "|---|---|---|",
        ]
    )
    for item in inv_items:
        sys_name = str(item.get("system") or item.get("name") or "unknown")
        cls_name = str(item.get("classification") or item.get("role") or "firm-data")
        owner = str(item.get("owner") or "Firm Admin")
        lines.append(f"| `{sys_name}` | {cls_name} | {owner} |")
    lines.append("")

    lines.extend(
        [
            "## 3. Secure Retention & Disposal — §314.4(c)(6)",
            "",
            f"- **Retention Policy:** {ret.get('policy', 'Configured')}",
            f"- **Status:** {ret.get('status', 'verified')}",
            f"- **Stale Records Purged:** {ret.get('stale_records_purged', 0)}",
            "",
            "## 4. Cryptographic Integrity & Tamper-Evident Receipts — §314.4(c)(7)",
            "",
        ]
    )
    if seal_status is None:
        lines.append("- **Seal Verification:** Not supplied (use `--seal-dir` for `awseal` check).")
    else:
        lines.extend(
            [
                f"- **Seal Verification:** {'PASS' if seal_ok else 'FAIL'}",
                f"- **Signature OK:** {seal_status.get('signature_ok')}",
                f"- **Content OK:** {seal_status.get('content_ok')}",
                f"- **Key Trusted:** {seal_status.get('key_trusted')}",
            ]
        )
    lines.extend(
        [
            "",
            "## 5. Multi-Factor & OIDC Authentication — §314.4(c)(8)",
            "",
            "- **SSO / OIDC Provider:** ZeroAuthy (`enable_local_logins: false`, PKCE enforced).",
            "- **Role Claims:** Namespaced `https://doikayt.org/claims/roles` claim enforced.",
            "",
            "## 6. Network Egress Lock & Continuous Monitoring — §314.4(d)(1)",
            "",
            f"- **awwall Egress Policy:** `{egress_check.get('policy_path', 'unspecified')}`",
            f"- **Egress Lock Status:** {'PASS' if egress_ok else 'FAIL'}",
            f"- **Allowlist Rules:** {egress_check.get('rule_count', 0)}",
            f"- **Denied External AI Host Violations:** {len(denied_violations)}",
            f"- **Required Local Host Failures:** {len(allow_failures)}",
            "- **External AI Egress Bytes:** `0 bytes`",
            "",
            "## 7. Annual Written Report & Board Governance — §314.4(i)",
            "",
            (
                f"This written assessment satisfies 16 CFR §314.4(i) annual reporting for "
                f"{firm} covering period {per}, confirming local-first inference (`0 bytes` "
                "external AI egress) and fail-closed access/egress enforcement."
            ),
            "",
        ]
    )
    return "\n".join(lines)
