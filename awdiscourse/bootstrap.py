"""Idempotent Discourse container bootstrapper (admin account + core OIDC + site settings).

Avoids passing secrets on process argv or writing plaintext temp files inside
the container by feeding a JSON payload over stdin to `rails runner`.
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import pathlib
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

_RUBY_BOOTSTRAP = r"""
require "json"
cfg = JSON.parse(STDIN.read)

email = cfg.fetch("email")
username = cfg.fetch("username")
name = cfg.fetch("name")
password = cfg.fetch("admin_password")

u = User.find_by_email(email)
unless u
  u = User.new(
    email: email,
    username: username,
    name: name,
    password: password,
    active: true,
    approved: true,
  )
  u.save!
end
u.grant_admin!
u.grant_moderation!
u.change_trust_level!(TrustLevel[4])
u.activate
if u.email_tokens.any? && !u.email_confirmed?
  EmailToken.confirm(u.email_tokens.first.token)
end
if u.respond_to?(:user_emails) && u.user_emails.column_names.include?("confirmed")
  u.user_emails.update_all(confirmed: true)
end

SiteSetting.title = cfg.fetch("title")
SiteSetting.site_description = cfg.fetch("description")
SiteSetting.force_https = true
SiteSetting.wizard_enabled = false
SiteSetting.login_required = false
SiteSetting.allow_new_registrations = true
SiteSetting.enable_local_logins = cfg.fetch("enable_local_logins")
SiteSetting.enable_local_logins_via_email = false

if cfg["oidc_discovery"].to_s != "" && cfg["oidc_client_id"].to_s != "" && cfg["oidc_client_secret"].to_s != ""
  SiteSetting.openid_connect_discovery_document = cfg["oidc_discovery"]
  SiteSetting.openid_connect_client_id = cfg["oidc_client_id"]
  SiteSetting.openid_connect_client_secret = cfg["oidc_client_secret"]
  SiteSetting.openid_connect_authorize_scope = cfg.fetch("oidc_scopes")
  SiteSetting.openid_connect_use_pkce = true
  SiteSetting.openid_connect_groups_claim = cfg.fetch("oidc_groups_claim")
  SiteSetting.openid_connect_match_by_email = true
  SiteSetting.openid_connect_overrides_email = true
  SiteSetting.openid_connect_rp_initiated_logout = true
  SiteSetting.openid_connect_rp_initiated_logout_redirect = "https://#{cfg.fetch("hostname")}/"
  SiteSetting.openid_connect_enabled = true
end

if cfg["oidc_button_name"].to_s != ""
  TranslationOverride.upsert!("en", "js.login.oidc.name", cfg["oidc_button_name"])
  TranslationOverride.upsert!("en", "js.login.oidc.title", "Sign in with #{cfg["oidc_button_name"]}")
end

puts JSON.generate({
  admin_id: u.id,
  username: u.username,
  admin: u.admin,
  moderator: u.moderator,
  active: u.active,
  trust_level: u.trust_level,
  oidc_enabled: SiteSetting.openid_connect_enabled,
  force_https: SiteSetting.force_https,
  enable_local_logins: SiteSetting.enable_local_logins,
  title: SiteSetting.title,
})
""".strip()


def _load_or_update_env_file(env_path: pathlib.Path) -> dict[str, str]:
    env: dict[str, str] = {}
    raw = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    for line in raw.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    if not env.get("DISCOURSE_ADMIN_PASSWORD"):
        pw = secrets.token_urlsafe(24)
        env["DISCOURSE_ADMIN_PASSWORD"] = pw
        updated = (raw.rstrip() + "\n" if raw.strip() else "") + f"DISCOURSE_ADMIN_PASSWORD={pw}\n"
        fd = os.open(str(env_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(updated)
    return env


def bootstrap_container(
    *,
    container: str = "aither-discourse",
    engine: str = "podman",
    hostname: str = "forums.aitherium.com",
    email: str,
    username: str,
    name: str = "",
    title: str = "Aitherium Community",
    description: str = "Sovereign community forum for AitherOS, openAW, and the Aither World stack.",
    env_file: str | pathlib.Path = "/etc/aither/aither-discourse.env",
    oidc_issuer: str = "https://idp.aitherium.com/identity",
    oidc_client_id: str = "awdiscourse-forums",
    oidc_scopes: str = "openid profile email roles",
    oidc_groups_claim: str = "roles",
    oidc_button_name: str = "Aitherium",
    enable_local_logins: bool = False,
) -> dict[str, Any]:
    """Bootstrap admin account + core OIDC inside a running Discourse container via stdin."""
    if engine not in ("podman", "docker"):
        raise ValueError(f"engine must be 'podman' or 'docker', got {engine!r}")
    env = _load_or_update_env_file(pathlib.Path(env_file))
    host = hostname.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    payload = {
        "email": email.strip(),
        "username": username.strip(),
        "name": (name or username).strip(),
        "admin_password": env["DISCOURSE_ADMIN_PASSWORD"],
        "hostname": host,
        "title": title,
        "description": description,
        "enable_local_logins": bool(enable_local_logins),
        "oidc_discovery": f"{oidc_issuer.rstrip('/')}/.well-known/openid-configuration",
        "oidc_client_id": oidc_client_id,
        "oidc_client_secret": env.get("DISCOURSE_OIDC_CLIENT_SECRET", ""),
        "oidc_scopes": oidc_scopes,
        "oidc_groups_claim": oidc_groups_claim,
        "oidc_button_name": oidc_button_name,
    }
    b64_script = base64.b64encode(_RUBY_BOOTSTRAP.encode("utf-8")).decode("ascii")
    cmd = [
        engine,
        "exec",
        "-i",
        container,
        "su",
        "-s",
        "/bin/bash",
        "discourse",
        "-c",
        (
            "cd /var/www/discourse && RAILS_ENV=production bundle exec rails runner "
            f"\"require 'base64'; eval(Base64.decode64('{b64_script}'))\""
        ),
    ]
    proc = subprocess.run(
        cmd,
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Discourse bootstrap failed (rc={proc.returncode}): {proc.stderr[-500:] or proc.stdout[-500:]}"
        )
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    return {"raw": "\n".join(lines[-5:])}


def backup_postgres(
    *,
    container: str = "aither-discourse-pg",
    engine: str = "podman",
    database: str = "discourse",
    user: str = "discourse",
    backup_dir: str | pathlib.Path = "/var/lib/aither/backups/discourse",
    retain_days: int = 14,
    status_url: str = "https://forums.aitherium.com/srv/status",
    verify_status: bool = True,
) -> dict[str, Any]:
    """Dump Discourse PostgreSQL via container pg_dump into a gzipped file, prune old dumps, and verify /srv/status."""
    if engine not in ("podman", "docker"):
        raise ValueError(f"engine must be 'podman' or 'docker', got {engine!r}")
    out_dir = pathlib.Path(backup_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    dest = out_dir / f"discourse-{stamp}.sql.gz"
    tmp_dest = out_dir / f".discourse-{stamp}.sql.gz.tmp"

    proc = subprocess.run(
        [engine, "exec", container, "pg_dump", "-U", user, "-d", database, "--no-owner"],
        capture_output=True,
        timeout=240,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace")[-400:]
        raise RuntimeError(f"pg_dump failed (rc={proc.returncode}): {err}")

    with gzip.open(tmp_dest, "wb") as gz:
        gz.write(proc.stdout)
    os.chmod(tmp_dest, 0o600)
    tmp_dest.replace(dest)

    # Verify gzip integrity by reading back header/stream
    with gzip.open(dest, "rb") as gz:
        preview = gz.read(256)
    if not preview:
        raise RuntimeError(f"Backup file {dest} failed gzip readback check")

    cutoff = time.time() - max(1, int(retain_days)) * 86400
    pruned: list[str] = []
    for old in sorted(out_dir.glob("discourse-*.sql.gz")):
        if old == dest:
            continue
        if old.stat().st_mtime < cutoff:
            old.unlink(missing_ok=True)
            pruned.append(old.name)

    status_check: dict[str, Any] = {"checked": False}
    if verify_status and status_url:
        req = urllib.request.Request(
            status_url,
            headers={"User-Agent": "awdiscourse-backup/0.1.0"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="replace").strip()
                status_check = {
                    "checked": True,
                    "url": status_url,
                    "http_status": int(resp.status),
                    "ok": int(resp.status) == 200 and "ok" in body.lower(),
                    "body": body[:80],
                }
        except Exception as exc:
            status_check = {
                "checked": True,
                "url": status_url,
                "http_status": 0,
                "ok": False,
                "error": str(exc),
            }

    return {
        "ok": True if (not verify_status or status_check.get("ok")) else False,
        "backup_file": str(dest),
        "raw_bytes": len(proc.stdout),
        "gzip_bytes": dest.stat().st_size,
        "pruned": pruned,
        "status_check": status_check,
    }
