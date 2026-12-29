# awdiscourse

**Aither World Discourse** — drive any [Discourse](https://github.com/discourse/discourse) forum safely from an agent over CLI, MCP, and HMAC-SHA256 verified webhooks, with fail-closed write gates, OpenID Connect wiring, and Podman Quadlet deployment.

- **Zero external runtime dependencies** (Python 3.10+ stdlib).
- **Clean GPL boundary:** `awdiscourse` is an Apache-2.0 client, MCP server, webhook bridge, and deployment renderer. It never vendors or links Discourse's GPL-2.0-or-later Ruby/Ember codebase; self-hosted Discourse runs strictly as its own isolated OCI container (`docker.io/discourse/discourse`).

## Quickstart

```bash
pip install awdiscourse
awdiscourse self-test

# Read any public Discourse forum (no credentials needed)
awdiscourse --url https://meta.discourse.org info
awdiscourse --url https://meta.discourse.org categories
awdiscourse --url https://meta.discourse.org search "openid connect"
awdiscourse --url https://meta.discourse.org latest --limit 5

# Draft a cited reply locally (writes zero bytes to the forum)
awdiscourse --url https://forums.aitherium.com draft-reply 42 \
  --body "Core OIDC is enabled via openid_connect_discovery_document."

# Publish only with explicit approval or an operator-allowlisted bot category
awdiscourse --url https://forums.aitherium.com post 42 \
  --body "Approved reply." --approval-id dec-2026-001
```

## MCP Server

Point any MCP client at `awdiscourse mcp`:

```json
{
  "mcpServers": {
    "awdiscourse": {
      "command": "awdiscourse",
      "args": ["mcp"],
      "env": {
        "AWDISCOURSE_URL": "https://forums.aitherium.com",
        "AWDISCOURSE_API_KEY": "...",
        "AWDISCOURSE_API_USERNAME": "aither",
        "AWDISCOURSE_BOT_ALLOW_CATEGORIES": "bot-sandbox"
      }
    }
  }
}
```

**Security invariant:** `AWDISCOURSE_URL` and API credentials are pinned at server startup from environment variables — never accepted as per-call tool arguments. Write tools (`discourse_post_reply`, `discourse_create_topic`) fail closed unless an `approval_id` is passed or the target category is listed in `AWDISCOURSE_BOT_ALLOW_CATEGORIES`.

## Verified Webhooks & Event Forwarding

```bash
AWDISCOURSE_WEBHOOK_SECRET="replace-with-32-hex-bytes" \
AITHER_FLUX_URL="https://127.0.0.1:8117/events" \
  awdiscourse webhook serve --host 127.0.0.1 --port 8378
```

Every `POST /webhook` request is verified in constant time against `X-Discourse-Event-Signature: sha256=...`; unsigned or tampered requests fail closed with HTTP `403`.

## OpenID Connect & Sovereign Podman Quadlets

```bash
# Emit Discourse core openid_connect_* site settings
awdiscourse oidc-config \
  --hostname forums.aitherium.com \
  --issuer https://idp.aitherium.com/identity \
  --client-id awdiscourse-forums

# Render Podman Quadlets (standalone Postgres+Valkey or shared-infra)
awdiscourse quadlet-render \
  --hostname forums.aitherium.com \
  --admin-email admin@aitherium.com \
  --mode shared-infra \
  --out ./quadlets
```

## License & Attribution

- `awdiscourse` is licensed under **Apache-2.0**.
- **Discourse** (`https://github.com/discourse/discourse`) is licensed under **GPL-2.0-or-later** and is a trademark of Civilized Discourse Construction Kit, Inc. We credit and integrate with upstream Discourse over HTTP, OIDC, and webhooks without claiming affiliation or endorsement.
