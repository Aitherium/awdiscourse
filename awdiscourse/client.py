"""Zero-dependency HTTP client for Discourse REST APIs and built-in MCP probing.

Supports:
- Anonymous read-only access against public Discourse instances
- Scoped / Admin API keys (`Api-Key` + `Api-Username`)
- User API keys (`User-Api-Key` + optional `User-Api-Client-Id`)
- Rate-limit backoff on HTTP 429 (`Retry-After` / Discourse `extras.wait_seconds`)
- Fail-closed `WriteGate` enforcement on all mutating calls
"""
from __future__ import annotations

import html
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .gate import WriteGate
from .models import (
    Category,
    ChatChannel,
    ChatMessage,
    DraftReply,
    Post,
    SearchHit,
    SiteInfo,
    Topic,
)

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\n{3,}")


class DiscourseError(RuntimeError):
    """Raised when a Discourse API request fails."""

    def __init__(self, message: str, *, status: int = 0, body: str = "") -> None:
        self.status = status
        self.body = body
        super().__init__(message)


class DiscourseRateLimitError(DiscourseError):
    """Raised when Discourse responds HTTP 429 and retries are exhausted."""

    def __init__(self, message: str, *, retry_after: float = 0.0, body: str = "") -> None:
        self.retry_after = retry_after
        super().__init__(message, status=429, body=body)


def strip_html(cooked: str) -> str:
    """Convert Discourse cooked HTML to readable plain text."""
    if not cooked:
        return ""
    text = re.sub(r"(?i)<br\s*/?>", "\n", cooked)
    text = re.sub(r"(?i)</(p|div|li|h[1-6]|blockquote|pre)>", "\n", text)
    text = _TAG_RE.sub("", text)
    text = html.unescape(text)
    text = _WS_RE.sub("\n\n", text)
    return text.strip()


def normalize_base_url(url: str) -> str:
    raw = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Discourse base URL must be http(s)://<host>, got {url!r}")
    return raw


class DiscourseClient:
    """HTTP client over a single Discourse instance."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str = "",
        api_username: str = "",
        user_api_key: str = "",
        user_api_client_id: str = "",
        timeout: float = 20.0,
        max_retries: int = 2,
        write_gate: WriteGate | None = None,
        ssl_context: ssl.SSLContext | None = None,
        user_agent: str = "awdiscourse/0.1.0",
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self._api_key = (api_key or "").strip()
        self._api_username = (api_username or "").strip()
        self._user_api_key = (user_api_key or "").strip()
        self._user_api_client_id = (user_api_client_id or "").strip()
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.write_gate = write_gate or WriteGate.from_env()
        self._ssl_context = ssl_context
        self.user_agent = user_agent

    @classmethod
    def from_env(
        cls,
        *,
        base_url: str | None = None,
        explicit_operator_mode: bool = False,
        timeout: float = 20.0,
    ) -> DiscourseClient:
        url = (base_url or os.environ.get("AWDISCOURSE_URL", "")).strip()
        if not url:
            raise ValueError(
                "AWDISCOURSE_URL is not set. Pass --url or set AWDISCOURSE_URL."
            )
        return cls(
            url,
            api_key=os.environ.get("AWDISCOURSE_API_KEY", ""),
            api_username=os.environ.get("AWDISCOURSE_API_USERNAME", ""),
            user_api_key=os.environ.get("AWDISCOURSE_USER_API_KEY", ""),
            user_api_client_id=os.environ.get("AWDISCOURSE_USER_API_CLIENT_ID", ""),
            timeout=timeout,
            write_gate=WriteGate.from_env(explicit_operator_mode=explicit_operator_mode),
        )

    @property
    def has_credentials(self) -> bool:
        return bool((self._api_key and self._api_username) or self._user_api_key)

    def _headers(self, *, json_body: bool = False) -> dict[str, str]:
        hdrs = {
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if json_body:
            hdrs["Content-Type"] = "application/json"
        if self._user_api_key:
            hdrs["User-Api-Key"] = self._user_api_key
            if self._user_api_client_id:
                hdrs["User-Api-Client-Id"] = self._user_api_client_id
        elif self._api_key:
            hdrs["Api-Key"] = self._api_key
            if self._api_username:
                hdrs["Api-Username"] = self._api_username
        return hdrs

    def request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        rel = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{rel}"
        if params:
            clean = {k: v for k, v in params.items() if v is not None and v != ""}
            if clean:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}{urllib.parse.urlencode(clean, doseq=True)}"

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = self._headers(json_body=payload is not None)

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_context) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    if not raw.strip():
                        return {}
                    try:
                        return json.loads(raw)
                    except ValueError as exc:
                        raise DiscourseError(
                            f"Discourse {method} {rel} returned invalid JSON: {exc}",
                            status=getattr(resp, "status", 200),
                            body=raw[:300],
                        ) from exc
            except urllib.error.HTTPError as exc:
                body = ""
                try:
                    body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    body = ""
                if exc.code == 429:
                    retry_after = self._parse_retry_after(exc, body)
                    if attempt < self.max_retries and retry_after <= 10.0:
                        attempt += 1
                        time.sleep(max(0.1, retry_after))
                        continue
                    raise DiscourseRateLimitError(
                        f"Discourse rate-limited {method} {rel} (HTTP 429, retry_after={retry_after}s)",
                        retry_after=retry_after,
                        body=body[:500],
                    ) from exc
                raise DiscourseError(
                    f"Discourse {method} {rel} failed with HTTP {exc.code}: {body[:300]}",
                    status=exc.code,
                    body=body[:1000],
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                raise DiscourseError(f"Discourse {method} {rel} unreachable: {reason}") from exc

    @staticmethod
    def _parse_retry_after(exc: urllib.error.HTTPError, body: str) -> float:
        hdr = exc.headers.get("Retry-After") if exc.headers else None
        if hdr:
            try:
                return max(0.0, float(hdr))
            except ValueError:
                pass
        try:
            parsed = json.loads(body)
            wait = (parsed.get("extras") or {}).get("wait_seconds")
            if wait is not None:
                return max(0.0, float(wait))
        except Exception:
            pass
        return 1.0

    # ── Read endpoints ────────────────────────────────────────────────────

    def about(self) -> SiteInfo:
        doc = self.request_json("GET", "/about.json")
        about = doc.get("about") or {}
        stats = about.get("stats") or {}
        return SiteInfo(
            base_url=self.base_url,
            title=str(about.get("title") or ""),
            description=str(about.get("description") or ""),
            version=str(about.get("version") or ""),
            topic_count=int(stats.get("topics_count") or stats.get("topic_count") or 0),
            post_count=int(stats.get("posts_count") or stats.get("post_count") or 0),
            user_count=int(stats.get("users_count") or stats.get("user_count") or 0),
            active_users_7_days=int(stats.get("active_users_7_days") or 0),
            raw=about,
        )

    def categories(self, *, include_subcategories: bool = True) -> list[Category]:
        doc = self.request_json(
            "GET",
            "/categories.json",
            params={"include_subcategories": "true" if include_subcategories else "false"},
        )
        raw_cats = ((doc.get("category_list") or {}).get("categories")) or []
        out: list[Category] = []

        def _append(c: dict[str, Any]) -> None:
            out.append(
                Category(
                    id=int(c["id"]),
                    name=str(c.get("name") or ""),
                    slug=str(c.get("slug") or ""),
                    description=str(c.get("description_text") or strip_html(str(c.get("description") or ""))),
                    topic_count=int(c.get("topic_count") or 0),
                    post_count=int(c.get("post_count") or 0),
                    parent_category_id=c.get("parent_category_id"),
                    color=str(c.get("color") or ""),
                    read_restricted=bool(c.get("read_restricted", False)),
                )
            )
            for sub in c.get("subcategory_list") or []:
                _append(sub)

        for cat in raw_cats:
            _append(cat)
        return out

    def _category_slug_map(self) -> dict[int, str]:
        try:
            return {c.id: c.slug for c in self.categories()}
        except DiscourseError:
            return {}

    def _topic_from_list_item(self, item: dict[str, Any], cat_map: dict[int, str]) -> Topic:
        tid = int(item["id"])
        slug = str(item.get("slug") or f"topic-{tid}")
        cid = item.get("category_id")
        cslug = cat_map.get(int(cid), "") if cid is not None else ""
        return Topic(
            id=tid,
            title=str(item.get("title") or item.get("fancy_title") or ""),
            slug=slug,
            category_id=int(cid) if cid is not None else None,
            category_slug=cslug,
            posts_count=int(item.get("posts_count") or 0),
            reply_count=int(item.get("reply_count") or 0),
            views=int(item.get("views") or 0),
            like_count=int(item.get("like_count") or 0),
            created_at=str(item.get("created_at") or ""),
            last_posted_at=str(item.get("last_posted_at") or ""),
            closed=bool(item.get("closed", False)),
            archived=bool(item.get("archived", False)),
            pinned=bool(item.get("pinned", False)),
            has_accepted_answer=bool(item.get("has_accepted_answer", False)),
            tags=[str(t) for t in (item.get("tags") or [])],
            url=f"{self.base_url}/t/{slug}/{tid}",
        )

    def latest_topics(
        self,
        *,
        category_slug: str | None = None,
        category_id: int | None = None,
        page: int = 0,
        limit: int = 20,
    ) -> list[Topic]:
        cat_map = self._category_slug_map()
        if category_slug and category_id is None:
            for cid, slug in cat_map.items():
                if slug.lower() == category_slug.strip().lower():
                    category_id = cid
                    break
        if category_slug and category_id is not None:
            path = f"/c/{urllib.parse.quote(category_slug.strip())}/{category_id}.json"
        elif category_slug:
            path = f"/c/{urllib.parse.quote(category_slug.strip())}.json"
        else:
            path = "/latest.json"

        doc = self.request_json("GET", path, params={"page": page} if page > 0 else None)
        items = ((doc.get("topic_list") or {}).get("topics")) or []
        return [self._topic_from_list_item(t, cat_map) for t in items[: max(1, int(limit))]]

    def top_topics(self, *, period: str = "monthly", limit: int = 20) -> list[Topic]:
        valid = {"all", "yearly", "quarterly", "monthly", "weekly", "daily"}
        p = period.strip().lower()
        if p not in valid:
            raise ValueError(f"period must be one of {sorted(valid)}, got {period!r}")
        cat_map = self._category_slug_map()
        doc = self.request_json("GET", "/top.json", params={"period": p})
        items = ((doc.get("topic_list") or {}).get("topics")) or []
        return [self._topic_from_list_item(t, cat_map) for t in items[: max(1, int(limit))]]

    def topic(self, topic_id: int, *, include_raw: bool = True, max_posts: int = 50) -> Topic:
        doc = self.request_json(
            "GET",
            f"/t/{int(topic_id)}.json",
            params={"include_raw": "true"} if include_raw else None,
        )
        tid = int(doc.get("id") or topic_id)
        slug = str(doc.get("slug") or f"topic-{tid}")
        cid = doc.get("category_id")
        cat_map = self._category_slug_map() if cid is not None else {}
        cslug = cat_map.get(int(cid), "") if cid is not None else ""
        accepted_post_num = (doc.get("accepted_answer") or {}).get("post_number")

        raw_posts = ((doc.get("post_stream") or {}).get("posts")) or []
        posts: list[Post] = []
        for p in raw_posts[: max(1, int(max_posts))]:
            pnum = int(p.get("post_number") or 0)
            cooked = str(p.get("cooked") or "")
            raw_text = str(p.get("raw") or "")
            likes = 0
            for act in p.get("actions_summary") or []:
                if isinstance(act, dict) and act.get("id") == 2:
                    likes = int(act.get("count") or 0)
                    break
            posts.append(
                Post(
                    id=int(p["id"]),
                    topic_id=tid,
                    post_number=pnum,
                    username=str(p.get("username") or ""),
                    created_at=str(p.get("created_at") or ""),
                    updated_at=str(p.get("updated_at") or ""),
                    raw=raw_text,
                    cooked=cooked,
                    text=raw_text.strip() or strip_html(cooked),
                    like_count=likes,
                    reply_to_post_number=p.get("reply_to_post_number"),
                    trust_level=int(p.get("trust_level") or 0),
                    accepted_answer=bool(
                        p.get("accepted_answer")
                        or (accepted_post_num is not None and pnum == accepted_post_num)
                    ),
                    url=f"{self.base_url}/t/{slug}/{tid}/{pnum}",
                )
            )

        return Topic(
            id=tid,
            title=str(doc.get("title") or ""),
            slug=slug,
            category_id=int(cid) if cid is not None else None,
            category_slug=cslug,
            posts_count=int(doc.get("posts_count") or len(posts)),
            reply_count=int(doc.get("reply_count") or max(0, len(posts) - 1)),
            views=int(doc.get("views") or 0),
            like_count=int(doc.get("like_count") or 0),
            created_at=str(doc.get("created_at") or ""),
            last_posted_at=str(doc.get("last_posted_at") or ""),
            closed=bool(doc.get("closed", False)),
            archived=bool(doc.get("archived", False)),
            pinned=bool(doc.get("pinned", False)),
            has_accepted_answer=bool(doc.get("has_accepted_answer") or accepted_post_num),
            tags=[str(t) for t in (doc.get("tags") or [])],
            url=f"{self.base_url}/t/{slug}/{tid}",
            posts=posts,
        )

    def search(self, query: str, *, page: int = 1, limit: int = 20) -> list[SearchHit]:
        q = (query or "").strip()
        if not q:
            raise ValueError("search query must not be empty")
        doc = self.request_json("GET", "/search.json", params={"q": q, "page": page})
        topics_by_id = {int(t["id"]): t for t in (doc.get("topics") or []) if "id" in t}
        hits: list[SearchHit] = []
        for p in (doc.get("posts") or [])[: max(1, int(limit))]:
            tid = int(p.get("topic_id") or 0)
            t = topics_by_id.get(tid) or {}
            slug = str(t.get("slug") or f"topic-{tid}")
            pnum = int(p.get("post_number") or 1)
            hits.append(
                SearchHit(
                    post_id=int(p["id"]),
                    topic_id=tid,
                    topic_title=str(t.get("title") or t.get("fancy_title") or ""),
                    topic_slug=slug,
                    post_number=pnum,
                    username=str(p.get("username") or ""),
                    blurb=str(p.get("blurb") or ""),
                    created_at=str(p.get("created_at") or ""),
                    like_count=int(p.get("like_count") or 0),
                    url=f"{self.base_url}/t/{slug}/{tid}/{pnum}",
                )
            )
        return hits

    def user(self, username: str) -> dict[str, Any]:
        uname = username.strip().lstrip("@")
        if not uname:
            raise ValueError("username must not be empty")
        doc = self.request_json("GET", f"/u/{urllib.parse.quote(uname)}.json")
        u = doc.get("user") or {}
        return {
            "id": u.get("id"),
            "username": u.get("username") or uname,
            "name": u.get("name") or "",
            "trust_level": u.get("trust_level", 0),
            "admin": bool(u.get("admin", False)),
            "moderator": bool(u.get("moderator", False)),
            "title": u.get("title") or "",
            "badge_count": u.get("badge_count", 0),
            "created_at": u.get("created_at") or "",
            "last_seen_at": u.get("last_seen_at") or "",
            "groups": [g.get("name") for g in (u.get("groups") or []) if isinstance(g, dict)],
            "url": f"{self.base_url}/u/{uname}",
        }

    def probe_builtin_mcp(self) -> dict[str, Any]:
        """Probe whether the target Discourse instance exposes Discourse's built-in MCP endpoint."""
        url = f"{self.base_url}/mcp"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": self.user_agent},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=min(self.timeout, 10.0), context=self._ssl_context) as resp:
                return {"endpoint": url, "reachable": True, "status": resp.status}
        except urllib.error.HTTPError as exc:
            # 401/405 on GET /mcp means the endpoint exists and expects OAuth/POST
            return {
                "endpoint": url,
                "reachable": exc.code in (200, 401, 403, 405),
                "status": exc.code,
            }
        except urllib.error.URLError as exc:
            return {"endpoint": url, "reachable": False, "error": str(exc.reason)}

    # ── Safe drafting (never writes to Discourse) ─────────────────────────

    def draft_reply(
        self,
        topic_id: int,
        body: str,
        *,
        reply_to_post_number: int | None = None,
        citations: list[str] | None = None,
    ) -> DraftReply:
        t = self.topic(topic_id, include_raw=False, max_posts=5)
        cites = list(citations or [])
        if t.url and t.url not in cites:
            cites.insert(0, t.url)
        return DraftReply(
            topic_id=t.id,
            topic_title=t.title,
            category_slug=t.category_slug,
            body=body.strip(),
            reply_to_post_number=reply_to_post_number,
            citations=cites,
            published=False,
        )

    # ── Write endpoints (strictly fail-closed behind WriteGate) ───────────

    def _require_credentials(self, action: str) -> None:
        if not self.has_credentials:
            raise DiscourseError(
                f"Cannot run {action}: no Discourse credentials configured. "
                "Set AWDISCOURSE_API_KEY + AWDISCOURSE_API_USERNAME (or AWDISCOURSE_USER_API_KEY)."
            )

    def create_post(
        self,
        topic_id: int,
        raw: str,
        *,
        reply_to_post_number: int | None = None,
        category_slug: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        cslug = category_slug
        if not cslug:
            try:
                cslug = self.topic(topic_id, include_raw=False, max_posts=1).category_slug
            except DiscourseError:
                cslug = ""
        verdict = self.write_gate.check(
            "create_post",
            category_slug=cslug,
            approval_id=approval_id,
            body=raw,
        )
        self._require_credentials("create_post")
        payload: dict[str, Any] = {"topic_id": int(topic_id), "raw": raw}
        if reply_to_post_number is not None:
            payload["reply_to_post_number"] = int(reply_to_post_number)
        res = self.request_json("POST", "/posts.json", payload=payload)
        return {"post": res, "gate": verdict.to_dict()}

    def create_topic(
        self,
        title: str,
        raw: str,
        *,
        category_id: int | None = None,
        category_slug: str = "",
        tags: list[str] | None = None,
        approval_id: str = "",
    ) -> dict[str, Any]:
        if not (title or "").strip():
            raise ValueError("title must not be empty")
        cslug = category_slug
        cid = category_id
        if cslug and cid is None:
            for c in self.categories():
                if c.slug.lower() == cslug.strip().lower():
                    cid = c.id
                    break
        elif cid is not None and not cslug:
            cslug = self._category_slug_map().get(int(cid), "")

        verdict = self.write_gate.check(
            "create_topic",
            category_slug=cslug,
            approval_id=approval_id,
            body=raw,
        )
        self._require_credentials("create_topic")
        payload: dict[str, Any] = {"title": title.strip(), "raw": raw}
        if cid is not None:
            payload["category"] = int(cid)
        if tags:
            payload["tags"] = [str(t).strip() for t in tags if str(t).strip()]
        res = self.request_json("POST", "/posts.json", payload=payload)
        return {"topic": res, "gate": verdict.to_dict()}

    def update_site_setting(
        self,
        setting_name: str,
        value: Any,
        *,
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Update one Discourse admin site setting (strictly gated)."""
        key = setting_name.strip()
        if not re.fullmatch(r"[a-z0-9_]+", key):
            raise ValueError(f"Invalid Discourse site setting name: {setting_name!r}")
        verdict = self.write_gate.check(
            f"update_site_setting:{key}",
            category_slug="_admin",
            approval_id=approval_id,
        )
        self._require_credentials("update_site_setting")
        res = self.request_json("PUT", f"/admin/site_settings/{key}", payload={key: value})
        return {"setting": key, "result": res, "gate": verdict.to_dict()}

    # ── Built-in Discourse Chat API (read + WriteGate-guarded writes) ─────

    def _parse_chat_channel(self, raw: dict[str, Any]) -> ChatChannel:
        cid = int(raw.get("id") or 0)
        slug = str(raw.get("slug") or "")
        title = str(raw.get("title") or raw.get("name") or slug or f"channel-{cid}")
        chatable = raw.get("chatable") if isinstance(raw.get("chatable"), dict) else {}
        read_restricted = bool(
            chatable.get("read_restricted", False)
            or str(raw.get("chatable_type") or "") == "DirectMessage"
        )
        return ChatChannel(
            id=cid,
            name=title,
            slug=slug,
            description=str(raw.get("description") or ""),
            status=str(raw.get("status") or "open"),
            chatable_type=str(raw.get("chatable_type") or "Category"),
            chatable_id=int(raw["chatable_id"]) if raw.get("chatable_id") is not None else None,
            threading_enabled=bool(raw.get("threading_enabled", False)),
            read_restricted=read_restricted,
            url=f"{self.base_url}/chat/c/{slug or '-'}/{cid}" if cid else "",
        )

    def _parse_chat_message(self, raw: dict[str, Any], channel_id: int) -> ChatMessage:
        mid = int(raw.get("id") or 0)
        ch_id = int(raw.get("chat_channel_id") or channel_id or 0)
        user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
        username = str(user.get("username") or raw.get("username") or "")
        user_id = user.get("id") if user.get("id") is not None else raw.get("user_id")
        msg = str(raw.get("message") or "")
        cooked = str(raw.get("cooked") or "")
        in_reply_to = raw.get("in_reply_to") if isinstance(raw.get("in_reply_to"), dict) else {}
        reply_id = raw.get("in_reply_to_id") or in_reply_to.get("id")
        return ChatMessage(
            id=mid,
            channel_id=ch_id,
            username=username,
            user_id=int(user_id) if user_id is not None else None,
            message=msg,
            cooked=cooked,
            text=(msg or strip_html(cooked)).strip(),
            created_at=str(raw.get("created_at") or ""),
            thread_id=int(raw["thread_id"]) if raw.get("thread_id") is not None else None,
            in_reply_to_id=int(reply_id) if reply_id is not None else None,
            deleted=bool(raw.get("deleted_at") or raw.get("deleted")),
            url=f"{self.base_url}/chat/c/-/{ch_id}/{mid}" if ch_id and mid else "",
        )

    def chat_channels(self, *, status: str = "open", limit: int = 50) -> list[ChatChannel]:
        """List accessible Discourse Chat channels (`GET /chat/api/channels`)."""
        params: dict[str, Any] = {"limit": max(1, min(int(limit), 100))}
        if status:
            params["status"] = status
        doc = self.request_json("GET", "/chat/api/channels", params=params)
        items = doc.get("channels") if isinstance(doc, dict) else []
        return [self._parse_chat_channel(c) for c in (items or []) if isinstance(c, dict)]

    def chat_channel(self, channel_id: int) -> ChatChannel:
        """Fetch metadata for one Discourse Chat channel (`GET /chat/api/channels/:id`)."""
        doc = self.request_json("GET", f"/chat/api/channels/{int(channel_id)}")
        raw = doc.get("channel") if isinstance(doc, dict) and isinstance(doc.get("channel"), dict) else doc
        if not isinstance(raw, dict):
            raise DiscourseError(f"Unexpected chat channel response for {channel_id}")
        return self._parse_chat_channel(raw)

    def chat_messages(
        self,
        channel_id: int,
        *,
        page_size: int = 50,
        target_message_id: int | None = None,
        direction: str = "",
    ) -> list[ChatMessage]:
        """Fetch messages from a Discourse Chat channel (`GET /chat/api/channels/:id/messages`)."""
        params: dict[str, Any] = {"page_size": max(1, min(int(page_size), 50))}
        if target_message_id is not None:
            params["target_message_id"] = int(target_message_id)
        if direction:
            params["direction"] = direction
        doc = self.request_json("GET", f"/chat/api/channels/{int(channel_id)}/messages", params=params)
        items = doc.get("messages") if isinstance(doc, dict) else []
        return [
            self._parse_chat_message(m, int(channel_id))
            for m in (items or [])
            if isinstance(m, dict)
        ]

    def send_chat_message(
        self,
        channel_id: int,
        message: str,
        *,
        thread_id: int | None = None,
        in_reply_to_id: int | None = None,
        category_slug: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Send a message to a Discourse Chat channel (`POST /chat/:channel_id`, WriteGate-guarded)."""
        body = (message or "").strip()
        if not body:
            raise ValueError("message must not be empty")
        verdict = self.write_gate.check(
            "send_chat_message",
            category_slug=category_slug or f"chat:{int(channel_id)}",
            approval_id=approval_id,
            body=body,
        )
        self._require_credentials("send_chat_message")
        payload: dict[str, Any] = {"message": body}
        if thread_id is not None:
            payload["thread_id"] = int(thread_id)
        if in_reply_to_id is not None:
            payload["in_reply_to_id"] = int(in_reply_to_id)
        res = self.request_json("POST", f"/chat/{int(channel_id)}", payload=payload)
        return {"result": res, "message_id": res.get("message_id") if isinstance(res, dict) else None, "gate": verdict.to_dict()}

    def edit_chat_message(
        self,
        channel_id: int,
        message_id: int,
        message: str,
        *,
        category_slug: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Edit an existing Discourse Chat message (`PUT /chat/api/channels/:cid/messages/:mid`)."""
        body = (message or "").strip()
        if not body:
            raise ValueError("message must not be empty")
        verdict = self.write_gate.check(
            "edit_chat_message",
            category_slug=category_slug or f"chat:{int(channel_id)}",
            approval_id=approval_id,
            body=body,
        )
        self._require_credentials("edit_chat_message")
        res = self.request_json(
            "PUT",
            f"/chat/api/channels/{int(channel_id)}/messages/{int(message_id)}",
            payload={"message": body},
        )
        return {"result": res, "gate": verdict.to_dict()}

    def delete_chat_message(
        self,
        channel_id: int,
        message_id: int,
        *,
        category_slug: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Trash a Discourse Chat message (`DELETE /chat/api/channels/:cid/messages/:mid`)."""
        verdict = self.write_gate.check(
            "delete_chat_message",
            category_slug=category_slug or f"chat:{int(channel_id)}",
            approval_id=approval_id,
        )
        self._require_credentials("delete_chat_message")
        res = self.request_json(
            "DELETE",
            f"/chat/api/channels/{int(channel_id)}/messages/{int(message_id)}",
        )
        return {"result": res, "gate": verdict.to_dict()}

    def react_chat_message(
        self,
        channel_id: int,
        message_id: int,
        emoji: str,
        *,
        action: str = "add",
        category_slug: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Add or remove a reaction on a Discourse Chat message (`PUT /chat/:cid/react/:mid`)."""
        clean_emoji = (emoji or "").strip().strip(":")
        if not clean_emoji:
            raise ValueError("emoji must not be empty")
        act = "remove" if str(action).strip().lower() == "remove" else "add"
        verdict = self.write_gate.check(
            "react_chat_message",
            category_slug=category_slug or f"chat:{int(channel_id)}",
            approval_id=approval_id,
        )
        self._require_credentials("react_chat_message")
        res = self.request_json(
            "PUT",
            f"/chat/{int(channel_id)}/react/{int(message_id)}",
            payload={"emoji": clean_emoji, "react_action": act},
        )
        return {"result": res, "gate": verdict.to_dict()}
