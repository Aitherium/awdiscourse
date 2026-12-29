"""Typed data models for awdiscourse."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class SiteInfo:
    base_url: str
    title: str
    description: str
    version: str = ""
    topic_count: int = 0
    post_count: int = 0
    user_count: int = 0
    active_users_7_days: int = 0
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw", None)
        return d


@dataclass(frozen=True)
class Category:
    id: int
    name: str
    slug: str
    description: str = ""
    topic_count: int = 0
    post_count: int = 0
    parent_category_id: int | None = None
    color: str = ""
    read_restricted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Post:
    id: int
    topic_id: int
    post_number: int
    username: str
    created_at: str
    updated_at: str = ""
    raw: str = ""
    cooked: str = ""
    text: str = ""
    like_count: int = 0
    reply_to_post_number: int | None = None
    trust_level: int = 0
    accepted_answer: bool = False
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Topic:
    id: int
    title: str
    slug: str
    category_id: int | None = None
    category_slug: str = ""
    posts_count: int = 0
    reply_count: int = 0
    views: int = 0
    like_count: int = 0
    created_at: str = ""
    last_posted_at: str = ""
    closed: bool = False
    archived: bool = False
    pinned: bool = False
    has_accepted_answer: bool = False
    tags: list[str] = field(default_factory=list)
    url: str = ""
    posts: list[Post] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["posts"] = [p.to_dict() for p in self.posts]
        return d


@dataclass(frozen=True)
class SearchHit:
    post_id: int
    topic_id: int
    topic_title: str
    topic_slug: str
    post_number: int
    username: str
    blurb: str
    created_at: str = ""
    like_count: int = 0
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DraftReply:
    topic_id: int
    topic_title: str
    category_slug: str
    body: str
    reply_to_post_number: int | None = None
    citations: list[str] = field(default_factory=list)
    published: bool = False

    def rendered_markdown(self) -> str:
        body = self.body.strip()
        if not self.citations:
            return body
        refs = "\n".join(f"- {c}" for c in self.citations)
        return f"{body}\n\n**Sources**\n{refs}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["rendered_markdown"] = self.rendered_markdown()
        return d


@dataclass(frozen=True)
class WriteGateVerdict:
    allowed: bool
    reason: str
    action: str
    category_slug: str = ""
    approval_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ChatChannel:
    id: int
    name: str
    slug: str = ""
    description: str = ""
    status: str = "open"
    chatable_type: str = "Category"
    chatable_id: int | None = None
    threading_enabled: bool = False
    read_restricted: bool = False
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ChatMessage:
    id: int
    channel_id: int
    username: str
    message: str
    user_id: int | None = None
    cooked: str = ""
    text: str = ""
    created_at: str = ""
    thread_id: int | None = None
    in_reply_to_id: int | None = None
    deleted: bool = False
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WebhookEvent:
    event_type: str
    event_name: str
    event_id: str
    instance: str
    verified: bool
    payload: dict[str, Any]
    topic_id: int | None = None
    post_id: int | None = None
    username: str = ""
    title: str = ""
    excerpt: str = ""
    url: str = ""
    chat_channel_id: int | None = None
    chat_message_id: int | None = None

    def to_flux_envelope(self) -> dict[str, Any]:
        """Convert to a standard event envelope suitable for HTTP event buses."""
        env: dict[str, Any] = {
            "schema": "awdiscourse.webhook.v1",
            "source": "awdiscourse",
            "event_type": f"discourse.{self.event_type}.{self.event_name}",
            "event_id": self.event_id,
            "instance": self.instance,
            "verified": self.verified,
            "topic_id": self.topic_id,
            "post_id": self.post_id,
            "username": self.username,
            "title": self.title,
            "excerpt": self.excerpt,
            "url": self.url,
        }
        if self.chat_channel_id is not None:
            env["chat_channel_id"] = self.chat_channel_id
        if self.chat_message_id is not None:
            env["chat_message_id"] = self.chat_message_id
        return env

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class OidcConfig:
    hostname: str
    issuer: str
    client_id: str
    client_secret_ref: str = ""
    scopes: tuple[str, ...] = ("openid", "profile", "email", "roles")
    redirect_uri: str = ""
    enable_local_logins: bool = False
    match_by_email: bool = True
    overrides_email: bool = True
    rp_initiated_logout: bool = True

    def callback_url(self) -> str:
        if self.redirect_uri:
            return self.redirect_uri
        host = self.hostname.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
        return f"https://{host}/auth/oidc/callback"

    def discovery_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["callback_url"] = self.callback_url()
        d["discovery_url"] = self.discovery_url()
        return d
