"""Fail-closed publish gate for agent writes to Discourse forums.

Why this exists:
An agent connected to a live community forum must NEVER post uninvited into human
categories by default. Every write action (`create_topic`, `create_post`,
`update_post`, `mark_solved`) passes through `WriteGate.check(...)`.

A write is permitted ONLY when at least one explicit condition holds:
1. An explicit `approval_id` (for example from a human Decision Card / approval record)
   is supplied, OR
2. The target `category_slug` is explicitly listed in `allow_categories`
   (configured via `AWDISCOURSE_BOT_ALLOW_CATEGORIES` by the forum operator), OR
3. The caller constructed the gate with `explicit_operator_mode=True` (intended
   only for direct human CLI invocations with `--yes` / `--approved`).

Anything else fails closed with `WriteGateDenied` and tells the caller how to
draft safely or obtain approval.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterable

from .models import WriteGateVerdict

_APPROVAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")


class WriteGateDenied(PermissionError):
    """Raised when an agent write is refused by the fail-closed publish gate."""

    def __init__(self, verdict: WriteGateVerdict) -> None:
        self.verdict = verdict
        super().__init__(verdict.reason)


def _normalize_slugs(values: Iterable[str] | None) -> frozenset[str]:
    if not values:
        return frozenset()
    out = set()
    for item in values:
        slug = str(item or "").strip().lower().lstrip("#")
        if slug:
            out.add(slug)
    return frozenset(out)


@dataclass(frozen=True)
class WriteGate:
    allow_categories: frozenset[str] = field(default_factory=frozenset)
    explicit_operator_mode: bool = False
    require_nonempty_body: bool = True

    @classmethod
    def from_env(cls, *, explicit_operator_mode: bool = False) -> WriteGate:
        raw = os.environ.get("AWDISCOURSE_BOT_ALLOW_CATEGORIES", "")
        cats = [p for p in raw.split(",") if p.strip()]
        return cls(
            allow_categories=_normalize_slugs(cats),
            explicit_operator_mode=explicit_operator_mode,
        )

    def evaluate(
        self,
        action: str,
        *,
        category_slug: str = "",
        approval_id: str = "",
        body: str | None = None,
    ) -> WriteGateVerdict:
        slug = (category_slug or "").strip().lower().lstrip("#")
        aid = (approval_id or "").strip()

        if self.require_nonempty_body and body is not None and not body.strip():
            return WriteGateVerdict(
                allowed=False,
                reason=f"Refused {action}: body is empty.",
                action=action,
                category_slug=slug,
                approval_id=aid,
            )

        if aid:
            if not _APPROVAL_ID_RE.match(aid):
                return WriteGateVerdict(
                    allowed=False,
                    reason=(
                        f"Refused {action}: invalid approval_id {aid!r} "
                        "(must be 3-128 chars [A-Za-z0-9._:-])."
                    ),
                    action=action,
                    category_slug=slug,
                    approval_id=aid,
                )
            return WriteGateVerdict(
                allowed=True,
                reason=f"Approved via approval_id={aid}.",
                action=action,
                category_slug=slug,
                approval_id=aid,
            )

        if slug and slug in self.allow_categories:
            return WriteGateVerdict(
                allowed=True,
                reason=f"Category '{slug}' is operator-allowlisted for automated writes.",
                action=action,
                category_slug=slug,
            )

        if self.explicit_operator_mode:
            return WriteGateVerdict(
                allowed=True,
                reason=f"Explicit operator approval granted for {action}.",
                action=action,
                category_slug=slug,
            )

        hint = (
            f"Refused {action} (fail-closed write gate): target category "
            f"{slug or '<unspecified>'!r} is not in AWDISCOURSE_BOT_ALLOW_CATEGORIES "
            "and no approval_id was provided. Use draft_reply first, obtain human "
            "approval (e.g., an approval_id from a Decision Card), or explicitly "
            "allowlist a bot-safe category."
        )
        return WriteGateVerdict(
            allowed=False,
            reason=hint,
            action=action,
            category_slug=slug,
        )

    def check(
        self,
        action: str,
        *,
        category_slug: str = "",
        approval_id: str = "",
        body: str | None = None,
    ) -> WriteGateVerdict:
        verdict = self.evaluate(
            action,
            category_slug=category_slug,
            approval_id=approval_id,
            body=body,
        )
        if not verdict.allowed:
            raise WriteGateDenied(verdict)
        return verdict
