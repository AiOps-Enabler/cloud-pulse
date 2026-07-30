"""Canonical models.

Everything in cloud-pulse speaks these three shapes, regardless of which cloud
the event came from or which sibling agent produced the finding. Provider
adapters translate into ChangeEvent; the exchange translates into Finding and
Pattern.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

ACTOR_TYPES = ("user", "service_principal", "managed_identity", "unknown")


def parse_time(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value or "").strip().replace("Z", "+00:00")
        # Azure emits 7-digit fractional seconds; fromisoformat wants 6 or fewer.
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Actor:
    """Who made the change."""

    principal: str = ""
    principal_type: str = "unknown"
    ip: str = ""
    tenant: str = ""

    @property
    def key(self) -> str:
        """Stable identity used by the baseline. Never the raw email/IP."""
        if not self.principal:
            return "unknown"
        digest = hashlib.sha256(self.principal.lower().encode()).hexdigest()[:12]
        return f"{self.principal_type}:{digest}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal": self.principal,
            "principal_type": self.principal_type,
            "ip": self.ip,
            "tenant": self.tenant,
            "key": self.key,
        }


@dataclass
class Resource:
    """What was changed."""

    id: str = ""
    type: str = ""
    name: str = ""
    group: str = ""
    scope: str = ""  # subscription / project / account, depending on provider
    region: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "group": self.group,
            "scope": self.scope,
            "region": self.region,
        }

    def subjects(self) -> set[str]:
        """Identifiers a sibling agent might independently know this resource by.

        dns-drift knows a DNS zone as `example.com`, not as an ARM resource ID.
        These are the strings correlation matches on.
        """
        found = {s for s in (self.name.lower(), self.id.lower()) if s}

        # Azure DNS: /subscriptions/../dnszones/example.com/A/www
        zone = re.search(r"/dnszones/([^/]+)", self.id, re.IGNORECASE)
        if zone:
            found.add(zone.group(1).lower())

        # A record set name of the form `example.com/A/www` -> both parts
        if "/" in self.name:
            head = self.name.split("/", 1)[0].lower()
            found.add(head)

        # Anything that looks like a hostname is worth matching on
        for candidate in list(found):
            if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", candidate):
                found.add(candidate.lstrip("*.").lower())

        return {s for s in found if s}

    def matchable_subjects(self) -> set[str]:
        """Subjects worth publishing to the fleet.

        A sibling agent knows a zone as `example.com` and a repo as `org/repo`.
        It has never heard of an ARM resource ID or a role-assignment GUID, so
        publishing those is noise on the exchange and disclosure for no benefit.
        Correlation still matches on the full set; only publication is narrowed.
        """
        keep = set()
        for subject in self.subjects():
            if subject.startswith("/"):
                continue
            if re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                subject,
            ):
                continue
            keep.add(subject)
        return keep


@dataclass
class ChangeEvent:
    """A control-plane change, normalized across providers."""

    id: str
    source: str
    operation: str
    occurred_at: datetime
    actor: Actor = field(default_factory=Actor)
    resource: Resource = field(default_factory=Resource)
    outcome: str = "Success"
    correlation_id: str = ""
    observed_at: datetime = field(default_factory=now)
    raw_category: str = ""

    @property
    def namespace(self) -> str:
        """`Microsoft.Network/dnsZones/recordsets/write` -> `Microsoft.Network`."""
        return self.operation.split("/", 1)[0] if "/" in self.operation else self.operation

    @property
    def verb(self) -> str:
        tail = self.operation.rsplit("/", 1)[-1].lower()
        return tail if tail in {"write", "delete", "action", "read"} else "action"

    @property
    def is_destructive(self) -> bool:
        return self.verb == "delete"

    @property
    def baseline_key(self) -> str:
        """What the baseline learns frequencies for."""
        return f"{self.actor.key}|{self.operation.lower()}|{self.resource.type.lower()}"

    @property
    def lag_seconds(self) -> float:
        return max(0.0, (self.observed_at - self.occurred_at).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "operation": self.operation,
            "verb": self.verb,
            "occurred_at": iso(self.occurred_at),
            "observed_at": iso(self.observed_at),
            "lag_seconds": round(self.lag_seconds, 1),
            "outcome": self.outcome,
            "correlation_id": self.correlation_id,
            "actor": self.actor.to_dict(),
            "resource": self.resource.to_dict(),
        }


@dataclass
class Finding:
    """A finding published by a sibling agent, consumed from the exchange."""

    agent: str
    kind: str
    subject: str
    detected_at: datetime
    severity: str = "medium"
    detail: str = ""
    source_ref: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], agent_hint: str = "") -> Finding | None:
        agent = str(data.get("agent") or agent_hint or "").strip()
        subject = str(
            data.get("subject")
            or data.get("domain")
            or data.get("resource")
            or data.get("file")
            or ""
        ).strip().lower()
        if not agent or not subject:
            return None
        return cls(
            agent=agent,
            kind=str(data.get("kind") or data.get("rule") or "finding"),
            subject=subject,
            detected_at=parse_time(
                data.get("detected_at") or data.get("ran_at") or data.get("occurred_at")
            ),
            severity=str(data.get("severity") or "medium"),
            detail=str(data.get("detail") or data.get("summary") or ""),
            source_ref=str(data.get("source_ref") or data.get("run_url") or ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "kind": self.kind,
            "subject": self.subject,
            "detected_at": iso(self.detected_at),
            "severity": self.severity,
            "detail": self.detail,
            "source_ref": self.source_ref,
        }


@dataclass
class Pattern:
    """Something learned that is worth telling the other agents.

    This is the outbound half of the exchange. Patterns are deliberately small
    and subject-keyed so a sibling can look up "what does the fleet know about
    example.com" without understanding anything about Azure.
    """

    type: str
    subject: str
    confidence: float
    summary: str
    observed_at: datetime = field(default_factory=now)
    evidence: dict[str, Any] = field(default_factory=dict)
    agent: str = "cloud-pulse"
    ttl_hours: int = 168

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "type": self.type,
            "subject": self.subject,
            "confidence": round(self.confidence, 3),
            "summary": self.summary,
            "observed_at": iso(self.observed_at),
            "ttl_hours": self.ttl_hours,
            "evidence": self.evidence,
        }
