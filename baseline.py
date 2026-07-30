"""The learning half of the agent.

The baseline is a frequency model over (actor, operation, resource type) built
from the events the agent actually sees, persisted between runs. It answers one
question: is this change ordinary for this subscription?

Deliberately not machine learning. It is counting, with an explicit maturity
gate, because an ops agent that cannot explain why it alerted is an ops agent
people switch off. Every anomaly it raises comes with the counts behind it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import ChangeEvent, iso, now, parse_time

SCHEMA_VERSION = 2


@dataclass
class Observation:
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    hours: dict[str, int] = field(default_factory=dict)
    destructive: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "hours": self.hours,
            "destructive": self.destructive,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Observation:
        return cls(
            count=int(data.get("count", 0)),
            first_seen=str(data.get("first_seen", "")),
            last_seen=str(data.get("last_seen", "")),
            hours={str(k): int(v) for k, v in (data.get("hours") or {}).items()},
            destructive=int(data.get("destructive", 0)),
        )


@dataclass
class Anomaly:
    kind: str
    severity: str
    reason: str
    confidence: float
    event: ChangeEvent

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "reason": self.reason,
            "confidence": round(self.confidence, 3),
            "event": self.event.to_dict(),
        }


class Baseline:
    """Persisted counts of what normal looks like."""

    def __init__(
        self,
        path: Path,
        maturity_events: int = 200,
        maturity_hours: int = 48,
        important_subjects: set[str] | None = None,
    ) -> None:
        self.path = Path(path)
        self.maturity_events = maturity_events
        self.maturity_hours = maturity_hours
        self.important_subjects = important_subjects or set()

        self.observations: dict[str, Observation] = {}
        self.actors: dict[str, Observation] = {}
        self.total_events = 0
        self.started_at = ""
        self._load()

    # --- persistence ------------------------------------------------------ #

    def _load(self) -> None:
        if not self.path.exists():
            self.started_at = iso(now())
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.started_at = iso(now())
            return
        if int(data.get("schema_version", 0)) != SCHEMA_VERSION:
            # Forward compatibility: start clean rather than misread old counts.
            self.started_at = iso(now())
            return
        self.total_events = int(data.get("total_events", 0))
        self.started_at = str(data.get("started_at") or iso(now()))
        self.observations = {
            k: Observation.from_dict(v)
            for k, v in (data.get("observations") or {}).items()
        }
        self.actors = {
            k: Observation.from_dict(v) for k, v in (data.get("actors") or {}).items()
        }

    def save(self) -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "started_at": self.started_at,
            "updated_at": iso(now()),
            "total_events": self.total_events,
            "mature": self.is_mature,
            "actors": {k: v.to_dict() for k, v in self.actors.items()},
            "observations": {k: v.to_dict() for k, v in self.observations.items()},
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    # --- maturity --------------------------------------------------------- #

    @property
    def age_hours(self) -> float:
        if not self.started_at:
            return 0.0
        return (now() - parse_time(self.started_at)).total_seconds() / 3600

    @property
    def is_mature(self) -> bool:
        """Until both gates pass, the agent watches and learns but stays quiet.

        Alerting from a baseline of nine events means alerting on everything,
        which is the fastest way to get an agent muted forever.
        """
        return (
            self.total_events >= self.maturity_events
            and self.age_hours >= self.maturity_hours
        )

    @property
    def maturity_progress(self) -> dict[str, Any]:
        return {
            "mature": self.is_mature,
            "events_seen": self.total_events,
            "events_required": self.maturity_events,
            "age_hours": round(self.age_hours, 1),
            "age_required_hours": self.maturity_hours,
        }

    # --- scoring ---------------------------------------------------------- #

    def score(self, event: ChangeEvent) -> Anomaly | None:
        """Judge an event against what has been learned. Call before observe()."""
        key = event.baseline_key
        seen = self.observations.get(key)
        actor_seen = self.actors.get(event.actor.key)
        touches_important = bool(event.resource.subjects() & self.important_subjects)

        anomaly: Anomaly | None = None

        if actor_seen is None:
            anomaly = Anomaly(
                kind="new_actor",
                severity="high",
                reason=(
                    f"first change ever observed from this principal "
                    f"({event.actor.principal_type}); "
                    f"{len(self.actors)} known principal(s) in the baseline"
                ),
                confidence=0.8,
                event=event,
            )
        elif seen is None:
            anomaly = Anomaly(
                kind="new_operation_for_actor",
                severity="medium",
                reason=(
                    f"principal has {actor_seen.count} prior change(s) but has never "
                    f"performed {event.operation} on {event.resource.type or 'this type'}"
                ),
                confidence=0.6,
                event=event,
            )
        elif event.is_destructive and seen.destructive == 0:
            anomaly = Anomaly(
                kind="first_destructive",
                severity="high",
                reason=(
                    f"principal has {seen.count} prior change(s) of this kind, none "
                    "of them a delete"
                ),
                confidence=0.7,
                event=event,
            )
        else:
            hour = str(event.occurred_at.hour)
            if seen.count >= 20 and seen.hours.get(hour, 0) == 0:
                anomaly = Anomaly(
                    kind="unusual_hour",
                    severity="low",
                    reason=(
                        f"{seen.count} prior occurrences, none in the {hour}:00 UTC "
                        "hour"
                    ),
                    confidence=0.4,
                    event=event,
                )

        if anomaly is None:
            return None

        if touches_important:
            # A sibling agent has told us this subject matters. Escalate.
            order = ["low", "medium", "high", "critical"]
            idx = min(order.index(anomaly.severity) + 1, len(order) - 1)
            anomaly.severity = order[idx]
            anomaly.confidence = min(0.95, anomaly.confidence + 0.1)
            anomaly.reason += " — and this resource is under watch by a sibling agent"

        if not self.is_mature:
            # Record it, but say plainly that the baseline is still thin.
            anomaly.severity = "low"
            anomaly.confidence = round(anomaly.confidence * 0.5, 3)
            anomaly.reason += (
                f" (baseline immature: {self.total_events}/{self.maturity_events} "
                "events — reported for context, not as an alert)"
            )

        return anomaly

    def observe(self, event: ChangeEvent) -> None:
        """Fold an event into the model."""
        self.total_events += 1
        stamp = iso(event.occurred_at)
        hour = str(event.occurred_at.hour)

        for store, key in ((self.observations, event.baseline_key), (self.actors, event.actor.key)):
            entry = store.get(key)
            if entry is None:
                entry = Observation(first_seen=stamp)
                store[key] = entry
            entry.count += 1
            entry.last_seen = stamp
            entry.hours[hour] = entry.hours.get(hour, 0) + 1
            if event.is_destructive:
                entry.destructive += 1

    # --- outbound knowledge ----------------------------------------------- #

    def routine_actors(self, min_count: int = 10) -> list[tuple[str, Observation]]:
        """Actor/operation pairs established enough to call routine.

        Published to the exchange so siblings can suppress their own noise: if
        dns-drift knows a zone change came from a principal that has done the
        same thing 40 times, it does not need to page anybody.
        """
        return sorted(
            (
                (key, obs)
                for key, obs in self.observations.items()
                if obs.count >= min_count
            ),
            key=lambda item: -item[1].count,
        )
