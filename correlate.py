"""Correlation: joining what siblings noticed to what actually happened.

dns-drift can tell you an MX record changed. It cannot tell you who changed it,
from where, or whether that person changes it every Tuesday. The control plane
knows all three. Correlation is the whole reason this agent earns its place in
the fleet — on its own it is a change log, and change logs get ignored.

The output is three buckets, and the third one is the interesting one:

  attributed   a sibling finding with a matching control-plane change (explained)
  unexplained  a sibling finding with no matching change (nobody with access did
               this through the control plane — misconfiguration outside IaC, a
               change made at the registrar, or a compromise)
  unwatched    an anomalous change nobody else noticed
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .baseline import Anomaly
from .models import ChangeEvent, Finding, Pattern, iso


# Only findings that describe an observed *change* can have a control-plane
# cause. A static config finding (an unpinned action, a missing permissions
# block) is context: useful for knowing which subjects matter, meaningless to
# attribute. Putting those in the unexplained bucket would manufacture alarm
# out of a workflow-guard lint result.
CHANGE_KINDS = re.compile(
    r"(drift|change|modified|rotated|added|removed|deleted|created|missing|"
    r"restored|expired|rotation|new_)",
    re.IGNORECASE,
)


def is_change_finding(finding: Finding) -> bool:
    return bool(CHANGE_KINDS.search(finding.kind))


@dataclass
class Attribution:
    finding: Finding
    event: ChangeEvent
    lag_seconds: float
    confidence: float
    matched_on: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidence": round(self.confidence, 3),
            "matched_on": self.matched_on,
            "lag_seconds": round(self.lag_seconds, 1),
            "finding": self.finding.to_dict(),
            "event": self.event.to_dict(),
        }


@dataclass
class CorrelationResult:
    attributed: list[Attribution] = field(default_factory=list)
    unexplained: list[Finding] = field(default_factory=list)
    unwatched: list[Anomaly] = field(default_factory=list)
    context_only: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attributed": [a.to_dict() for a in self.attributed],
            "unexplained": [f.to_dict() for f in self.unexplained],
            "unwatched": [a.to_dict() for a in self.unwatched],
            "context_only": [f.to_dict() for f in self.context_only],
        }


def _confidence(lag_seconds: float, window_seconds: float, exact_subject: bool) -> float:
    """Closer in time and exactly the same subject means more confident.

    Linear decay is honest here. A change 30 seconds before a sibling noticed
    drift is almost certainly the cause; one 55 minutes before might be
    coincidence, and the number should say so.
    """
    proximity = max(0.0, 1.0 - (lag_seconds / window_seconds))
    base = 0.55 + 0.4 * proximity
    if not exact_subject:
        base -= 0.15
    return max(0.1, min(0.99, base))


def correlate(
    events: list[ChangeEvent],
    findings: list[Finding],
    anomalies: list[Anomaly],
    window_minutes: int = 60,
) -> CorrelationResult:
    """Join sibling findings to change events on subject and time proximity."""
    window_seconds = window_minutes * 60.0
    result = CorrelationResult()
    used_event_ids: set[str] = set()

    for finding in findings:
        if not is_change_finding(finding):
            # Not a change — it shapes what we watch, but it has no cause to find.
            result.context_only.append(finding)
            continue

        best: Attribution | None = None

        for event in events:
            subjects = event.resource.subjects()
            if not subjects:
                continue

            exact = finding.subject in subjects
            partial = not exact and any(
                finding.subject and (
                    finding.subject.endswith("." + s) or s.endswith("." + finding.subject)
                )
                for s in subjects
            )
            if not (exact or partial):
                continue

            # The change must precede the observation, within the window. A
            # change after the sibling noticed cannot be its cause.
            lag = (finding.detected_at - event.occurred_at).total_seconds()
            if lag < -60 or lag > window_seconds:
                continue

            candidate = Attribution(
                finding=finding,
                event=event,
                lag_seconds=max(0.0, lag),
                confidence=_confidence(max(0.0, lag), window_seconds, exact),
                matched_on="resource_subject" if exact else "parent_subject",
            )
            if best is None or candidate.confidence > best.confidence:
                best = candidate

        if best is None:
            result.unexplained.append(finding)
        else:
            result.attributed.append(best)
            used_event_ids.add(best.event.id)

    watched_subjects = {f.subject for f in findings}
    for anomaly in anomalies:
        if anomaly.event.id in used_event_ids:
            continue
        if anomaly.event.resource.subjects() & watched_subjects:
            continue
        result.unwatched.append(anomaly)

    return result


def to_patterns(
    result: CorrelationResult,
    routine: list[tuple[str, Any]],
    baseline_mature: bool,
) -> list[Pattern]:
    """Turn what we learned into the outbound half of the exchange.

    Patterns are subject-keyed and provider-agnostic on purpose. A sibling
    agent should be able to act on one without knowing what an ARM resource ID
    is, or that Azure exists.
    """
    patterns: list[Pattern] = []

    for attribution in result.attributed:
        event = attribution.event
        patterns.append(
            Pattern(
                type="change_attribution",
                subject=attribution.finding.subject,
                confidence=attribution.confidence,
                summary=(
                    f"{attribution.finding.agent} reported "
                    f"{attribution.finding.kind}; a matching control-plane change "
                    f"({event.operation}) occurred "
                    f"{int(attribution.lag_seconds // 60)} minute(s) earlier"
                ),
                evidence={
                    "operation": event.operation,
                    "actor_key": event.actor.key,
                    "actor_type": event.actor.principal_type,
                    "resource_type": event.resource.type,
                    "occurred_at": iso(event.occurred_at),
                    "matched_on": attribution.matched_on,
                    "reporting_agent": attribution.finding.agent,
                },
                ttl_hours=72,
            )
        )

    for finding in result.unexplained:
        patterns.append(
            Pattern(
                type="unexplained_change",
                subject=finding.subject,
                confidence=0.5 if baseline_mature else 0.3,
                summary=(
                    f"{finding.agent} reported {finding.kind} on this subject, and "
                    "no matching control-plane change was found in the correlation "
                    "window — the change did not come through the cloud API"
                ),
                evidence={
                    "reporting_agent": finding.agent,
                    "severity": finding.severity,
                    "detected_at": iso(finding.detected_at),
                    "caveat": (
                        "absence of a control-plane record is weak evidence unless "
                        "the ingestion window fully covers the detection time"
                    ),
                },
                ttl_hours=48,
            )
        )

    for anomaly in result.unwatched:
        publishable = sorted(anomaly.event.resource.matchable_subjects())[:3]
        if not publishable:
            # Nothing a sibling could match on. Key the pattern by resource type
            # in an explicitly separate namespace so it still counts toward
            # fleet-wide statistics without pretending to be a subject: a
            # resource type is not sensitive, and conflating the two namespaces
            # makes the redaction self-check unable to tell them apart.
            publishable = [f"type:{anomaly.event.resource.type.lower() or 'unknown'}"]
        for subject in publishable:
            patterns.append(
                Pattern(
                    type="anomalous_change",
                    subject=subject,
                    confidence=anomaly.confidence,
                    summary=(
                        f"unusual control-plane change ({anomaly.kind}): "
                        f"{anomaly.reason}"
                    ),
                    evidence={
                        "operation": anomaly.event.operation,
                        "actor_key": anomaly.event.actor.key,
                        "resource_type": anomaly.event.resource.type,
                        "severity": anomaly.severity,
                        "occurred_at": iso(anomaly.event.occurred_at),
                    },
                    ttl_hours=72,
                )
            )

    # Routine pairs are the most useful thing we can give a sibling: permission
    # to stay quiet. Published with a long TTL and no resource identifiers.
    if baseline_mature:
        for key, obs in routine[:25]:
            actor_key, operation, resource_type = (key.split("|") + ["", ""])[:3]
            patterns.append(
                Pattern(
                    type="routine_actor",
                    subject=resource_type or operation,
                    confidence=min(0.95, 0.5 + obs.count / 200),
                    summary=(
                        f"{operation} by this principal is established routine "
                        f"({obs.count} observations since {obs.first_seen[:10]})"
                    ),
                    evidence={
                        "actor_key": actor_key,
                        "operation": operation,
                        "resource_type": resource_type,
                        "observations": obs.count,
                        "active_hours_utc": sorted(obs.hours, key=lambda h: int(h)),
                    },
                    ttl_hours=336,
                )
            )

    return patterns
