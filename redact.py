"""Two-channel reporting.

A public agent listed on a trust platform publishes its track record, not its
employer's infrastructure. Everything here exists to make one thing true: the
public channel can be read by a stranger without telling them anything about
the subscription being watched.

  public   counts, severities, rule/anomaly kinds, timings, hashed actor keys
  private  principals, IPs, resource IDs, subscription IDs, full event records

The private file is gitignored and never uploaded as a workflow artifact.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

# Subscription/tenant GUIDs, ARM IDs, IPs, and anything with an @ in it.
GUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE
)
ARM_ID_RE = re.compile(r"/subscriptions/\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.\w+\b")
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Keys whose values never appear in the public channel, at any nesting depth.
PRIVATE_KEYS = {
    "principal",
    "subject",
    "ip",
    "tenant",
    "id",
    "resource_id",
    "correlation_id",
    "scope",
    "group",
    "source_ref",
    "detail",
    "name",
}

# Keys that are safe and must survive redaction even though they look sensitive.
KEEP_KEYS = {"key", "actor_key", "resource_type", "operation", "type", "kind"}


def subject_key(value: str) -> str:
    """A stable, non-reversible stand-in for a watched subject.

    Subjects are the domains, resource names and repository paths siblings match
    on, so the exchange needs them in the clear. The public track record does
    not: two runs mentioning the same subject should be linkable, and that is
    all. Same salt-free hash the baseline uses for actors, for the same reason —
    stable across runs, useless to a reader.
    """
    if not value:
        return ""
    return "subj:" + hashlib.sha256(value.lower().encode()).hexdigest()[:12]


def scrub_text(value: str) -> str:
    value = ARM_ID_RE.sub("<resource-id>", value)
    value = GUID_RE.sub("<guid>", value)
    value = EMAIL_RE.sub("<principal>", value)
    value = IPV4_RE.sub("<ip>", value)
    return value


def redact(node: Any, drop_private_keys: bool = True) -> Any:
    """Recursively sanitize a JSON-serializable structure for publication."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in KEEP_KEYS:
                out[key] = redact(value, drop_private_keys)
                continue
            if drop_private_keys and key in PRIVATE_KEYS:
                if key == "subject" and isinstance(value, str) and value:
                    out["subject_key"] = subject_key(value)
                elif isinstance(value, str) and value:
                    out[key] = "<redacted>"
                continue
            out[key] = redact(value, drop_private_keys)
        return out
    if isinstance(node, list):
        return [redact(item, drop_private_keys) for item in node]
    if isinstance(node, str):
        return scrub_text(node)
    return node


def public_result(result: dict[str, Any]) -> dict[str, Any]:
    """The version that is safe to publish and to upload as an artifact.

    Note the asymmetry with what goes on the wire to the Pattern Exchange: the
    exchange is a fleet-internal channel and gets subjects in the clear, because
    a pattern a sibling cannot match on is worthless. This artifact is the
    public track record, so it carries counts and hashes instead.
    """
    published = redact(result)

    # Full pattern bodies belong on the exchange, not in the public record.
    patterns = result.get("patterns_shared") or []
    counts: dict[str, int] = {}
    for pattern in patterns:
        counts[str(pattern.get("type", "unknown"))] = (
            counts.get(str(pattern.get("type", "unknown")), 0) + 1
        )
    published.pop("patterns_shared", None)
    published["patterns_shared_summary"] = {
        "total": len(patterns),
        "by_type": dict(sorted(counts.items())),
    }

    published["channel"] = "public"
    published["redaction"] = (
        "principals, IPs, resource IDs, subscription IDs and watched subjects "
        "are removed; actors and subjects appear only as hash keys, stable "
        "across runs but not reversible. Full pattern bodies go to the Pattern "
        "Exchange, which is a fleet-internal channel, not to this artifact."
    )
    return published


def private_result(result: dict[str, Any]) -> dict[str, Any]:
    """Full detail. Stays on the runner or goes to your own mailbox."""
    return {**result, "channel": "private"}


def assert_clean(
    published: dict[str, Any], forbidden_subjects: set[str] | None = None
) -> list[str]:
    """Belt and braces: re-scan the public payload for leaks.

    Called on every run, and asserted in the test suite. A redaction function
    nobody verifies is a redaction function that stopped working three commits
    ago.
    """
    import json

    blob = json.dumps(published)
    leaks: list[str] = []

    # Exact-match check against the subjects seen this cycle. Precise, so it
    # cannot false-positive on an operation name that happens to look like a
    # hostname, and self-maintaining as new subjects appear.
    for subject in sorted(forbidden_subjects or set()):
        if len(subject) > 3 and subject.lower() in blob.lower():
            leaks.append(f"subject: {subject}")
    for label, pattern in (
        ("arm_resource_id", ARM_ID_RE),
        ("guid", GUID_RE),
        ("email", EMAIL_RE),
        ("ipv4", IPV4_RE),
    ):
        for match in pattern.findall(blob):
            leaks.append(f"{label}: {match}")
    return leaks
