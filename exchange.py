"""The Pattern Exchange — the two-way learning channel.

Two backends:

  LocalExchange  a directory on disk. Works today, works offline, and is how
                 the tests run. Point sibling agents at the same directory (a
                 shared volume, an S3/Blob sync, or a git repo) and the fleet
                 learns from each other with no platform involved.

  HttpExchange   the platform-hosted version. The wire contract is documented
                 below and in the README. It is behind config on purpose: the
                 endpoints are not fixed yet, so this backend stays disabled
                 until you can fill in real paths.

--- wire contract ------------------------------------------------------------

Consume (inbound findings published by sibling agents):

  GET  {base_url}{consume_path}?since=<iso8601>&limit=<int>
  ->   200 {"findings": [ {agent, kind, subject, detected_at, severity, detail} ]}

Publish (outbound patterns this agent learned):

  POST {base_url}{publish_path}
       {"agent": "cloud-pulse", "patterns": [ {type, subject, confidence,
        summary, observed_at, ttl_hours, evidence} ]}
  ->   2xx, body ignored

Auth: one of
  - Authorization: Bearer <token>   (token from config or PULSE_EXCHANGE_TOKEN)
  - an OIDC id-token, if the platform accepts workload identity

Anything the server returns that does not parse into a Finding is skipped
rather than crashing the run. An exchange outage must never take the agent
down — it degrades to local-only and says so in the result.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from .models import Finding, Pattern, iso, now, parse_time

log = logging.getLogger("pulse.exchange")


class Exchange(Protocol):
    name: str

    def consume(self, since_hours: int) -> list[Finding]:
        """Findings published by sibling agents."""
        ...

    def publish(self, patterns: list[Pattern]) -> int:
        """Share what we learned. Returns the number accepted."""
        ...


# --------------------------------------------------------------------------- #


class LocalExchange:
    """A directory of JSON files.

    Layout:
        <root>/findings/<agent>/*.json    written by siblings, read by us
        <root>/patterns/cloud-pulse/*.json  written by us, read by siblings

    A sibling agent's own result.json can be dropped straight into findings/ —
    the reader accepts either a bare list, a {"findings": [...]} envelope, or an
    agent result file with a `findings` array, which is what dns-drift and
    workflow-guard already emit.
    """

    name = "local"

    def __init__(self, root: str | Path, agent: str = "cloud-pulse") -> None:
        self.root = Path(root)
        self.agent = agent

    def consume(self, since_hours: int = 24) -> list[Finding]:
        findings_dir = self.root / "findings"
        if not findings_dir.is_dir():
            return []

        cutoff = now().timestamp() - since_hours * 3600
        collected: list[Finding] = []

        for path in sorted(findings_dir.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("skipping unreadable %s: %s", path.name, exc)
                continue

            agent_hint = data.get("agent") if isinstance(data, dict) else ""
            agent_hint = agent_hint or path.parent.name

            if isinstance(data, list):
                records = data
            elif isinstance(data, dict):
                records = data.get("findings") or data.get("value") or []
                # Carry the run timestamp down to findings that lack their own.
                run_time = data.get("ran_at") or data.get("detected_at")
                if run_time:
                    records = [
                        {**r, "detected_at": r.get("detected_at") or run_time}
                        for r in records
                        if isinstance(r, dict)
                    ]
            else:
                continue

            for record in records:
                if not isinstance(record, dict):
                    continue
                finding = Finding.from_dict(record, agent_hint=agent_hint)
                if finding and finding.detected_at.timestamp() >= cutoff:
                    collected.append(finding)

        return collected

    def publish(self, patterns: list[Pattern]) -> int:
        if not patterns:
            return 0
        out_dir = self.root / "patterns" / self.agent
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = now().strftime("%Y%m%dT%H%M%SZ")
        path = out_dir / f"patterns-{stamp}.json"
        payload = {
            "agent": self.agent,
            "published_at": iso(now()),
            "patterns": [p.to_dict() for p in patterns],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        # Keep the directory from growing without bound.
        existing = sorted(out_dir.glob("patterns-*.json"))
        for stale in existing[:-50]:
            stale.unlink(missing_ok=True)

        return len(patterns)


# --------------------------------------------------------------------------- #


class HttpExchange:
    """Platform-hosted exchange. Disabled unless configured with real paths."""

    name = "http"

    def __init__(
        self,
        base_url: str,
        consume_path: str = "",
        publish_path: str = "",
        token: str = "",
        timeout: float = 10.0,
        agent: str = "cloud-pulse",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.consume_path = consume_path
        self.publish_path = publish_path
        self.token = token
        self.timeout = timeout
        self.agent = agent

    @property
    def configured(self) -> bool:
        return bool(self.base_url and (self.consume_path or self.publish_path))

    def _request(self, url: str, payload: dict[str, Any] | None = None) -> Any:
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            url,
            data=data,
            method="POST" if data else "GET",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"{self.agent}/1.0",
                **({"Authorization": f"Bearer {self.token}"} if self.token else {}),
            },
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            body = response.read()
        return json.loads(body) if body else {}

    def consume(self, since_hours: int = 24) -> list[Finding]:
        if not self.consume_path:
            return []
        since = iso(parse_time(now().timestamp() - since_hours * 3600))
        url = f"{self.base_url}{self.consume_path}?since={since}&limit=500"
        try:
            data = self._request(url)
        except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
            log.warning("exchange consume failed, continuing local-only: %s", exc)
            return []

        records = data.get("findings") if isinstance(data, dict) else data
        collected = []
        for record in records or []:
            if isinstance(record, dict):
                finding = Finding.from_dict(record)
                if finding:
                    collected.append(finding)
        return collected

    def publish(self, patterns: list[Pattern]) -> int:
        if not self.publish_path or not patterns:
            return 0
        url = f"{self.base_url}{self.publish_path}"
        payload = {
            "agent": self.agent,
            "published_at": iso(now()),
            "patterns": [p.to_dict() for p in patterns],
        }
        try:
            self._request(url, payload)
        except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
            log.warning("exchange publish failed, patterns kept locally: %s", exc)
            return 0
        return len(patterns)


# --------------------------------------------------------------------------- #


class FanoutExchange:
    """Writes to every configured backend, reads from all of them.

    Lets you run local-only today and add the platform backend later without
    touching the agent: patterns keep landing on disk either way, so nothing is
    lost while the hosted endpoints are still being settled.
    """

    name = "fanout"

    def __init__(self, backends: list[Exchange]) -> None:
        self.backends = [b for b in backends if b is not None]

    def consume(self, since_hours: int = 24) -> list[Finding]:
        seen: set[tuple[str, str, str]] = set()
        collected: list[Finding] = []
        for backend in self.backends:
            for finding in backend.consume(since_hours):
                key = (finding.agent, finding.subject, iso(finding.detected_at))
                if key in seen:
                    continue
                seen.add(key)
                collected.append(finding)
        return collected

    def publish(self, patterns: list[Pattern]) -> int:
        return max((backend.publish(patterns) for backend in self.backends), default=0)
