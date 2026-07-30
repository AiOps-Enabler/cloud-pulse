"""Event sources.

One interface, three implementations:

  ReplaySource   reads a JSON file of provider events — how the tests and the
                 demo run, with no cloud account involved
  AzureMonitor   polls the Azure Activity Log (near real time, read-only)
  WebhookSource  receives Azure Event Grid pushes (true real time)

Adding AWS CloudTrail or GCP Audit Logs means writing one more class with a
`poll()` method and a normalizer. Nothing above this layer changes.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable, Protocol

from .models import Actor, ChangeEvent, Resource, iso, now, parse_time

log = logging.getLogger("pulse.sources")

# Control-plane noise. Reads and internal policy chatter are not changes.
IGNORED_OPERATIONS = re.compile(
    r"(/read$|^microsoft\.(insights|resourcehealth|advisor|alertsmanagement)/)",
    re.IGNORECASE,
)


class EventSource(Protocol):
    name: str

    def poll(self) -> list[ChangeEvent]:
        """Return events not previously returned. Must be safe to call in a loop."""
        ...


# --------------------------------------------------------------------------- #
# normalization
# --------------------------------------------------------------------------- #


def _principal_type(claims: dict[str, Any], caller: str) -> str:
    idp = str(claims.get("idp") or claims.get("http://schemas.microsoft.com/identity/claims/identityprovider") or "")
    if claims.get("appid") and "@" not in caller:
        return "service_principal"
    if "MSI" in idp or "managed" in idp.lower():
        return "managed_identity"
    if "@" in caller:
        return "user"
    return "unknown"


def parse_azure_resource_id(resource_id: str) -> Resource:
    """Pull the useful parts out of an ARM resource ID."""
    rid = resource_id or ""
    sub = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
    group = re.search(r"/resourceGroups/([^/]+)", rid, re.IGNORECASE)
    provider = re.search(r"/providers/([^/]+)/(.+)$", rid, re.IGNORECASE)

    rtype, name = "", ""
    if provider:
        namespace = provider.group(1)
        tail = provider.group(2).split("/")
        # tail alternates type/name: dnszones/example.com/A/www
        types = tail[0::2]
        names = tail[1::2]
        rtype = f"{namespace}/{'/'.join(types)}"
        name = "/".join(names)

    return Resource(
        id=rid,
        type=rtype,
        name=name or (rid.rsplit("/", 1)[-1] if rid else ""),
        group=group.group(1) if group else "",
        scope=sub.group(1) if sub else "",
    )


def normalize_azure_activity(record: dict[str, Any]) -> ChangeEvent | None:
    """Azure Activity Log record (SDK object dict or Event Grid payload) -> ChangeEvent."""
    def pick(*keys: str, default: Any = "") -> Any:
        for key in keys:
            cursor: Any = record
            for part in key.split("."):
                if isinstance(cursor, dict) and part in cursor:
                    cursor = cursor[part]
                else:
                    cursor = None
                    break
            if cursor not in (None, ""):
                return cursor
        return default

    operation = str(
        pick("operationName.value", "operationName", "data.operationName", default="")
    )
    if not operation or IGNORED_OPERATIONS.search(operation):
        return None

    status = str(pick("status.value", "status", "data.status", default="Success"))
    if status.lower() in {"started", "accepted"}:
        # Wait for the terminal record so we do not report the same change twice.
        return None

    claims = pick("claims", "data.claims", default={}) or {}
    if not isinstance(claims, dict):
        claims = {}
    caller = str(pick("caller", "data.caller", default=""))

    resource = parse_azure_resource_id(
        str(pick("resource_id", "resourceId", "data.resourceId", "resourceUri", default=""))
    )
    resource.region = str(pick("resource_location", "location", default=""))

    event_id = str(
        pick("event_data_id", "eventDataId", "id", "data.correlationId", default="")
    ) or f"{operation}:{iso(now())}"

    return ChangeEvent(
        id=event_id,
        source="azure",
        operation=operation,
        occurred_at=parse_time(
            pick("event_timestamp", "eventTimestamp", "data.eventTimestamp", "eventTime")
        ),
        actor=Actor(
            principal=caller,
            principal_type=_principal_type(claims, caller),
            ip=str(pick("http_request.clientIpAddress", "httpRequest.clientIpAddress", default="")),
            tenant=str(pick("tenant_id", "tenantId", default="")),
        ),
        resource=resource,
        outcome=status,
        correlation_id=str(pick("correlation_id", "correlationId", default="")),
        raw_category=str(pick("category.value", "category", default="Administrative")),
    )


# --------------------------------------------------------------------------- #
# replay
# --------------------------------------------------------------------------- #


class ReplaySource:
    """Reads provider events from a JSON file. No cloud account required.

    This is how the test suite runs and how you demo the agent before anyone
    has handed you credentials.
    """

    name = "replay"

    def __init__(self, path: str | Path, drain: bool = True) -> None:
        self.path = Path(path)
        self.drain = drain
        self._done = False

    def poll(self) -> list[ChangeEvent]:
        if self._done and self.drain:
            return []
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        records: Iterable[dict[str, Any]] = (
            raw.get("value") or raw.get("records") or raw if isinstance(raw, list) else raw.get("value", [])
        )
        events = [e for e in (normalize_azure_activity(r) for r in records) if e]
        self._done = True
        return sorted(events, key=lambda e: e.occurred_at)


# --------------------------------------------------------------------------- #
# azure activity log
# --------------------------------------------------------------------------- #


class AzureMonitorSource:
    """Polls the Azure Activity Log.

    Requires only the built-in **Reader** role at subscription scope. It reads
    the control plane; it cannot change anything, and it never touches data
    plane contents.

    Latency note: this is near real time, not instant. Azure's own Activity Log
    ingestion is typically under a minute for administrative events but is not
    contractually bounded. If you need push semantics, use WebhookSource.
    """

    name = "azure_monitor"

    def __init__(
        self,
        subscription_id: str,
        lookback_minutes: int = 15,
        overlap_seconds: int = 90,
        credential: Any = None,
    ) -> None:
        if not subscription_id:
            raise ValueError("subscription_id is required for the azure source")

        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.monitor import MonitorManagementClient
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise RuntimeError(
                "azure source needs azure-identity and azure-mgmt-monitor: "
                "pip install -r requirements.txt"
            ) from exc

        self.subscription_id = subscription_id
        self.overlap_seconds = overlap_seconds
        self._credential = credential or DefaultAzureCredential()
        self._client = MonitorManagementClient(self._credential, subscription_id)
        self._cursor = now() - timedelta(minutes=lookback_minutes)
        self._seen: set[str] = set()

    def poll(self) -> list[ChangeEvent]:
        # Overlap the window on every poll: Activity Log records can land out of
        # order, and a missed control-plane delete is worse than a duplicate.
        window_start = self._cursor - timedelta(seconds=self.overlap_seconds)
        window_end = now()
        odata = (
            f"eventTimestamp ge '{iso(window_start)}' and "
            f"eventTimestamp le '{iso(window_end)}' and "
            f"eventChannels eq 'Admin, Operation'"
        )

        events: list[ChangeEvent] = []
        try:
            for record in self._client.activity_logs.list(filter=odata):
                data = record.as_dict() if hasattr(record, "as_dict") else dict(record)
                event = normalize_azure_activity(data)
                if event is None or event.id in self._seen:
                    continue
                self._seen.add(event.id)
                events.append(event)
        except Exception as exc:  # noqa: BLE001 - surfaced as a run error
            log.error("activity log query failed: %s: %s", type(exc).__name__, exc)
            raise

        self._cursor = window_end
        if len(self._seen) > 20000:
            self._seen = set(list(self._seen)[-10000:])

        return sorted(events, key=lambda e: e.occurred_at)


# --------------------------------------------------------------------------- #
# event grid webhook
# --------------------------------------------------------------------------- #


class WebhookSource:
    """Receives Azure Event Grid pushes — genuine real time.

    Wire a system topic on the subscription to `http://<host>:<port>/events`.
    Handles the Event Grid validation handshake, buffers events, and hands them
    over on poll(). Run behind TLS termination; this listener speaks plain HTTP
    and does not authenticate callers beyond an optional shared secret.
    """

    name = "webhook"

    def __init__(self, host: str = "0.0.0.0", port: int = 8080, secret: str = "") -> None:
        self.host = host
        self.port = port
        self.secret = secret
        self._buffer: list[ChangeEvent] = []
        self._server: Any = None

    def start(self) -> None:
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        source = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # quieter
                log.debug("webhook %s", fmt % args)

            def _reply(self, code: int, body: dict[str, Any] | None = None) -> None:
                payload = json.dumps(body or {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:  # noqa: N802 - stdlib naming
                if source.secret and self.headers.get("X-Pulse-Secret") != source.secret:
                    self._reply(403, {"error": "forbidden"})
                    return

                length = int(self.headers.get("Content-Length") or 0)
                try:
                    payload = json.loads(self.rfile.read(length) or b"[]")
                except json.JSONDecodeError:
                    self._reply(400, {"error": "invalid json"})
                    return

                records = payload if isinstance(payload, list) else [payload]

                # Event Grid subscription validation handshake.
                for record in records:
                    if record.get("eventType") == (
                        "Microsoft.EventGrid.SubscriptionValidationEvent"
                    ):
                        code = (record.get("data") or {}).get("validationCode", "")
                        self._reply(200, {"validationResponse": code})
                        return

                accepted = 0
                for record in records:
                    event = normalize_azure_activity(record)
                    if event:
                        source._buffer.append(event)
                        accepted += 1
                self._reply(200, {"accepted": accepted})

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        thread.start()
        log.info("webhook listening on %s:%s/events", self.host, self.port)

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def poll(self) -> list[ChangeEvent]:
        buffered, self._buffer = self._buffer, []
        return sorted(buffered, key=lambda e: e.occurred_at)
