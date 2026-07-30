#!/usr/bin/env python3
"""
Tests for cloud-pulse. No test framework required:

    python tests/test_pulse.py

Everything here runs offline. The Azure source is exercised through its
normalizer and its config guard; the parts that need a real subscription are the
parts the replay source exists to stand in for.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import urllib.request
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Fixtures are time-relative, so refresh them before asserting on windows.
subprocess.run([sys.executable, str(Path(__file__).parent / "make_fixtures.py")],
               check=True, capture_output=True)

from pulse.baseline import Baseline  # noqa: E402
from pulse.correlate import correlate, is_change_finding, to_patterns  # noqa: E402
from pulse.exchange import LocalExchange  # noqa: E402
from pulse.models import (  # noqa: E402
    Actor,
    ChangeEvent,
    Finding,
    Resource,
    now,
    parse_time,
)
from pulse.redact import assert_clean, public_result, subject_key  # noqa: E402
from pulse.sources import (  # noqa: E402
    AzureMonitorSource,
    ReplaySource,
    WebhookSource,
    normalize_azure_activity,
    parse_azure_resource_id,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"

PASSED = 0
FAILED: list[str] = []


def check(name: str, condition: bool) -> None:
    global PASSED
    if condition:
        PASSED += 1
    else:
        FAILED.append(name)


def event(
    operation: str = "Microsoft.Network/dnszones/recordsets/write",
    principal: str = "alice@contoso.com",
    principal_type: str = "user",
    minutes_ago: float = 5,
    resource_id: str = "/subscriptions/sub-1/resourceGroups/rg/providers/"
    "Microsoft.Network/dnszones/example.com/MX/@",
    event_id: str = "e1",
) -> ChangeEvent:
    return ChangeEvent(
        id=event_id,
        source="azure",
        operation=operation,
        occurred_at=now() - timedelta(minutes=minutes_ago),
        actor=Actor(principal=principal, principal_type=principal_type, ip="203.0.113.1"),
        resource=parse_azure_resource_id(resource_id),
    )


# --- normalization ---------------------------------------------------------- #

RAW = json.loads((FIXTURES / "activity_log.json").read_text())["value"]

check("reads are filtered out",
      normalize_azure_activity(
          {"operationName": {"value": "Microsoft.Storage/storageAccounts/read"},
           "eventTimestamp": "2026-01-01T00:00:00Z"}) is None)
check("non-terminal (Started) records are filtered out",
      normalize_azure_activity(
          {"operationName": {"value": "Microsoft.Compute/virtualMachines/write"},
           "status": {"value": "Started"},
           "eventTimestamp": "2026-01-01T00:00:00Z"}) is None)
check("platform noise (Microsoft.Insights) is filtered out",
      normalize_azure_activity(
          {"operationName": {"value": "Microsoft.Insights/AlertRules/Activated/action"},
           "eventTimestamp": "2026-01-01T00:00:00Z"}) is None)

normalized = [e for e in (normalize_azure_activity(r) for r in RAW) if e]
check(f"7 fixture records normalize down to 4 changes (got {len(normalized)})",
      len(normalized) == 4)
check("Azure 7-digit fractional seconds parse",
      parse_time("2026-07-30T09:15:53.1234567Z").year == 2026)
check("naive timestamps are treated as UTC",
      parse_time("2026-07-30T09:15:53").tzinfo is not None)

dns_event = next(e for e in normalized if "dnszones" in e.operation and e.verb == "write")
check("principal type is inferred for a user", dns_event.actor.principal_type == "user")
check("principal type is inferred for a service principal",
      any(e.actor.principal_type == "service_principal" for e in normalized))
check("actor key is a stable non-reversible hash",
      dns_event.actor.key.startswith("user:")
      and "contoso" not in dns_event.actor.key
      and dns_event.actor.key == Actor(principal="ALICE@contoso.com",
                                       principal_type="user").key)
check("destructive operations are identified",
      any(e.is_destructive for e in normalized))

# --- resource parsing ------------------------------------------------------- #

parsed = parse_azure_resource_id(
    "/subscriptions/sub-1/resourceGroups/rg-dns/providers/"
    "Microsoft.Network/dnszones/example.com/MX/@"
)
check("resource group is extracted", parsed.group == "rg-dns")
check("resource type is extracted",
      parsed.type == "Microsoft.Network/dnszones/MX")
check("DNS zone name is a matchable subject", "example.com" in parsed.subjects())
check("ARM IDs are excluded from published subjects",
      not any(s.startswith("/") for s in parsed.matchable_subjects()))
check("bare GUIDs are excluded from published subjects",
      not parse_azure_resource_id(
          "/subscriptions/sub-1/providers/Microsoft.Authorization/roleAssignments/"
          "9c8b7a65-4321-4321-4321-0f1e2d3c4b5a"
      ).matchable_subjects() & {"9c8b7a65-4321-4321-4321-0f1e2d3c4b5a"})

# --- replay source ---------------------------------------------------------- #

replay = ReplaySource(FIXTURES / "activity_log.json")
first = replay.poll()
check("replay source returns normalized events", len(first) == 4)
check("replay source drains (no duplicate delivery)", replay.poll() == [])
check("replay events are ordered oldest first",
      [e.occurred_at for e in first] == sorted(e.occurred_at for e in first))

# --- baseline --------------------------------------------------------------- #

with tempfile.TemporaryDirectory() as tmp:
    base = Baseline(Path(tmp) / "b.json", maturity_events=3, maturity_hours=0)

    a1 = base.score(event(event_id="a"))
    check("an unseen principal is a new_actor anomaly",
          a1 is not None and a1.kind == "new_actor")
    check("an immature baseline downgrades to low and says so",
          a1.severity == "low" and "immature" in a1.reason)
    base.observe(event(event_id="a"))

    a2 = base.score(event(event_id="b", operation="Microsoft.Storage/storageAccounts/write"))
    check("a known principal doing something new is new_operation_for_actor",
          a2 is not None and a2.kind == "new_operation_for_actor")
    base.observe(event(event_id="b", operation="Microsoft.Storage/storageAccounts/write"))
    base.observe(event(event_id="c"))

    check("baseline matures once both gates pass", base.is_mature)

    repeat = base.score(event(event_id="d"))
    check("a repeat of known behaviour is not an anomaly", repeat is None)

    destructive = base.score(
        event(event_id="e", operation="Microsoft.Network/dnszones/recordsets/write")
    )
    check("known behaviour stays quiet after maturity", destructive is None)

    delete = event(event_id="f", operation="Microsoft.Network/dnszones/recordsets/delete")
    verdict = base.score(delete)
    check("a delete from a known actor is flagged",
          verdict is not None and verdict.kind == "new_operation_for_actor")

    base.important_subjects = {"example.com"}
    escalated = base.score(event(event_id="g", principal="carol@contoso.com"))
    check("a sibling-watched subject escalates severity",
          escalated is not None and escalated.severity == "critical"
          and "sibling" in escalated.reason)

    base.save()
    reloaded = Baseline(Path(tmp) / "b.json", maturity_events=3, maturity_hours=0)
    check("baseline survives a restart",
          reloaded.total_events == base.total_events and reloaded.is_mature)
    check("reloaded baseline recognizes previously seen behaviour",
          reloaded.score(event(event_id="h")) is None)

with tempfile.TemporaryDirectory() as tmp:
    fresh = Baseline(Path(tmp) / "b.json", maturity_events=1000, maturity_hours=0)
    for i in range(20):
        fresh.observe(event(event_id=f"x{i}", minutes_ago=5))
    check("an immature baseline reports progress honestly",
          fresh.maturity_progress["mature"] is False
          and fresh.maturity_progress["events_seen"] == 20)
    check("routine actors need a minimum observation count",
          fresh.routine_actors(min_count=50) == []
          and len(fresh.routine_actors(min_count=10)) == 1)

with tempfile.TemporaryDirectory() as tmp:
    # The baseline is the one piece of state that gets persisted between runs
    # and therefore travels through a CI cache or a mounted volume. It must be
    # safe to store: hashed actor keys, operations, resource types, counts.
    persisted = Baseline(Path(tmp) / "b.json", maturity_events=1, maturity_hours=0)
    for record in RAW:
        normalized_event = normalize_azure_activity(record)
        if normalized_event:
            persisted.observe(normalized_event)
    persisted.save()
    on_disk = (Path(tmp) / "b.json").read_text()
    check("the persisted baseline holds no principals",
          "alice@contoso.com" not in on_disk and "bob@contoso.com" not in on_disk)
    check("the persisted baseline holds no IPs", "203.0.113" not in on_disk)
    check("the persisted baseline holds no resource IDs",
          "/subscriptions/" not in on_disk)
    check("the persisted baseline holds no zone names",
          "payments.contoso.com" not in on_disk)
    check("the persisted baseline does hold hashed actor keys",
          "user:" in on_disk and "service_principal:" in on_disk)

# --- correlation ------------------------------------------------------------ #

drift = Finding(agent="dns-drift", kind="drift", subject="example.com",
                detected_at=now() - timedelta(minutes=2))
cause = event(minutes_ago=8)

result = correlate([cause], [drift], [], window_minutes=60)
check("a sibling finding is attributed to a preceding change",
      len(result.attributed) == 1 and not result.unexplained)
check("attribution confidence is high for a close match",
      result.attributed[0].confidence > 0.85)
check("attribution records the lag", 300 < result.attributed[0].lag_seconds < 420)

far = correlate([event(minutes_ago=600)], [drift], [], window_minutes=60)
check("a change outside the window does not attribute",
      not far.attributed and len(far.unexplained) == 1)

after = correlate([event(minutes_ago=0)], [drift], [], window_minutes=60)
check("a change after the detection cannot be its cause",
      not after.attributed and len(after.unexplained) == 1)

wrong_subject = correlate([event(resource_id="/subscriptions/s/resourceGroups/rg/"
                                "providers/Microsoft.Network/dnszones/other.test/A/@")],
                          [drift], [], window_minutes=60)
check("a different subject does not attribute", not wrong_subject.attributed)

parent = correlate(
    [event(resource_id="/subscriptions/s/resourceGroups/rg/providers/"
           "Microsoft.Network/dnszones/example.com/A/www")],
    [Finding(agent="dns-drift", kind="drift", subject="www.example.com",
             detected_at=now() - timedelta(minutes=2))],
    [], window_minutes=60)
check("a subdomain matches its parent zone with reduced confidence",
      len(parent.attributed) == 1
      and parent.attributed[0].matched_on == "parent_subject")

lint = Finding(agent="workflow-guard", kind="unpinned_action", subject="repo/app",
               detected_at=now() - timedelta(minutes=5))
check("static config findings are not change findings", not is_change_finding(lint))
check("drift findings are change findings", is_change_finding(drift))
context = correlate([cause], [drift, lint], [], window_minutes=60)
check("a lint finding is context, not unexplained",
      len(context.context_only) == 1 and not context.unexplained)

# --- patterns --------------------------------------------------------------- #

patterns = to_patterns(context, [], baseline_mature=True)
kinds = {p.type for p in patterns}
check("attribution produces a change_attribution pattern",
      "change_attribution" in kinds)
check("published patterns carry a subject a sibling can match on",
      any(p.subject == "example.com" for p in patterns))
check("patterns carry evidence, not just a verdict",
      all(isinstance(p.evidence, dict) for p in patterns))
check("unexplained patterns admit their own weakness",
      all("caveat" in p.evidence for p in to_patterns(
          correlate([], [drift], [], window_minutes=60), [], True)
          if p.type == "unexplained_change"))

guid_only = event(
    event_id="guid",
    operation="Microsoft.Authorization/roleAssignments/write",
    resource_id="/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/"
    "9c8b7a65-4321-4321-4321-0f1e2d3c4b5a",
)
from pulse.baseline import Anomaly  # noqa: E402

fallback = to_patterns(
    correlate([], [], [Anomaly("new_actor", "high", "r", 0.8, guid_only)]),
    [], baseline_mature=True)
check("a resource with no matchable subject falls back to a type: namespace",
      any(p.subject.startswith("type:") for p in fallback))
check("the type: namespace cannot collide with a real subject",
      not any(p.subject == "microsoft.authorization/roleassignments"
              for p in fallback))

# --- exchange --------------------------------------------------------------- #

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    exchange = LocalExchange(root)
    check("an empty exchange consumes nothing", exchange.consume(24) == [])

    findings_dir = root / "findings" / "dns-drift"
    findings_dir.mkdir(parents=True)
    (findings_dir / "result.json").write_text(
        (FIXTURES / "exchange" / "findings" / "dns-drift" / "result.json").read_text()
    )
    consumed = exchange.consume(24)
    check(f"a dns-drift result.json is consumed as findings (got {len(consumed)})",
          len(consumed) == 2)
    check("the agent name is carried through",
          all(f.agent == "dns-drift" for f in consumed))
    check("the run timestamp fills in per-finding detection times",
          all(f.detected_at.year >= 2026 for f in consumed))
    check("a domain field is understood as the subject",
          {f.subject for f in consumed} == {"example.com", "orphan.example.net"})

    (findings_dir / "broken.json").write_text("{not json")
    check("unreadable sibling files are skipped, not fatal",
          len(exchange.consume(24)) == 2)

    stale = root / "findings" / "old-agent"
    stale.mkdir(parents=True)
    (stale / "r.json").write_text(json.dumps({
        "agent": "old-agent", "ran_at": "2020-01-01T00:00:00Z",
        "findings": [{"subject": "ancient.test", "kind": "drift"}]}))
    check("findings outside the consume window are ignored",
          "ancient.test" not in {f.subject for f in exchange.consume(24)})

    count = exchange.publish([p for p in patterns])
    check("patterns are published", count == len(patterns))
    written = list((root / "patterns" / "cloud-pulse").glob("*.json"))
    check("published patterns land on disk", len(written) == 1)
    payload = json.loads(written[0].read_text())
    check("the published envelope names the publishing agent",
          payload["agent"] == "cloud-pulse" and len(payload["patterns"]) == len(patterns))
    check("publishing nothing is a no-op", exchange.publish([]) == 0)

# --- redaction -------------------------------------------------------------- #

sample = {
    "agent": "cloud-pulse",
    "findings": [{
        "event": {
            "actor": {"principal": "alice@contoso.com", "ip": "203.0.113.44",
                      "key": "user:abc123", "tenant": "1111-2222"},
            "resource": {"id": "/subscriptions/8f4c1a2e-6b7d-4e9f-a1c3-2d5e7f9b0a11/x",
                         "name": "example.com/MX/@",
                         "type": "Microsoft.Network/dnszones"},
            "operation": "Microsoft.Network/dnszones/recordsets/write",
        },
        "reason": "change by alice@contoso.com from 203.0.113.44",
    }],
    "correlation": {"attributed": [{"finding": {"subject": "example.com"}}],
                    "unexplained": [], "unwatched": [], "context_only": []},
    "patterns_shared": [{"type": "change_attribution", "subject": "example.com"},
                        {"type": "anomalous_change", "subject": "payments.contoso.com"}],
}
pub = public_result(sample)
blob = json.dumps(pub)
check("principals are removed from the public channel", "alice@contoso.com" not in blob)
check("IPs are removed from the public channel", "203.0.113.44" not in blob)
check("subscription IDs are removed from the public channel",
      "8f4c1a2e-6b7d-4e9f-a1c3-2d5e7f9b0a11" not in blob)
check("resource IDs are removed from the public channel",
      "/subscriptions/" not in blob)
check("subjects are removed from the public channel", "example.com" not in blob)
check("free-text reasons are scrubbed too, not just structured fields",
      "<principal>" in blob and "<ip>" in blob)
check("the actor hash key survives so runs stay linkable",
      "user:abc123" in blob)
check("subjects become stable hash keys",
      pub["correlation"]["attributed"][0]["finding"]["subject_key"]
      == subject_key("example.com"))
check("operation names survive (they are not sensitive)",
      "Microsoft.Network/dnszones/recordsets/write" in blob)
check("full pattern bodies are replaced by a type summary",
      "patterns_shared" not in pub
      and pub["patterns_shared_summary"]["total"] == 2
      and pub["patterns_shared_summary"]["by_type"]["anomalous_change"] == 1)
check("the self-check finds no leaks in the redacted payload",
      assert_clean(pub, {"example.com", "payments.contoso.com"}) == [])
check("the self-check actually catches a planted leak",
      assert_clean({"oops": "alice@contoso.com"}, set()) != [])
check("the self-check catches a leaked subject",
      assert_clean({"oops": "payments.contoso.com"}, {"payments.contoso.com"}) != [])

# --- azure source guard ----------------------------------------------------- #

try:
    AzureMonitorSource(subscription_id="")
    check("the azure source refuses to start without a subscription id", False)
except (ValueError, RuntimeError):
    check("the azure source refuses to start without a subscription id", True)

# --- webhook source --------------------------------------------------------- #

hook = WebhookSource(host="127.0.0.1", port=8099)
hook.start()
try:
    validation = urllib.request.urlopen(
        urllib.request.Request(
            "http://127.0.0.1:8099/events",
            data=json.dumps([{
                "eventType": "Microsoft.EventGrid.SubscriptionValidationEvent",
                "data": {"validationCode": "code-123"},
            }]).encode(),
            headers={"Content-Type": "application/json"},
        ),
        timeout=5,
    )
    body = json.loads(validation.read())
    check("Event Grid validation handshake is answered",
          body.get("validationResponse") == "code-123")

    push = urllib.request.urlopen(
        urllib.request.Request(
            "http://127.0.0.1:8099/events",
            data=json.dumps([RAW[0]]).encode(),
            headers={"Content-Type": "application/json"},
        ),
        timeout=5,
    )
    check("a pushed event is accepted", json.loads(push.read()).get("accepted") == 1)
    pushed = hook.poll()
    check("pushed events are delivered on poll", len(pushed) == 1)
    check("the webhook buffer drains", hook.poll() == [])
finally:
    hook.stop()

secured = WebhookSource(host="127.0.0.1", port=8098, secret="s3cret")
secured.start()
try:
    try:
        urllib.request.urlopen(
            urllib.request.Request(
                "http://127.0.0.1:8098/events",
                data=b"[]",
                headers={"Content-Type": "application/json"},
            ),
            timeout=5,
        )
        check("the webhook rejects a request without the shared secret", False)
    except urllib.error.HTTPError as exc:
        check("the webhook rejects a request without the shared secret",
              exc.code == 403)
finally:
    secured.stop()

# --- end to end ------------------------------------------------------------- #

with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    subprocess.run(
        [sys.executable, "-c",
         f"import shutil; shutil.copytree(r'{FIXTURES / 'exchange'}', r'{tmp_path / 'exchange'}')"],
        check=True,
    )
    proc = subprocess.run(
        [sys.executable, str(ROOT / "agent.py"),
         "--source", "replay",
         "--replay-file", str(FIXTURES / "activity_log.json"),
         "--exchange-dir", str(tmp_path / "exchange"),
         "--state-dir", str(tmp_path / "state"),
         "--config", str(ROOT / "config.yml"),
         "--once"],
        capture_output=True, text=True, cwd=tmp,
    )
    check(f"a full cycle exits 0 (stderr: {proc.stderr[-200:]})", proc.returncode == 0)
    out = json.loads((tmp_path / "result.json").read_text())
    check("the cycle reports success", out["outcome"] == "success")
    check("detection does not make the run a failure",
          out["metrics"]["anomalies_detected"] > 0 and out["outcome"] == "success")
    check("the public result declares its channel", out["channel"] == "public")
    check("a sibling finding was attributed end to end",
          out["metrics"]["findings_attributed"] == 1)
    check("an unexplained change was reported end to end",
          out["metrics"]["findings_unexplained"] == 1)
    check("patterns were shared end to end",
          out["metrics"]["patterns_published"] > 0)
    check("learning progress is reported",
          out["learning"]["events_required"] > 0)
    private = json.loads((tmp_path / "state" / "details.json").read_text())
    check("the private channel keeps the detail the public one drops",
          private["channel"] == "private"
          and "alice@contoso.com" in json.dumps(private))
    check("the private file is the only place detail lives",
          "alice@contoso.com" not in json.dumps(out))


# --------------------------------------------------------------------------- #

print(f"{PASSED} passed, {len(FAILED)} failed")
for name in FAILED:
    print(f"  FAIL  {name}")
sys.exit(1 if FAILED else 0)
