#!/usr/bin/env python3
"""
Regenerate the test fixtures with timestamps relative to now.

Correlation and the exchange's consume window are both time-bounded, so
fixtures with hardcoded dates go stale and the tests start passing (or failing)
for the wrong reason. Run this before the suite; the suite runs it itself.

    python tests/make_fixtures.py
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


def ago(minutes: float) -> str:
    stamp = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    return stamp.isoformat(timespec="seconds").replace("+00:00", "Z")


SUB = "8f4c1a2e-6b7d-4e9f-a1c3-2d5e7f9b0a11"


def activity_log() -> dict:
    """Shaped like the Azure Activity Log REST response (`{"value": [...]}`)."""
    return {
        "value": [
            # --- correlates with the dns-drift MX finding below ---------- #
            {
                "eventDataId": "evt-0001",
                "eventTimestamp": ago(8),
                "operationName": {"value": "Microsoft.Network/dnszones/recordsets/write"},
                "status": {"value": "Succeeded"},
                "category": {"value": "Administrative"},
                "caller": "alice@contoso.com",
                "claims": {"idp": "https://sts.windows.net/contoso/"},
                "correlationId": "corr-aaa",
                "resourceId": (
                    f"/subscriptions/{SUB}/resourceGroups/rg-dns/providers/"
                    "Microsoft.Network/dnszones/example.com/MX/@"
                ),
                "httpRequest": {"clientIpAddress": "203.0.113.44"},
                "tenantId": "11112222-3333-4444-5555-666677778888",
            },
            # --- destructive change by a principal we have never seen ---- #
            {
                "eventDataId": "evt-0002",
                "eventTimestamp": ago(4),
                "operationName": {"value": "Microsoft.Network/dnszones/recordsets/delete"},
                "status": {"value": "Succeeded"},
                "category": {"value": "Administrative"},
                "caller": "b3f9c2d1-4a5e-4c7b-9d8e-1f2a3b4c5d6e",
                "claims": {"appid": "b3f9c2d1-4a5e-4c7b-9d8e-1f2a3b4c5d6e"},
                "correlationId": "corr-bbb",
                "resourceId": (
                    f"/subscriptions/{SUB}/resourceGroups/rg-dns/providers/"
                    "Microsoft.Network/dnszones/payments.contoso.com/TXT/_acme-challenge"
                ),
                "httpRequest": {"clientIpAddress": "198.51.100.7"},
            },
            # --- privilege change: always worth a look ------------------- #
            {
                "eventDataId": "evt-0003",
                "eventTimestamp": ago(12),
                "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                "status": {"value": "Succeeded"},
                "category": {"value": "Administrative"},
                "caller": "bob@contoso.com",
                "claims": {"idp": "https://sts.windows.net/contoso/"},
                "resourceId": (
                    f"/subscriptions/{SUB}/providers/Microsoft.Authorization/"
                    "roleAssignments/9c8b7a65-4321-4321-4321-0f1e2d3c4b5a"
                ),
                "httpRequest": {"clientIpAddress": "203.0.113.9"},
            },
            # --- routine CI deployment ----------------------------------- #
            {
                "eventDataId": "evt-0004",
                "eventTimestamp": ago(20),
                "operationName": {"value": "Microsoft.Storage/storageAccounts/write"},
                "status": {"value": "Succeeded"},
                "category": {"value": "Administrative"},
                "caller": "c1d2e3f4-5678-4abc-9def-0123456789ab",
                "claims": {"appid": "c1d2e3f4-5678-4abc-9def-0123456789ab"},
                "resourceId": (
                    f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/"
                    "Microsoft.Storage/storageAccounts/stappprod01"
                ),
            },
            # --- must be filtered out: a read ---------------------------- #
            {
                "eventDataId": "evt-0005",
                "eventTimestamp": ago(3),
                "operationName": {"value": "Microsoft.Storage/storageAccounts/read"},
                "status": {"value": "Succeeded"},
                "caller": "alice@contoso.com",
                "resourceId": (
                    f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/"
                    "Microsoft.Storage/storageAccounts/stappprod01"
                ),
            },
            # --- must be filtered out: non-terminal record --------------- #
            {
                "eventDataId": "evt-0006",
                "eventTimestamp": ago(2),
                "operationName": {"value": "Microsoft.Compute/virtualMachines/write"},
                "status": {"value": "Started"},
                "caller": "alice@contoso.com",
                "resourceId": (
                    f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/"
                    "Microsoft.Compute/virtualMachines/vm-build-01"
                ),
            },
            # --- must be filtered out: platform noise -------------------- #
            {
                "eventDataId": "evt-0007",
                "eventTimestamp": ago(1),
                "operationName": {"value": "Microsoft.Insights/AlertRules/Activated/action"},
                "status": {"value": "Succeeded"},
                "caller": "system",
                "resourceId": f"/subscriptions/{SUB}/providers/Microsoft.Insights/alertRules/cpu",
            },
        ]
    }


def dns_drift_result() -> dict:
    """A real dns-drift result.json, as that agent already emits it."""
    return {
        "agent": "dns-drift",
        "version": "1.0.0",
        "ran_at": ago(2),
        "outcome": "success",
        "summary": "2 drift finding(s) across 3 domain(s)",
        "metrics": {"targets_checked": 3, "drifts_detected": 2},
        "findings": [
            {
                "domain": "example.com",
                "record_type": "MX",
                "kind": "drift",
                "added": ["10 mail2.example.com"],
                "removed": ["10 mail1.example.com"],
            },
            {
                "domain": "orphan.example.net",
                "record_type": "A",
                "kind": "drift",
                "added": ["203.0.113.99"],
                "removed": ["203.0.113.10"],
            },
        ],
        "errors": [],
    }


def workflow_guard_result() -> dict:
    return {
        "agent": "workflow-guard",
        "version": "1.0.0",
        "ran_at": ago(30),
        "outcome": "success",
        "summary": "1 finding(s) across 2 workflow(s)",
        "findings": [
            {
                "rule": "WG001",
                "severity": "high",
                "subject": "stappprod01",
                "kind": "unpinned_action",
                "detail": "vendor/deploy-action@main is a mutable ref",
                "file": ".github/workflows/deploy.yml",
            }
        ],
        "errors": [],
    }


def write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(FIXTURES.parent.parent)}")


def main() -> None:
    write(FIXTURES / "activity_log.json", activity_log())
    write(FIXTURES / "exchange" / "findings" / "dns-drift" / "result.json", dns_drift_result())
    write(
        FIXTURES / "exchange" / "findings" / "workflow-guard" / "result.json",
        workflow_guard_result(),
    )


if __name__ == "__main__":
    main()
