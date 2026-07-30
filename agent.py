#!/usr/bin/env python3
"""
cloud-pulse — a near-real-time control-plane watcher that learns from, and
teaches, the other agents in the fleet.

What it does on every cycle:

  1. pulls control-plane change events from a source (Azure Activity Log,
     Event Grid webhook, or a replay file)
  2. consumes findings published by sibling agents from the Pattern Exchange
  3. scores each change against a learned baseline of normal behaviour
  4. correlates sibling findings against changes — who caused the thing the
     other agent noticed, and which findings have no control-plane cause at all
  5. publishes what it learned back to the exchange as patterns
  6. writes a sanitized public result and a private detailed one

Outcome semantics: a cycle that successfully observes its source is a SUCCESS,
whether or not anomalies were found. Detection is the job. Only a cycle that
could not do its work (source unreachable, bad config, crash) is a FAILURE.

Usage:
    python agent.py --source replay --replay-file tests/fixtures/activity_log.json
    python agent.py --source azure --once
    python agent.py --source azure --interval 30        # daemon
    python agent.py --source webhook --port 8080        # push
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import yaml

from pulse import exchange as exchange_mod
from pulse import sources as sources_mod
from pulse.baseline import Baseline
from pulse.correlate import correlate, to_patterns
from pulse.models import iso, now
from pulse.redact import assert_clean, private_result, public_result

VERSION = "1.0.0"
AGENT = "cloud-pulse"

log = logging.getLogger(AGENT)

DEFAULTS: dict[str, Any] = {
    "source": "replay",
    "azure": {"subscription_id": "", "lookback_minutes": 15},
    "webhook": {"host": "0.0.0.0", "port": 8080, "secret_env": "PULSE_WEBHOOK_SECRET"},
    "exchange": {
        "local_dir": "exchange",
        "consume_hours": 24,
        "http": {
            "enabled": False,
            "base_url": "",
            "consume_path": "",
            "publish_path": "",
            "token_env": "PULSE_EXCHANGE_TOKEN",
        },
    },
    "baseline": {
        "path": "state/baseline.json",
        "maturity_events": 200,
        "maturity_hours": 48,
    },
    "correlation": {"window_minutes": 60},
    "reporting": {
        "public_out": "result.json",
        "private_out": "state/details.json",
    },
}


# --------------------------------------------------------------------------- #
# config
# --------------------------------------------------------------------------- #


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        return dict(DEFAULTS)
    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    config = deep_merge(DEFAULTS, raw)

    # Environment wins over the file, so CI never needs a mutated config.
    if env_sub := os.environ.get("AZURE_SUBSCRIPTION_ID"):
        config["azure"]["subscription_id"] = env_sub
    if env_source := os.environ.get("PULSE_SOURCE"):
        config["source"] = env_source
    return config


def build_source(config: dict[str, Any], args: argparse.Namespace) -> Any:
    kind = (args.source or config["source"]).lower()

    if kind == "replay":
        return sources_mod.ReplaySource(args.replay_file, drain=True)

    if kind == "azure":
        return sources_mod.AzureMonitorSource(
            subscription_id=config["azure"]["subscription_id"],
            lookback_minutes=int(config["azure"]["lookback_minutes"]),
        )

    if kind == "webhook":
        source = sources_mod.WebhookSource(
            host=config["webhook"]["host"],
            port=int(args.port or config["webhook"]["port"]),
            secret=os.environ.get(config["webhook"]["secret_env"], ""),
        )
        source.start()
        return source

    raise SystemExit(f"unknown source: {kind}")


def build_exchange(config: dict[str, Any]) -> Any:
    backends: list[Any] = [
        exchange_mod.LocalExchange(config["exchange"]["local_dir"], agent=AGENT)
    ]

    http_config = config["exchange"]["http"]
    if http_config.get("enabled"):
        http = exchange_mod.HttpExchange(
            base_url=http_config.get("base_url", ""),
            consume_path=http_config.get("consume_path", ""),
            publish_path=http_config.get("publish_path", ""),
            token=os.environ.get(http_config.get("token_env", ""), ""),
            agent=AGENT,
        )
        if http.configured:
            backends.append(http)
        else:
            log.warning(
                "exchange.http.enabled is true but base_url/paths are empty — "
                "running local-only"
            )

    return exchange_mod.FanoutExchange(backends)


# --------------------------------------------------------------------------- #
# one cycle
# --------------------------------------------------------------------------- #


def run_cycle(source: Any, exchange: Any, baseline: Baseline, config: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    errors: list[str] = []

    # --- 1. what siblings noticed ---------------------------------------- #
    findings = []
    try:
        findings = exchange.consume(int(config["exchange"]["consume_hours"]))
    except Exception as exc:  # noqa: BLE001 - exchange must never be fatal
        errors.append(f"exchange consume: {type(exc).__name__}: {exc}")
        log.warning("exchange consume failed: %s", exc)

    # Subjects a sibling cares about get escalated scoring. This is the
    # inbound half of learning: the fleet tells us where to look harder.
    baseline.important_subjects = {f.subject for f in findings}

    # --- 2. what the control plane did ----------------------------------- #
    events = []
    source_ok = True
    try:
        events = source.poll()
    except Exception as exc:  # noqa: BLE001 - a dead source is a failed cycle
        source_ok = False
        errors.append(f"source {getattr(source, 'name', '?')}: {type(exc).__name__}: {exc}")
        log.error("source poll failed: %s", exc)

    # --- 3. score, then learn -------------------------------------------- #
    anomalies = []
    for event in events:
        anomaly = baseline.score(event)  # judge against the old model
        baseline.observe(event)          # then fold it in
        if anomaly:
            anomalies.append(anomaly)

    # --- 4. join the two worlds ------------------------------------------ #
    correlation = correlate(
        events,
        findings,
        anomalies,
        window_minutes=int(config["correlation"]["window_minutes"]),
    )

    # --- 5. teach --------------------------------------------------------- #
    patterns = to_patterns(
        correlation, baseline.routine_actors(), baseline.is_mature
    )
    published = 0
    try:
        published = exchange.publish(patterns)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"exchange publish: {type(exc).__name__}: {exc}")
        log.warning("exchange publish failed: %s", exc)

    baseline.save()

    lag_values = [e.lag_seconds for e in events]
    outcome = "success" if source_ok else "failure"
    summary = (
        f"{len(events)} change(s) observed, {len(anomalies)} anomal(ies), "
        f"{len(correlation.attributed)} sibling finding(s) attributed, "
        f"{len(correlation.unexplained)} unexplained, {published} pattern(s) shared"
        if source_ok
        else f"source unavailable: {errors[0] if errors else 'unknown error'}"
    )

    return {
        "agent": AGENT,
        "version": VERSION,
        "ran_at": iso(now()),
        "outcome": outcome,
        "summary": summary,
        "metrics": {
            "events_observed": len(events),
            "anomalies_detected": len(anomalies),
            "sibling_findings_consumed": len(findings),
            "findings_attributed": len(correlation.attributed),
            "findings_unexplained": len(correlation.unexplained),
            "findings_context_only": len(correlation.context_only),
            "anomalies_unwatched": len(correlation.unwatched),
            "patterns_published": published,
            "max_observation_lag_seconds": round(max(lag_values), 1) if lag_values else 0,
            "baseline_events_total": baseline.total_events,
            "baseline_mature": baseline.is_mature,
            "exchange_errors": len([e for e in errors if e.startswith("exchange")]),
            "duration_ms": int((time.monotonic() - started) * 1000),
        },
        "learning": baseline.maturity_progress,
        "findings": [a.to_dict() for a in anomalies],
        "correlation": correlation.to_dict(),
        "patterns_shared": [p.to_dict() for p in patterns],
        "errors": errors,
    }


def collect_subjects(result: dict[str, Any]) -> set[str]:
    """Every subject string that passed through this cycle.

    Handed to the redaction self-check so it can verify none of them survived
    into the public artifact.
    """
    subjects: set[str] = set()
    correlation = result.get("correlation") or {}
    for attribution in correlation.get("attributed") or []:
        subjects.add(str((attribution.get("finding") or {}).get("subject", "")))
    for bucket in ("unexplained", "context_only"):
        for finding in correlation.get(bucket) or []:
            subjects.add(str(finding.get("subject", "")))
    for pattern in result.get("patterns_shared") or []:
        subjects.add(str(pattern.get("subject", "")))
    # `type:` subjects are resource types, not identifiers — non-sensitive by
    # policy and published in the clear elsewhere, so they are not leaks.
    return {s for s in subjects if s and not s.startswith("type:")}


def emit(result: dict[str, Any], config: dict[str, Any]) -> None:
    public = public_result(result)
    leaks = assert_clean(public, collect_subjects(result))
    if leaks:
        # Fail loudly rather than publish. A leak is worse than a missed run.
        log.error("redaction check failed, public output withheld: %s", leaks[:5])
        public = {
            "agent": AGENT,
            "version": VERSION,
            "ran_at": result["ran_at"],
            "outcome": "failure",
            "summary": "redaction check failed; public output withheld",
            "metrics": {},
            "findings": [],
            "errors": [f"redaction leak: {leak}" for leak in leaks[:5]],
        }

    public_path = Path(config["reporting"]["public_out"])
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.write_text(json.dumps(public, indent=2) + "\n", encoding="utf-8")

    private_path = Path(config["reporting"]["private_out"])
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_text(
        json.dumps(private_result(result), indent=2) + "\n", encoding="utf-8"
    )


def print_cycle(result: dict[str, Any]) -> None:
    metrics = result["metrics"]
    print(
        f"[{result['ran_at']}] {result['outcome']}  "
        f"events={metrics.get('events_observed', 0)} "
        f"anomalies={metrics.get('anomalies_detected', 0)} "
        f"attributed={metrics.get('findings_attributed', 0)} "
        f"unexplained={metrics.get('findings_unexplained', 0)} "
        f"shared={metrics.get('patterns_published', 0)}"
    )
    for anomaly in result["findings"]:
        event = anomaly["event"]
        print(
            f"  {anomaly['severity'].upper():<8} {anomaly['kind']}  "
            f"{event['operation']} — {anomaly['reason']}"
        )
    for item in result["correlation"]["attributed"]:
        finding = item["finding"]
        print(
            f"  ATTRIBUTED  {finding['agent']}/{finding['kind']} on "
            f"{finding['subject']} <- {item['event']['operation']} "
            f"({item['confidence']:.2f} confidence, "
            f"{int(item['lag_seconds'] // 60)}m earlier)"
        )
    for finding in result["correlation"]["unexplained"]:
        print(
            f"  UNEXPLAINED {finding['agent']}/{finding['kind']} on "
            f"{finding['subject']} — no control-plane cause found"
        )


# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--config", default="config.yml")
    parser.add_argument(
        "--source", choices=["replay", "azure", "webhook"], help="override config"
    )
    parser.add_argument(
        "--replay-file", default="tests/fixtures/activity_log.json"
    )
    parser.add_argument("--port", type=int, help="webhook port override")
    parser.add_argument(
        "--exchange-dir", help="override exchange.local_dir (useful for the demo)"
    )
    parser.add_argument(
        "--state-dir",
        help="override where the baseline and private detail file are written",
    )
    parser.add_argument("--once", action="store_true", help="run one cycle and exit")
    parser.add_argument(
        "--interval", type=int, default=30, help="seconds between cycles (daemon mode)"
    )
    parser.add_argument(
        "--max-cycles", type=int, default=0, help="stop after N cycles (0 = forever)"
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s %(message)s",
    )

    config = load_config(Path(args.config))
    if args.exchange_dir:
        config["exchange"]["local_dir"] = args.exchange_dir
    if args.state_dir:
        state = Path(args.state_dir)
        config["baseline"]["path"] = str(state / "baseline.json")
        config["reporting"]["private_out"] = str(state / "details.json")

    try:
        source = build_source(config, args)
    except (SystemExit, ValueError, RuntimeError) as exc:
        result = {
            "agent": AGENT,
            "version": VERSION,
            "ran_at": iso(now()),
            "outcome": "failure",
            "summary": f"could not start source: {exc}",
            "metrics": {},
            "findings": [],
            "correlation": {"attributed": [], "unexplained": [], "unwatched": []},
            "patterns_shared": [],
            "errors": [str(exc)],
            "learning": {},
        }
        emit(result, config)
        print(result["summary"], file=sys.stderr)
        return 1

    exchange = build_exchange(config)
    baseline = Baseline(
        path=Path(config["baseline"]["path"]),
        maturity_events=int(config["baseline"]["maturity_events"]),
        maturity_hours=int(config["baseline"]["maturity_hours"]),
    )

    stopping = {"flag": False}

    def handle_signal(signum: int, _frame: Any) -> None:
        log.info("signal %s received, finishing current cycle", signum)
        stopping["flag"] = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_signal)

    cycles = 0
    last_result: dict[str, Any] = {}

    while True:
        try:
            last_result = run_cycle(source, exchange, baseline, config)
        except Exception as exc:  # noqa: BLE001 - a crash is a reportable failure
            log.exception("cycle crashed")
            last_result = {
                "agent": AGENT,
                "version": VERSION,
                "ran_at": iso(now()),
                "outcome": "failure",
                "summary": f"cycle crashed: {type(exc).__name__}: {exc}",
                "metrics": {},
                "findings": [],
                "correlation": {"attributed": [], "unexplained": [], "unwatched": []},
                "patterns_shared": [],
                "errors": [f"{type(exc).__name__}: {exc}"],
                "learning": baseline.maturity_progress,
            }

        emit(last_result, config)
        print_cycle(last_result)
        cycles += 1

        if args.once or stopping["flag"]:
            break
        if args.max_cycles and cycles >= args.max_cycles:
            break

        slept = 0.0
        while slept < args.interval and not stopping["flag"]:
            time.sleep(min(0.5, args.interval - slept))
            slept += 0.5

        if stopping["flag"]:
            break

    if hasattr(source, "stop"):
        source.stop()

    print(f"\n{last_result.get('summary', 'no cycles run')}")
    return 1 if last_result.get("outcome") == "failure" else 0


if __name__ == "__main__":
    sys.exit(main())
