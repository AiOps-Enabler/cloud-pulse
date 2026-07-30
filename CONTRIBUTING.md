# Contributing to cloud-pulse

Thanks for looking. This agent is bigger than its siblings because correlation needs structure, but the same rule applies: every module should be readable in one sitting.

## Getting set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install PyYAML                # azure extras only needed for --source azure
python tests/make_fixtures.py
python tests/test_pulse.py
```

Everything runs offline. The replay source exists so that no test and no demo needs a cloud account.

Fixtures are time-relative — correlation windows and the exchange consume window are both bounded — so `make_fixtures.py` regenerates them against the current clock. The suite runs it for you. If you hardcode a timestamp in a fixture, it will pass today and fail in a month.

## Adding a provider source

The most useful contribution, and the smallest interface in the codebase:

```python
class MySource:
    name = "cloudtrail"
    def poll(self) -> list[ChangeEvent]:
        ...   # return events not previously returned; safe to call in a loop
```

Plus a normalizer that maps the provider's records onto `ChangeEvent`, and a branch in `build_source`. Requirements:

- **Read-only.** If your source needs a write permission, it does not belong here.
- **Filter non-changes.** Reads, non-terminal records and platform noise are dropped before they reach the baseline. Look at `IGNORED_OPERATIONS` and the `Started` guard.
- **Populate `Resource.subjects()`** with whatever a *sibling agent* would independently call that resource — a hostname, a repo path, a bucket name. Correlation matches on those strings, and a source that only emits provider-native IDs correlates with nothing.
- **Idempotent `poll()`.** Overlap your time window rather than risk a gap; deduplicate on event ID. A duplicate is a cosmetic problem, a missed delete is a real one.
- Tests using a fixture file, not a live account.

## Ground rules

- **Detection is not failure.** A cycle that finds anomalies exits `0` with `outcome: success`. See the README; please don't change this.
- **Nothing sensitive in the public channel.** If you add a field to the result, decide which channel it belongs to and add a redaction test. `assert_clean` runs on every cycle and withholds the public output if it finds a leak — treat a failure there as a real bug, never as a test to relax.
- **The baseline stays explainable.** Every anomaly must be able to state the counts behind it. No opaque scoring models: an alert nobody can interrogate is an alert nobody trusts.
- **Never alert from a thin baseline.** The maturity gate is a feature. If you add an anomaly kind, it must respect it.
- **The exchange must never be fatal.** Consume failures degrade to local-only; publish failures leave patterns on disk. An outage in the learning channel cannot take down the watcher.
- **Keep `result.json` stable.** It's a public integration contract shared with sibling agents. Additive fields are fine; renaming or removing is not.
- **No new dependencies** in the core. PyYAML is the budget; provider SDKs are optional extras imported inside their own source class, so the replay and webhook paths keep running on the standard library alone.

## Adding an anomaly kind

Needs: an entry in the scoring ladder with a defensible severity, a reason string that includes the counts behind the judgement, a fixture case, and two tests — one that it fires, one that it does *not* fire on the benign version of the same pattern. The negative test is the one that matters.

Severity guidance: `high` means someone should look today. `medium` means it belongs in a weekly review. `low` is context. Please don't inflate — an agent that calls everything high gets muted, and then so do the real highs.

## Reporting a problem

For a false positive, include the smallest event record that triggers it, with principals and resource IDs redacted. That record usually becomes the regression test.
