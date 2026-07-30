# cloud-pulse

A control-plane watcher that learns from the other agents in the fleet, and teaches them back.

Most monitoring agents are islands. `dns-drift` can tell you an MX record changed but not who changed it. `workflow-guard` can tell you a workflow is over-privileged but not whether that privilege was ever used. The cloud control plane knows both, and nothing was reading it.

`cloud-pulse` reads it in near real time, and does three things no single-purpose agent can:

1. **Attributes** — when a sibling agent reports a change, it names the principal, the operation and the time that caused it.
2. **Flags the unexplained** — a sibling reports drift and there is *no* matching control-plane change. Nobody with cloud access did this through the API. That is the finding you actually want to be woken up for.
3. **Learns what normal looks like** — and publishes that back, so siblings can stay quiet about routine changes instead of paging you every Tuesday.

## Read this before you wire it up

Three honest caveats, because two of them affect what you can expect on day one.

**The hosted Pattern Exchange is not wired.** The two-way learning channel is implemented against a documented wire contract (below), with a filesystem backend that works today and an HTTP backend that is disabled until the platform endpoints are settled. Point every agent at a shared directory — a volume, a synced blob container, a git repo — and the fleet learns from each other right now, with no platform involved. When the hosted endpoints exist, fill in two paths and flip one boolean. Nothing else changes.

**"Real time" has a floor, and it is Azure's.** The Activity Log poller is near real time: control-plane records typically appear in under a minute, but Azure does not contractually bound that latency. If you need true push, the Event Grid webhook source gives it to you — every run reports its actual observation lag in `metrics.max_observation_lag_seconds`, so you can see what you are really getting rather than trusting the word "real-time".

**It stays quiet at first, on purpose.** The baseline is a frequency model built from events it has actually seen. Until it has seen 200 events across at least 48 hours, every anomaly is downgraded to `low` and labelled as immature. An agent that alerts confidently from a baseline of nine events is an agent you mute in week one.

## What it needs from Azure

The built-in **Reader** role at subscription scope. Nothing else.

It reads the Activity Log — the control plane. It cannot change anything, it never touches data-plane contents, and there is no code path in this repository that calls a write operation. Credentials come from `DefaultAzureCredential`, so it works with workload identity federation, a managed identity, environment variables, or your local `az login` without a code change.

```bash
# federated / managed identity: nothing to set beyond the subscription
export AZURE_SUBSCRIPTION_ID=<subscription-guid>

# or an explicit service principal, if you must
export AZURE_TENANT_ID=... AZURE_CLIENT_ID=... AZURE_CLIENT_SECRET=...
```

Adding AWS CloudTrail or GCP Audit Logs means one class with a `poll()` method and a normalizer. Everything above the source layer is provider-agnostic.

## Quick start — no cloud account needed

The replay source runs the whole pipeline against fixtures, so you can see what the agent does before anyone hands you credentials.

```bash
git clone https://github.com/<you>/cloud-pulse.git
cd cloud-pulse
pip install PyYAML                      # the azure extras are only for --source azure

python tests/make_fixtures.py
mkdir -p demo && cp -r tests/fixtures/exchange demo/exchange

python agent.py --source replay \
  --replay-file tests/fixtures/activity_log.json \
  --exchange-dir demo/exchange \
  --state-dir demo/state --once
```

```
[2026-07-30T09:21:28+00:00] success  events=4 anomalies=4 attributed=1 unexplained=1 shared=5
  LOW      new_actor  Microsoft.Network/dnszones/recordsets/write — first change ever
           observed from this principal (user) — and this resource is under watch by a
           sibling agent (baseline immature: 2/200 events — reported for context, not
           as an alert)
  ATTRIBUTED  dns-drift/drift on example.com <- Microsoft.Network/dnszones/recordsets/write
              (0.91 confidence, 6m earlier)
  UNEXPLAINED dns-drift/drift on orphan.example.net — no control-plane cause found
```

Line 2 is the whole point: `dns-drift` said an MX record moved, and `cloud-pulse` says which principal moved it, six minutes earlier, at 0.91 confidence. Line 3 is the other half: a zone changed with no control-plane cause at all.

Then, against the real thing:

```bash
python agent.py --source azure --once           # one cycle
python agent.py --source azure --interval 30    # daemon
python agent.py --source webhook --port 8080    # Event Grid push
```

```bash
python tests/test_pulse.py                      # 91 tests, no framework needed
```

## How the learning works

**Inbound.** Every cycle consumes findings published by sibling agents. Those subjects become the agent's watch list: an anomaly on a resource a sibling cares about is escalated one severity level and says so in its reason. The fleet tells this agent where to look harder.

**The model.** Counts of `(hashed actor, operation, resource type)`, with a first-seen date and an hour-of-day histogram, persisted between runs. Deliberately not machine learning — every anomaly it raises can state the counts behind it, because an ops agent that cannot explain its alert is an ops agent people switch off.

| Anomaly | Fires when |
| --- | --- |
| `new_actor` | first change ever from this principal |
| `new_operation_for_actor` | known principal, operation it has never performed |
| `first_destructive` | known pattern, but never a delete before |
| `unusual_hour` | 20+ prior occurrences, none in this hour |

**Outbound.** What it learned goes back to the exchange as patterns:

| Pattern | What a sibling does with it |
| --- | --- |
| `change_attribution` | the drift you found has a known cause — downgrade it |
| `unexplained_change` | your finding has no control-plane cause — escalate it |
| `anomalous_change` | something unusual touched this subject, nobody else noticed |
| `routine_actor` | this actor/operation pair is established routine — stay quiet |

`routine_actor` is the most valuable thing here and the least obvious: the most useful thing one agent can give another is permission to *not* alert.

## The Pattern Exchange wire contract

The filesystem backend needs no contract — drop a sibling's `result.json` into `<exchange>/findings/<agent>/` and it is consumed. Both `dns-drift` and `workflow-guard` already emit a compatible shape, so this works with no changes to either.

```
<exchange>/findings/<agent>/*.json      inbound, written by siblings
<exchange>/patterns/cloud-pulse/*.json  outbound, written by us
```

The HTTP backend expects:

```http
GET  {base_url}{consume_path}?since=<iso8601>&limit=<int>
200  {"findings": [{agent, kind, subject, detected_at, severity, detail}]}

POST {base_url}{publish_path}
     {"agent": "cloud-pulse", "patterns": [{type, subject, confidence,
      summary, observed_at, ttl_hours, evidence}]}
2xx  body ignored
```

Auth is a bearer token from `PULSE_EXCHANGE_TOKEN`, or an OIDC id-token if the platform accepts workload identity. An exchange outage is never fatal: consume failures degrade to local-only, publish failures leave patterns on disk, and both are counted in `metrics.exchange_errors`. Anything the server returns that does not parse into a finding is skipped rather than crashing the cycle.

## Two-channel reporting

This agent watches your subscription, so its public track record must not describe your subscription.

| | `result.json` (public) | `state/details.json` (private) |
| --- | --- | --- |
| Principals, IPs, tenant IDs | removed | present |
| Resource IDs, subscription IDs | removed | present |
| Watched subjects | hashed to `subj:<hash>` | present |
| Full pattern bodies | replaced by counts by type | present |
| Operations, resource types, counts, timings | present | present |
| Committed / uploaded as an artifact | yes | never |

Actors and subjects survive as stable hashes, so two runs mentioning the same principal are linkable without naming them.

The exchange is treated as a third, fleet-internal channel: it gets subjects in the clear, because a pattern a sibling cannot match on is worthless. It never gets principals, IPs or resource IDs.

Redaction is verified on every run, not just in tests. `assert_clean` re-scans the public payload for ARM IDs, GUIDs, emails, IPs and every subject seen that cycle; if anything survives, the agent withholds the public output and reports a failure instead. A redaction function nobody checks is a redaction function that stopped working three commits ago — this one caught a real leak during development, which is why it exists.

The persisted baseline holds only hashed keys, operations, resource types and counts, so it is safe to cache in CI or keep on a mounted volume. There are tests asserting exactly that.

## Deployment

**Daemon (recommended for real time)** — Docker, a VM, or Azure Container Apps with a managed identity:

```bash
docker build -t cloud-pulse .
docker run -d --name cloud-pulse \
  -e AZURE_SUBSCRIPTION_ID=<guid> \
  -v $PWD/state:/app/state \
  -v /mnt/fleet-exchange:/app/exchange \
  cloud-pulse --source azure --interval 30
```

`SIGTERM` finishes the current cycle and exits, so restarts never truncate a write.

**Scheduled sweep (Actions)** — `.github/workflows/cloud-pulse.yml` runs `--once` on a cron with the baseline in the Actions cache. Lower resolution, zero infrastructure, useful as a backstop. Note the workflow caches only `state/baseline.json`, never `state/details.json`, because fork PRs can read base-branch caches.

## Exit codes and outcome semantics

| Code | Meaning |
| --- | --- |
| `0` | Cycle observed its source. Anomalies may or may not exist. |
| `1` | Cycle failed — source unreachable, bad config, crash, or a redaction check failure. |

**Detection is a success, not a failure.** A cycle that finds an unexplained DNS change has worked perfectly. Only a cycle that could not do its work is a `failure`. If `result.json` feeds a reliability tracker, conflating the two makes the agent's own track record meaningless. Same convention as `dns-drift` and `workflow-guard`, and the same `outcome`/`summary`/`metrics`/`findings` envelope, so one integration covers all three.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most valuable contribution is a new provider source — the interface is one method.

## Licence

MIT — see [LICENSE](LICENSE).
