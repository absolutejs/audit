# @absolutejs/audit

Cross-surface audit-event substrate for the AbsoluteJS ecosystem.

**Docs:** [absolutejs.com/documentation/audit](https://absolutejs.com/documentation/audit)

One append-only log spanning sync mutations + queue jobs + runtime exits +
secret rotations + auth events + anything else the host wants to record.
Pluggable sinks, optional hash-chain tamper-evidence, live-wire helpers that
attach to the substrate packages' existing listener APIs.

Agent runs are first-class: `recordAgentRunEvent(audit)` plugs directly into
`@absolutejs/agent-runtime`'s `onEvent`. It records signed discovery identity,
delegation attribution, lifecycle, effects, and budget usage while deliberately
excluding goals, prompts, payloads, outputs, checkpoints, and user IDs by default.

## Install

```sh
bun add @absolutejs/audit
```

## The 30-second tour

```ts
import {
  createAudit,
  memorySink,
  consoleSink,
  withIntegrity,
  verifyChain,
  recordRuntimeTransition,
  recordQueueError,
  recordSecretRotation,
  recordSyncActivity,
} from '@absolutejs/audit';

// One sink to hold a tail in memory, one to ship JSON lines to your
// existing log pipeline.
const audit = createAudit({
  sinks: [
    withIntegrity(memorySink({ max: 10_000 }), { secret: process.env.AUDIT_SECRET }),
    consoleSink(),
  ],
});

// Live-wire the substrate packages' lifecycle hooks.
const runtime = createRuntime({
  onTransition: recordRuntimeTransition(audit),
  // ...
});
const worker = createQueueWorker({
  onError: recordQueueError(audit),
  // ...
});
broker.onRotate('STRIPE_KEY', recordSecretRotation(audit));
engine.onActivity(recordSyncActivity(audit));

// Or emit directly for anything not covered by a helper.
await audit.append({
  kind: 'billing.invoice.created',
  actor: 'system',
  target: invoice.id,
  metadata: { amountCents: invoice.amountCents },
});

// Forensics later: detect any modification / removal / reordering.
const events = await sink.list?.({ since: someTimestamp });
const result = await verifyChain(events, process.env.AUDIT_SECRET);
if (!result.ok) console.error(`Chain broken at index ${result.brokenAt}`);
```

## Design

### Open-ended event shape

```ts
type AuditEvent = {
  at: number;
  kind: string;             // open: "auth.login", "sync.insert", "runtime.exit", ...
  actor?: string;           // userId, system component, etc.
  target?: string;          // resourceId, tenantId, table name, etc.
  metadata?: Record<string, unknown>;
};
```

`kind` is a free-form namespaced identifier. No closed union — any package
(yours included) can emit any event type without modifying audit.

### Sinks are pluggable + composable

Bundled:

- **`memorySink({ max })`** — in-process FIFO tail. Useful in tests and small
  deployments. Pair with a durable sink for production.
- **`consoleSink({ stream, stringify })`** — one JSON line per event to
  stdout (default) or stderr. Rides the host's existing log pipeline.

Vendor-specific sinks (Postgres, SQS, SIEM forwarders) live as siblings in
`@absolutejs/audit-adapters/*`.

The sink contract is intentionally minimal:

```ts
type AuditSink = {
  append: (event: AuditEvent) => Promise<void> | void;
  list?: (filter?: AuditEventFilter) => Promise<AuditEvent[]> | AuditEvent[];
  prune?: (before: number) => Promise<number> | number;
  flush?: () => Promise<void> | void;
  close?: () => Promise<void> | void;
  readonly name?: string;
};
```

`append` is required; the rest is optional. A SIEM forwarder doesn't implement
`list`; a memory tail does. `createAudit` fans out to every sink — a sink
that throws bumps `audit.metrics().sinkErrors[name]` but doesn't block the
others.

### Hash-chain integrity is a decorator

```ts
const sink = withIntegrity(memorySink(), { secret: 'shared-key' });
// Every appended event carries metadata.__integrity = { hash, previousHash, writerId }.

// Later:
const events = await sink.list?.();
const result = await verifyChain(events, 'shared-key');
// { ok: true } or { ok: false, brokenAt: <index> }
```

- **Concurrent appends are serialized within a writer.** The chain is the
  correctness contract, not a perf optimization — `withIntegrity` queues
  appends so concurrent callers don't race on `lastHash`.
- **Per-writer sub-chains** let multiple instances or a single instance
  across restarts each own a self-contained chain. Default: random
  `writerId` per `withIntegrity` call. Pass a stable `writerId` to resume
  one chain across restarts (seeded by scanning the sink, or supply
  `loadWriterHead` for a scan-free seed).
- **HMAC mode** (when you provide `secret`) means an attacker with write
  access still can't forge a valid chain. Without a secret, the chain uses
  SHA-256 — modification is detectable but a writer can forge new chains.
- **Pruned logs**: once `prune` has removed the oldest events, pass
  `verifyChain(events, secret, { pruned: true })`. Each writer's first kept
  link is taken as given and everything after it is verified. A removed start
  can't be told from a pruned one, so also compare the first event with your
  retention window.
- The integrity link rides in `metadata.__integrity`, so any sink (memory,
  jsonb, S3 JSON) preserves it through serialization round-trips.

### Live-wire helpers

Each helper returns a callback the host wires into the SOURCE package's
existing listener API. Audit doesn't reach into the runtime's lifecycle.

| Helper | Wires into | Emits |
|---|---|---|
| `recordRuntimeTransition(audit)` | `createRuntime({ onTransition })` | `runtime.<type>` |
| `recordAgentRunEvent(audit)` | `createAgentRuntime({ onEvent })` | `agent.run.<event>` / `agent.step.<kind>` |
| `recordQueueError(audit)` | `createQueueWorker({ onError })` | `queue.error` |
| `recordSecretRotation(audit)` | `broker.onRotate(name, ...)` | `secrets.rotated` |
| `recordSyncActivity(audit)` | `engine.onActivity(...)` | `sync.change.<op>` / `sync.mutation.<status>` / `sync.batch.<status>` / `sync.retry` |
| `recordHandoffEvidence(audit)` | `createHandoffRecorder({ observer })` | `handoff.<operation>.<outcome>` |

For events not covered by a helper (your own app's billing / impersonation /
deletion etc.), call `audit.append({ kind, ... })` directly.

The handoff helper records operational identity but excludes evidence messages,
references, external ids, and raw external-system payloads.

### Metrics

```ts
audit.metrics();
// {
//   appended: 1234,     // successful appends (all sinks succeeded)
//   appendErrors: 2,    // appends where at least one sink threw
//   sinkErrors: { memory: 0, console: 0, postgres: 2 }
// }
```

Scrape on a 30s interval; alert on `appendErrors` climbing.

## Health checks

`@absolutejs/audit/health` gives a status page its checks, for
[`@absolutejs/health`](https://github.com/absolutejs/health):

```ts
import { createHealthChecker } from '@absolutejs/health';
import { createAuditHealthChecks } from '@absolutejs/audit/health';

const checker = createHealthChecker({
  checks: createAuditHealthChecks({
    // With the outbox: also read the records waiting for a person.
    reviews: () => outbox.reviews({ tenant: 'shop', destination: 'ledger' })
  })
});
```

| Check | Warns | Fails |
|---|---|---|
| `audit_delivery` | one write to a required sink failed, or one hasn't finished for a minute | 3 in a row or half of them; at once for refused credentials |
| `audit_copies` | 1% of the writes to a `bestEffort` sink failed | never: the trail itself is complete |
| `audit_intake` | a record was malformed or came after `close()`, or the queue is 80% full | at once when a full queue refuses records; 3 refused in a row |
| `audit_writers` | a resumed `withIntegrity` writer didn't find its last record and started a new chain | a writer stopped after a write it couldn't confirm, until it is replaced or closed |
| `audit_chain` | never | `verifyChain` found a break, until that chain verifies |
| `audit_alerts` | `onError` threw or hangs | never |
| `audit_outbox_staging` | a change couldn't be saved with its record (what your own code throws doesn't count) | 3 in a row or half of them |
| `audit_outbox_delivery` | claiming or delivering a saved record failed | 3 in a row or half of them |
| `audit_outbox_worker` | a saved record waited 10 minutes for a worker that ran in this process before | never: leave it out if the worker moves between processes |
| `audit_reads` | a sink's `list` or `prune` failed (recorded by the sink, keyed by sink and operation) | 3 in a row or half of them; at once for refused credentials or missing tables |
| `audit_reviews` | records wait for a person, or can't be read | never: they are kept |

Each sink is judged by itself, so one that always fails can't hide behind the
others. All checks are for the team; `describe` can make one public. Everything
records as it runs, and quiet is never broken. Messages never hold anything from
a record, or the name of a sink, tenant or destination.

Options: `windowMs` (15 min), `failAfter` (3), `warnShare` (0.01, for copies and
`onError`; anything else warns at one), `stuckAfterMs` (1 min), `warnLoad` (0.8),
`unworkedAfterMs` (10 min), `reviews`, `graceMs` (2 min after start, while a
failing check passes with `observed.wouldBe`), `exclude`, `describe` and `group`.
The log is per process: each instance reports what it saw itself.

Sinks and stores record their own work with `recordAuditCall` and
`recordAuditFailure` from `@absolutejs/audit/health`, keyed by a part name or
`auditSinkId(sink)`, never by anything from a record. A sink that knows what
kind of failure an error is says so with `auditFailure('full', message, { cause })`.
Failures read through their causes and are classified as refused credentials
(including S3's `InvalidAccessKeyId`, `SignatureDoesNotMatch`, `ExpiredToken`),
missing tables, read-only, out of space, busy, timeout, unreachable or refused.
Missing tables and refused credentials fail at once.

## Migration from 0.2

All sinks are required by default. A successful append waits for every required append and any corresponding flush. For a secondary mirror, wrap the sink in `bestEffort(sink)`. It still receives events and contributes to metrics. Its failures do not veto the primary result. Sink acceptance inherits the destination's durability guarantees. A memory or console sink is unsuitable as the sole durable record.

- Await append and handle AuditDeliveryError. Inspect reason (invalid, capacity, delivery or drain). Delivery outcomes identify the zero-based sink index, required flag and accepted or uncertain status. Reconcile uncertain results. A failed fan-out can already have successful writes. Avoid replaying the entire event.
- Use maxPending (default 1024) to bound in-flight events. Excess calls reject before reaching any sink. There is no automatic retry. Bound individual payload sizes and I/O duration at the host. Supply a nonempty kind, an integer epoch timestamp and JSON metadata. Events are snapshotted and isolated per destination.
- Metrics are cumulative across callers. Use the result of your own append for business decisions. Error observers receive a sanitized error, configured sink name and synthetic event. Keep names free of secrets. Monitor rejected, pending, sinkErrors and appendErrors. Live listener helpers observe rejections in the background. Await flush or close to detect failures from those calls.
- Each drain waits for the preceding interval and reports required failures including already rejected appends. Close stops new admissions immediately and attempts all close hooks even if flush failed. Bound the time your sinks take. Failed serialized writers pause, including after a failed initial load. Reconcile storage, then recreate with the verified writer position via loadWriterHead. Never share a writer ID across concurrent writers or assume a bounded history scan contains its latest event.
- Memory retention now validates positive limits, isolates query results and prunes all expired rows regardless of insertion order. Run `absolute doctor --audit` or `absolute-doctor --audit` for configuration checks.

## Durable delivery with PostgreSQL

Apply AUDIT_OUTBOX_POSTGRES_SCHEMA once using your migration system. The dedicated table uses Reliability 0.2.1's fenced delivery and review protocol. Install pg for this example. Use the transaction's client for business writes. A failed insert or conflicting identity rolls the transaction back.

```ts
import {createAuditOutbox,createPostgresTransactionRunner,auditSinkDelivery} from '@absolutejs/audit'

const outbox = createAuditOutbox(createPostgresTransactionRunner(pool))
const scope = {tenant: 'shop', destination: 'ledger'}
await outbox.transaction(async (tx, stage) => {
  await tx.query('INSERT INTO purchases(id) VALUES ($1)', [purchaseId])
  stage({...scope, eventId: purchaseId, event: {kind:'purchase.created', at: occurredAt}})
})

// Run separately after commit. Bind each worker to a trusted destination.
const result = await outbox.runOnce({...scope, deliver: auditSinkDelivery(durableSink)})
```

Stage one intent per tenant, destination and stable event ID. Each intent retains exact JSONL bytes, including the newline. Identical re-enqueues deduplicate. Changed bytes conflict, so preserve the original timestamp and field order. Deduplication of audit rows does not make business SQL idempotent.

Run workers from a scheduler. Each pass claims one row by default (limit 1–100). Use synchronized clocks, set leaseMs above normal delivery duration and bound worker concurrency. A custom deliver callback receives tenant, destination, eventId, event and body. Resolve only after confirmed delivery. A crashed worker can leave a started attempt uncertain. Unstarted leases can be reclaimed after expiry.

Check result.unconfirmed and periodically inspect `await outbox.reviews(scope)`. Authorize reviewers in the host. After verifying the destination and stopping any outstanding send, call `await outbox.resolve({...scope,eventId}, {reviewId,actor,reason,decision})` with confirm if present or replay if absent. A replay makes only this row eligible again. Never replay an unknown outcome blindly. Protect the review data and retain the deduplication records. Run PostgreSQL tests against a disposable database using AUDIT_PG_TEST_URL.

## License

[BSL-1.1](./LICENSE) with a Tier-A carveout: you can't use this to operate
a hosted audit-trail / compliance-log SaaS that competes with Datadog Audit
Trail, Splunk Enterprise Audit, Cribl Stream, Vanta, Drata, Sumo Logic, or
AWS CloudTrail's hosted equivalents. You CAN use it as one piece of your
own application (including your own SaaS). The license auto-converts to
Apache 2.0 on 2030-05-29.
