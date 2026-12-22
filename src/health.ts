/**
 * `@absolutejs/audit/health` — the audit trail's own health checks, for
 * `@absolutejs/health`. Each check is described, so a status page can import
 * it: what it is called, what a failure means, and whether the public sees it.
 * All of them are for the team.
 *
 *   const checker = createHealthChecker({ checks: createAuditHealthChecks() });
 *
 * Nothing to wire, and quiet is never broken: an app that records nothing
 * passes. One lost record warns, because an audit trail with gaps isn't one.
 */
import type {
	CheckResult,
	HealthCheckDefinition,
	HealthDescription,
	HealthStatus
} from '@absolutejs/health';
import {
	auditCounts,
	auditHealthEvents,
	auditLoad,
	auditReviewsNeeded,
	auditWaitingSince,
	brokenAuditChains,
	chainRestartsSince,
	oldestOutboxWait,
	pausedAuditWriters,
	type AuditFailureKind,
	type AuditHealthEvent,
	type AuditHealthSeries
} from './healthLog';

export {
	AUDIT_FAILURE,
	auditFailure,
	auditFailureKind,
	auditSinkId,
	clearAuditHealthLog,
	recordAuditCall,
	recordAuditFailure,
	recordAuditProblem,
	recordAuditSuccess,
	type AuditFailureKind,
	type AuditHealthEvent,
	type AuditHealthSeries
} from './healthLog';

export type AuditHealthCheckName =
	| 'audit_delivery'
	| 'audit_copies'
	| 'audit_intake'
	| 'audit_writers'
	| 'audit_chain'
	| 'audit_alerts'
	| 'audit_outbox_staging'
	| 'audit_outbox_delivery'
	| 'audit_outbox_worker'
	| 'audit_reads'
	| 'audit_reviews';

export type AuditHealthOptions = {
	/** Suggested status page heading, for checks you make public. */
	group?: string;
	/** The window failures are counted over. Default 15 min. */
	windowMs?: number;
	/** Failures in a row, with no success between, that fail a check. Default 3.
	 *  Refused credentials and a full queue fail at once. */
	failAfter?: number;
	/** Share of writes to optional sinks, or of calls to `onError`, failing that
	 *  warns. Default 0.01. Everything else warns at one lost record. */
	warnShare?: number;
	/** Something unanswered for this long warns. Default 1 min. */
	stuckAfterMs?: number;
	/** A queue this full warns. Default 0.8 of `maxPending`. */
	warnLoad?: number;
	/** A delivery staged this long ago, with no run since, warns. Default 10 min. */
	unworkedAfterMs?: number;
	/**
	 * Deliveries waiting for a person, read from the database at each check:
	 * `() => outbox.reviews({ tenant, destination })`. Without it, the check
	 * knows the ones this process saw.
	 */
	reviews?: () => Promise<readonly unknown[]>;
	/** After the checks are created, how long a failing check passes (with
	 *  `observed.wouldBe`). Default 2 min. */
	graceMs?: number;
	/** Leave out checks for parts the app doesn't use. */
	exclude?: readonly AuditHealthCheckName[];
	/** Per check: change its title, impact, audience, group or summary. */
	describe?: Partial<Record<AuditHealthCheckName, Partial<HealthDescription>>>;
	/** Clock, for tests. */
	now?: () => number;
};

const SOURCE = '@absolutejs/audit';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_UNWORKED_MS = 10 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
const DEFAULT_WARN_SHARE = 0.01;
const DEFAULT_WARN_LOAD = 0.8;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* These stay until something changes, so one is enough. */
const LASTING: readonly AuditHealthEvent['kind'][] = [
	'credentials',
	'full',
	'schema'
];
const REASONS: Partial<Record<AuditFailureKind, string>> = {
	busy: ': it is turning requests away',
	closed: ': it was already closed',
	credentials: ': the key or password is refused',
	down: ": it can't be reached",
	full: ': too many are already waiting',
	invalid: ': they are malformed',
	paused: ': its writer stopped after an earlier failure',
	readonly: ': it only accepts reads',
	schema: ': its tables are missing or out of date',
	space: ': it is out of space',
	rejected: ': it refuses what is sent',
	timeout: ": it doesn't answer in time"
};

const verdict = (
	status: HealthStatus,
	message: string,
	observed?: Record<string, unknown>
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly AuditHealthEvent[]) =>
	events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, word: string, many = `${word}s`) =>
	`${count} ${count === 1 ? word : many}`;

const reason = (events: readonly AuditHealthEvent[]) => {
	const [first] = events;
	return first &&
		first.kind !== 'success' &&
		events.every((event) => event.kind === first.kind)
		? (REASONS[first.kind] ?? '')
		: '';
};

export const createAuditHealthChecks = (options: AuditHealthOptions = {}) => {
	const now = options.now ?? Date.now;
	const createdAt = now();
	const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
	const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
	const warnShare = options.warnShare ?? DEFAULT_WARN_SHARE;
	const warnLoad = options.warnLoad ?? DEFAULT_WARN_LOAD;
	const stuckAfterMs = options.stuckAfterMs ?? MINUTE;
	const unworkedAfterMs = options.unworkedAfterMs ?? DEFAULT_UNWORKED_MS;
	const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
	const excluded = new Set(options.exclude ?? []);
	const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

	const graced = (result: CheckResult): CheckResult =>
		result.status !== 'pass' && now() - createdAt < graceMs
			? verdict('pass', `Starting: ${result.message}`, {
					...result.observed,
					wouldBe: result.status
				})
			: result;

	const checks: HealthCheckDefinition[] = [];
	const add = (
		name: AuditHealthCheckName,
		description: HealthDescription,
		check: () => CheckResult | Promise<CheckResult>
	) => {
		if (excluded.has(name)) return;
		const audience =
			options.describe?.[name]?.audience ?? description.audience ?? 'team';
		checks.push({
			check: async () => graced(await check()),
			describe: {
				...(options.group && audience === 'public' && { group: options.group }),
				...description,
				...options.describe?.[name],
				audience,
				source: SOURCE
			},
			kind: 'readiness',
			name
		});
	};

	/* Each part is judged by itself, so one that always fails can't hide behind
	 * the others. */
	const judge = (
		series: AuditHealthSeries,
		words: { failed: string; working: string },
		settings: { share?: number; only?: (key: string) => boolean } = {}
	) => {
		const since = now() - windowMs;
		const { only = () => true, share: tolerated = 0 } = settings;
		const events = auditHealthEvents(series).filter(
			(event) => event.at >= since && only(event.key)
		);
		const parts = [...new Set(events.map((event) => event.key))].map((key) => {
			const own = events.filter((event) => event.key === key);
			const counts = auditCounts(series, key, since);
			return {
				counts,
				failures: own.filter((event) => !event.ok),
				row: failuresInRow(own),
				share: counts.failed / Math.max(1, counts.failed + counts.ok)
			};
		});
		const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
		const stuck = auditWaitingSince(series, only).filter(
			(startedAt) => now() - startedAt >= stuckAfterMs
		).length;
		const observed = {
			failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
			failuresInRow: worst[0]?.row.length ?? 0,
			stuck,
			successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
			windowMs
		};
		const lasting = worst.find(({ row }) => {
			const last = row.at(-1);
			return last !== undefined && LASTING.includes(last.kind);
		});
		if (lasting)
			return verdict(
				'fail',
				`${words.failed}${reason(lasting.row.slice(-1))}`,
				observed
			);
		const [longest] = worst;
		if (longest && longest.row.length >= failAfter)
			return verdict(
				'fail',
				`${words.failed} ${plural(longest.row.length, 'time')} in a row${reason(longest.row)}`,
				observed
			);
		const message = (part: (typeof parts)[number]) =>
			`${words.failed} ${plural(part.counts.failed, 'time')} ${inWindow}${reason(part.failures)}`;
		const broken = parts.find(
			({ counts, share }) =>
				counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE
		);
		if (broken) return verdict('fail', message(broken), observed);
		const some = parts.find(
			({ failures, share }) => failures.length > 0 && share >= tolerated
		);
		if (some) return verdict('warn', message(some), observed);
		if (stuck > 0)
			return verdict(
				'warn',
				`${words.failed}: ${stuck} unanswered for over ${Math.round(stuckAfterMs / 1_000)} seconds`,
				observed
			);
		return verdict('pass', words.working, observed);
	};

	/* For what people can do without: it never takes the status page down. */
	const atMostWarn = (result: CheckResult): CheckResult =>
		result.status === 'fail' ? { ...result, status: 'warn' } : result;

	add(
		'audit_delivery',
		{
			impact: 'degraded',
			summary:
				"Records can't be written to a place that must have them, so the audit trail has gaps and whatever waits for its record fails.",
			title: 'Writing the audit trail'
		},
		() =>
			judge('delivery', {
				failed: 'Writing to the audit trail failed',
				working: 'Records are written'
			})
	);

	add(
		'audit_copies',
		{
			impact: 'degraded',
			summary:
				'An optional copy of the audit trail is missing records. The trail itself is complete.',
			title: 'Copies of the audit trail'
		},
		() =>
			atMostWarn(
				judge(
					'copies',
					{
						failed: 'Writing a copy of the audit trail failed',
						working: 'Copies are written'
					},
					{ share: warnShare }
				)
			)
	);

	add(
		'audit_intake',
		{
			impact: 'degraded',
			summary:
				'Records are refused before they are written: too many are waiting, they are malformed, or the audit was already closed. They are lost.',
			title: 'Accepting audit records'
		},
		() => {
			const result = judge('intake', {
				failed: 'A record was refused',
				working: 'Every record is accepted'
			});
			const load = auditLoad();
			const observed = { ...result.observed, load };
			if (result.status === 'pass' && load >= warnLoad)
				return verdict(
					'warn',
					`The queue of records is ${Math.round(load * 100)}% full: once full, records are refused`,
					observed
				);
			return { ...result, observed };
		}
	);

	add(
		'audit_writers',
		{
			impact: 'degraded',
			summary:
				'A writer of the tamper-evident trail stopped after a write it could not confirm, and refuses every record until it is replaced. Check whether the last record was stored, then create a new writer.',
			title: 'Tamper-evident writers'
		},
		() => {
			const paused = pausedAuditWriters();
			const restarts = chainRestartsSince(now() - HOUR);
			const observed = { paused, restarts };
			if (paused > 0)
				return verdict(
					'fail',
					`${plural(paused, 'writer')} stopped and ${paused === 1 ? 'refuses' : 'refuse'} every record`,
					observed
				);
			if (restarts > 0)
				return verdict(
					'warn',
					`${plural(restarts, 'writer')} didn't find ${restarts === 1 ? 'its' : 'their'} last record and started a new chain: raise \`seedScanLimit\` or pass \`loadWriterHead\``,
					observed
				);
			return verdict('pass', 'Every writer accepts records', observed);
		}
	);

	add(
		'audit_chain',
		{
			impact: 'degraded',
			summary:
				"The audit trail didn't verify: a record was changed, removed, reordered or never signed. Passes again once the same trail verifies.",
			title: 'Audit trail intact'
		},
		() => {
			const broken = brokenAuditChains();
			return broken > 0
				? verdict(
						'fail',
						`${plural(broken, 'chain')} of records didn't verify`,
						{ broken }
					)
				: verdict('pass', 'No broken chain was found', { broken });
		}
	);

	add(
		'audit_alerts',
		{
			impact: 'degraded',
			summary:
				"The app's own `onError` breaks, so nobody is told when the audit trail fails.",
			title: 'Audit alerts'
		},
		() =>
			atMostWarn(
				judge(
					'alerts',
					{
						failed: 'Reporting an audit failure failed',
						working: 'Audit failures are reported'
					},
					{ share: warnShare }
				)
			)
	);

	add(
		'audit_reads',
		{
			impact: 'degraded',
			summary:
				"Records are written, but the trail can't be read or pruned, so nobody can look at it and old records pile up.",
			title: 'Reading the audit trail'
		},
		() =>
			judge('reads', {
				failed: 'Reading the audit trail failed',
				working: 'The audit trail can be read'
			})
	);

	add(
		'audit_outbox_staging',
		{
			impact: 'degraded',
			summary:
				"A change and its audit record are saved together. They can't be saved, so people's changes fail.",
			title: 'Saving changes with their record'
		},
		() =>
			judge(
				'outbox',
				{
					failed: 'Saving a change with its audit record failed',
					working: 'Changes are saved with their record'
				},
				{ only: (key) => key === 'stage' }
			)
	);

	add(
		'audit_outbox_delivery',
		{
			impact: 'degraded',
			summary:
				"Records saved with their change can't be passed on. Nothing is lost: they wait in the outbox, and each uncertain one needs a person.",
			title: 'Passing on saved records'
		},
		() =>
			judge(
				'outbox',
				{
					failed: 'Passing on a saved record failed',
					working: 'Saved records are passed on'
				},
				{ only: (key) => key !== 'stage' }
			)
	);

	add(
		'audit_outbox_worker',
		{
			impact: 'degraded',
			summary:
				'Records are saved, but the worker that passes them on no longer runs here. Leave this check out if another process runs it.',
			title: 'Outbox worker'
		},
		() => {
			const oldest = oldestOutboxWait();
			const waitingMs = oldest === undefined ? 0 : Math.max(0, now() - oldest);
			return waitingMs >= unworkedAfterMs
				? verdict(
						'warn',
						`Saved records have waited ${Math.round(waitingMs / MINUTE)} min for the worker`,
						{ waitingMs }
					)
				: verdict('pass', 'No saved record waits for the worker', {
						waitingMs
					});
		}
	);

	add(
		'audit_reviews',
		{
			impact: 'degraded',
			summary:
				"It isn't known whether some records arrived. Each waits for a person to confirm it or send it again, with `outbox.reviews` and `outbox.resolve`.",
			title: 'Records to review'
		},
		async () => {
			let waiting = auditReviewsNeeded();
			if (options.reviews)
				try {
					waiting = (await options.reviews()).length;
				} catch {
					return verdict('warn', "The records to review can't be read");
				}
			return waiting > 0
				? verdict(
						'warn',
						`${plural(waiting, 'record')} ${waiting === 1 ? 'waits' : 'wait'} for a person`,
						{ waiting }
					)
				: verdict('pass', 'No record waits for a person', { waiting });
		}
	);

	return checks;
};
