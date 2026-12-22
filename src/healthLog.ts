// What the audit trail saw while it ran, for the checks in
// `@absolutejs/audit/health`: writes to each sink, records turned away, chain
// writers that stopped, broken chains, and the outbox.
//
// The log is per process and lives on `globalThis` under a registered symbol,
// so every bundled entry point shares one log. No audit record is ever kept.

export type AuditHealthSeries =
	| 'alerts'
	| 'copies'
	| 'delivery'
	| 'intake'
	| 'outbox'
	/** Reading and pruning a sink (`list`, `prune`), recorded by the sink. */
	| 'reads';

/** A failure's meaning. Refused credentials and a full queue or a stopped
 *  writer last until something changes. */
export type AuditFailureKind =
	| 'busy'
	| 'closed'
	| 'credentials'
	| 'down'
	| 'error'
	| 'full'
	| 'invalid'
	| 'paused'
	| 'readonly'
	| 'rejected'
	/** The store's tables are missing or out of date. Lasts. */
	| 'schema'
	/** The store is out of disk space. */
	| 'space'
	| 'timeout';

export type AuditHealthEvent = {
	at: number;
	/** The part, so each is judged by itself. Never anything from a record. */
	key: string;
	kind: AuditFailureKind | 'success';
	ok: boolean;
};

export type AuditHealthCounts = { failed: number; ok: number };

type Worker = { ran: boolean; stagedAt?: number };

type AuditHealthLog = {
	/** Chains that didn't verify, until they do. */
	brokenChains: Set<string>;
	/** Every outcome by minute: events are spaced and capped, shares are not. */
	counts: Map<string, Map<number, AuditHealthCounts>>;
	lastSuccess: Map<string, number>;
	/** How full each audit's queue is, while the audit is in use. */
	loads: Map<symbol, { max: number; metrics: WeakRef<{ pending: number }> }>;
	/** Writers that refuse records, with how many writers existed by then. */
	paused: Map<symbol, { sink: number; writers: number }>;
	/** Chains that began again without finding their last link. */
	restarts: number[];
	/** Deliveries a person has to decide about, as far as this process knows. */
	reviews: Map<string, string>;
	series: Map<AuditHealthSeries, AuditHealthEvent[]>;
	sinks: WeakMap<object, number>;
	sinkCount: number;
	waiting: Map<
		symbol,
		{ key: string; series: AuditHealthSeries; startedAt: number }
	>;
	workers: Map<string, Worker>;
	writerCount: number;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for('@absolutejs/audit/health-log');

const isLog = (value: unknown): value is AuditHealthLog =>
	value instanceof Object &&
	Reflect.get(value, 'series') instanceof Map &&
	Reflect.get(value, 'counts') instanceof Map &&
	Reflect.get(value, 'workers') instanceof Map;

const sharedLog = () => {
	const existing: unknown = Reflect.get(globalThis, STATE);
	if (isLog(existing)) return existing;
	const fresh: AuditHealthLog = {
		brokenChains: new Set(),
		counts: new Map(),
		lastSuccess: new Map(),
		loads: new Map(),
		paused: new Map(),
		restarts: [],
		reviews: new Map(),
		series: new Map(),
		sinks: new WeakMap(),
		sinkCount: 0,
		waiting: new Map(),
		workers: new Map(),
		writerCount: 0
	};
	Reflect.set(globalThis, STATE, fresh);
	return fresh;
};

const log = sharedLog();

/* Keys can come from tenants, so the oldest go when there are too many. */
const capped = (entries: {
	size: number;
	delete: (key: string) => boolean;
	keys: () => Iterable<string>;
}) => {
	for (const key of entries.keys()) {
		if (entries.size <= MAX_KEYS) return;
		entries.delete(key);
	}
};

const count = (
	name: string,
	added: Partial<AuditHealthCounts>,
	when: number
) => {
	let minutes = log.counts.get(name);
	if (!minutes) {
		minutes = new Map();
		log.counts.set(name, minutes);
		capped(log.counts);
	}
	const minute = Math.floor(when / MINUTE) * MINUTE;
	let counts = minutes.get(minute);
	if (!counts) {
		counts = { failed: 0, ok: 0 };
		minutes.set(minute, counts);
		for (const at of minutes.keys())
			if (at < when - RETENTION_MS) minutes.delete(at);
	}
	counts.failed += added.failed ?? 0;
	counts.ok += added.ok ?? 0;
};

const append = (series: AuditHealthSeries, event: AuditHealthEvent) => {
	const events = log.series.get(series) ?? [];
	events.push(event);
	if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
	log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordAuditSuccess = (
	series: AuditHealthSeries,
	key: string,
	when = Date.now()
) => {
	const name = `${series}:${key}`;
	count(name, { ok: 1 }, when);
	const last = log.lastSuccess.get(name);
	if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
	log.lastSuccess.set(name, when);
	capped(log.lastSuccess);
	append(series, { at: when, key, kind: 'success', ok: true });
};

export const recordAuditProblem = (
	series: AuditHealthSeries,
	key: string,
	kind: AuditFailureKind,
	when = Date.now()
) => {
	const name = `${series}:${key}`;
	count(name, { failed: 1 }, when);
	log.lastSuccess.delete(name);
	append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
	value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
/* Clients often wrap the reason they failed. */
const causesOf = (error: unknown) => {
	const chain: unknown[] = [];
	for (
		let link = error;
		link instanceof Object &&
		chain.length < MAX_CAUSES &&
		!chain.includes(link);
		link = read(link, 'cause')
	)
		chain.push(link);
	return chain;
};

const FAILURE_KINDS: ReadonlySet<string> = new Set<AuditFailureKind>([
	'busy',
	'closed',
	'credentials',
	'down',
	'error',
	'full',
	'invalid',
	'paused',
	'readonly',
	'rejected',
	'schema',
	'space',
	'timeout'
]);

/** The property a sink sets on an error (or its cause) to say what kind of
 *  failure it is, when only the sink knows: its own buffer is "full". */
export const AUDIT_FAILURE = 'auditFailure';

/**
 * An error that says its kind, for a sink to throw (or pass as `cause`). Only
 * the name and the kind are read; the message never reaches the log.
 */
export const auditFailure = (
	kind: AuditFailureKind,
	message = 'Audit write failed',
	options: { cause?: unknown; name?: string } = {}
): Error & { auditFailure: AuditFailureKind } => {
	const error = new Error(
		message,
		options.cause === undefined ? undefined : { cause: options.cause }
	);
	if (options.name) error.name = options.name;
	return Object.assign(error, { auditFailure: kind });
};

/* AWS SDK v3 puts the HTTP status under `$metadata`. */
const statusOf = (error: unknown) =>
	Number(
		read(error, 'status') ??
			read(error, 'statusCode') ??
			read(read(error, '$metadata'), 'httpStatusCode')
	);

const kindOf = (error: unknown): AuditFailureKind => {
	const hinted = read(error, AUDIT_FAILURE);
	if (typeof hinted === 'string' && FAILURE_KINDS.has(hinted))
		return hinted as AuditFailureKind;
	/* Bun's SQL client keeps the SQLSTATE in `errno`, postgres.js in `code`. */
	const text = ['name', 'code', 'errno', 'message']
		.map((name) => read(error, name))
		.filter((part) => typeof part === 'string')
		.join(' ');
	const status = statusOf(error);
	if (/Audit writer paused/u.test(text)) return 'paused';
	if (/\b(?:42P01|42703|3F000)\b|relation .* does not exist/u.test(text))
		return 'schema';
	if (
		status === 401 ||
		status === 403 ||
		/\b(?:28P01|28000|42501)\b/u.test(text) ||
		/unauthori[sz]ed|access.?denied|password authentication|InvalidAccessKeyId|SignatureDoesNotMatch|ExpiredToken|InvalidToken|CredentialsProviderError/iu.test(
			text
		)
	)
		return 'credentials';
	if (/\b25006\b|read-only transaction/u.test(text)) return 'readonly';
	if (/\b53100\b|ENOSPC|No space left/u.test(text)) return 'space';
	if (
		status === 429 ||
		/EMFILE|ENFILE|\b53300\b|SlowDown|ThrottlingException/u.test(text) ||
		/rate.?limit|slow.?down|too many (?:requests|clients|connections)/iu.test(
			text
		)
	)
		return 'busy';
	if (status === 408 || /TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text))
		return 'timeout';
	if (
		(status >= 500 && status < 600) ||
		/ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|ConnectionRefused|fetch failed|unable to connect|connection (?:closed|ended|terminated)|CONNECTION_/iu.test(
			text
		)
	)
		return 'down';
	if (status >= 400 && status < 500) return 'rejected';
	return 'error';
};

/** The first cause that says more than "it failed". */
export const auditFailureKind = (error: unknown): AuditFailureKind =>
	causesOf(error)
		.map(kindOf)
		.find((kind) => kind !== 'error') ?? 'error';

export const recordAuditFailure = (
	series: AuditHealthSeries,
	key: string,
	error: unknown
) => recordAuditProblem(series, key, auditFailureKind(error));

/** Run one call to a dependency and record it: a thrown error by its kind,
 *  anything else as a success. */
export const recordAuditCall = async <Result>(
	series: AuditHealthSeries,
	key: string,
	call: () => Promise<Result> | Result
): Promise<Result> => {
	try {
		const result = await call();
		recordAuditSuccess(series, key);
		return result;
	} catch (error) {
		recordAuditFailure(series, key, error);
		throw error;
	}
};

/** Note that something started; call the result when it is over. */
export const startAuditWait = (series: AuditHealthSeries, key: string) => {
	const wait = Symbol(series);
	log.waiting.set(wait, { key, series, startedAt: Date.now() });
	return () => void log.waiting.delete(wait);
};

/** A number for a sink, so no name has to be kept. */
export const auditSinkId = (sink: object) => {
	let id = log.sinks.get(sink);
	if (id === undefined) {
		id = ++log.sinkCount;
		log.sinks.set(sink, id);
	}
	return id;
};

/** Nobody writes through it any more, so its past says nothing about now. */
export const forgetAuditPart = (series: AuditHealthSeries, key: string) => {
	const name = `${series}:${key}`;
	log.counts.delete(name);
	log.lastSuccess.delete(name);
	const events = log.series.get(series);
	if (events)
		log.series.set(
			series,
			events.filter((event) => event.key !== key)
		);
};

/* An audit or a writer that was dropped without being closed. */
const dropped = new FinalizationRegistry<symbol>((id) => {
	log.loads.delete(id);
	log.paused.delete(id);
});

export const trackAuditLoad = (metrics: { pending: number }, max: number) => {
	const id = Symbol('audit');
	log.loads.set(id, { max, metrics: new WeakRef(metrics) });
	dropped.register(metrics, id);
	return () => void log.loads.delete(id);
};

/** How full the fullest queue is, from 0 to 1. */
export const auditLoad = () => {
	let fullest = 0;
	for (const { max, metrics } of log.loads.values())
		fullest = Math.max(fullest, (metrics.deref()?.pending ?? 0) / max);
	return fullest;
};

/** A chain writer. It holds the result: once that is gone, nobody writes. */
export const trackAuditWriter = (sink: object) => {
	const id = Symbol('writer');
	const sinkId = auditSinkId(sink);
	const number = ++log.writerCount;
	const writer = {
		closed: () => void log.paused.delete(id),
		paused: () => {
			if (!log.paused.has(id))
				log.paused.set(id, { sink: sinkId, writers: log.writerCount });
		},
		/* A writer made after another one stopped has taken its place. */
		wrote: () => {
			for (const [other, { sink: stopped, writers }] of log.paused)
				if (stopped === sinkId && number > writers) log.paused.delete(other);
		}
	};
	dropped.register(writer, id);
	return writer;
};
export const pausedAuditWriters = () => log.paused.size;

export const recordChainRestart = (at = Date.now()) => {
	log.restarts.push(at);
	if (log.restarts.length > MAX_EVENTS) log.restarts.shift();
};
export const chainRestartsSince = (since: number) =>
	log.restarts.filter((at) => at >= since).length;

/** Only a chain that verifies again clears it: another log being fine says
 *  nothing. `undefined` is a record without a link, which belongs to no chain. */
export const recordChainBroken = (writer: string | undefined) => {
	log.brokenChains.add(writer ?? '');
	capped(log.brokenChains);
};
export const recordChainVerified = (writers: Iterable<string>) => {
	for (const writer of writers) log.brokenChains.delete(writer);
	log.brokenChains.delete('');
};
export const brokenAuditChains = () => log.brokenChains.size;

const worker = (scope: string) => {
	let found = log.workers.get(scope);
	if (!found) {
		found = { ran: false };
		log.workers.set(scope, found);
		capped(log.workers);
	}
	return found;
};
export const recordOutboxStaged = (scope: string, when = Date.now()) => {
	worker(scope).stagedAt ??= when;
};
export const recordOutboxRun = (
	scope: string,
	emptied: boolean,
	when = Date.now()
) => {
	const found = worker(scope);
	found.ran = true;
	if (emptied) delete found.stagedAt;
	else found.stagedAt = when;
};
/** When the longest waiting delivery was staged, where a worker ran before. */
export const oldestOutboxWait = () =>
	[...log.workers.values()]
		.filter(({ ran }) => ran)
		.flatMap(({ stagedAt }) => (stagedAt === undefined ? [] : [stagedAt]))
		.toSorted((a, b) => a - b)
		.at(0);

export const recordReviewNeeded = (scope: string, eventId: string) => {
	log.reviews.set(JSON.stringify([scope, eventId]), scope);
	capped(log.reviews);
};
export const recordReviewed = (scope: string, eventId: string) =>
	void log.reviews.delete(JSON.stringify([scope, eventId]));
/** What was listed is what waits: a complete list also says what doesn't. */
export const recordReviewList = (
	scope: string,
	eventIds: readonly string[],
	complete: boolean
) => {
	if (complete)
		for (const [key, own] of log.reviews)
			if (own === scope) log.reviews.delete(key);
	for (const eventId of eventIds) recordReviewNeeded(scope, eventId);
};
export const auditReviewsNeeded = () => log.reviews.size;

export const auditCounts = (
	series: AuditHealthSeries,
	key: string,
	since: number
) => {
	const total: AuditHealthCounts = { failed: 0, ok: 0 };
	for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
		if (minute + MINUTE <= since) continue;
		total.failed += counts.failed;
		total.ok += counts.ok;
	}
	return total;
};

export const auditWaitingSince = (
	series: AuditHealthSeries,
	only: (key: string) => boolean
) =>
	[...log.waiting.values()]
		.filter((wait) => wait.series === series && only(wait.key))
		.map((wait) => wait.startedAt);

export const auditHealthEvents = (series: AuditHealthSeries) => {
	const oldest = Date.now() - RETENTION_MS;
	return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearAuditHealthLog = () => {
	log.brokenChains.clear();
	log.counts.clear();
	log.lastSuccess.clear();
	log.loads.clear();
	log.paused.clear();
	log.restarts.length = 0;
	log.reviews.clear();
	log.series.clear();
	log.waiting.clear();
	log.workers.clear();
};
