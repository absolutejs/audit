import {
	createPostgresDeliveryOutboxStore,
	deliverWebhookClaim,
	type TransactionRunner,
	type SqlClient,
	type WebhookReview
} from '@absolutejs/reliability';
import { snapshot, text, positive, validate } from './rules';
import type { AuditEvent, AuditSink } from './index';
export {
	createPostgresTransactionRunner,
	DELIVERY_OUTBOX_POSTGRES_SCHEMA as AUDIT_OUTBOX_POSTGRES_SCHEMA
} from '@absolutejs/reliability';

export type AuditDestination = { tenant: string; destination: string };
export type AuditIntent = AuditDestination & {
	eventId: string;
	event: AuditEvent;
};
export type AuditEnvelope = AuditIntent & { body: string };
export type AuditReview = WebhookReview;
function scope({ tenant, destination }: AuditDestination) {
	if (!text(tenant) || !text(destination))
		throw TypeError('Missing audit scope');
	return { provider: destination, streamId: tenant };
}
function encode(input: AuditIntent) {
	const key = scope(input);
	if (!text(input.eventId)) throw TypeError('Missing audit event ID');
	const event = snapshot(input.event);
	// Store the actual JSONL string. A reviewed retry never reserializes JSONB.
	return {
		...key,
		eventId: input.eventId,
		occurredAt: event.at,
		payload: JSON.stringify(event) + '\n'
	};
}
function decode(row: ReturnType<typeof encode>): AuditEnvelope {
	return {
		tenant: row.streamId,
		destination: row.provider,
		eventId: row.eventId,
		event: JSON.parse(row.payload),
		body: row.payload
	};
}
/** Bind one required sink to the outbox. A completed row must include a successful flush. */
export function auditSinkDelivery(sink: AuditSink) {
	validate('sink', sink);
	if (sink.bestEffort)
		throw TypeError('Outbox delivery requires a required sink');
	return async ({ event }: AuditEnvelope) => {
		await sink.append(event);
		await sink.flush?.();
	};
}
export function createAuditOutbox(runner: TransactionRunner) {
	if (typeof runner?.transaction !== 'function')
		throw TypeError('Supply a transaction runner');
	const store = createPostgresDeliveryOutboxStore<string>(runner);
	return {
		transaction<T>(
			run: (
				client: SqlClient,
				stage: (intent: AuditIntent) => void
			) => Promise<T>
		) {
			return runner.transaction(async (client) => {
				const staged: ReturnType<typeof encode>[] = [];
				let open = true;
				const stage = (input: AuditIntent) => {
					if (!open) throw Error('Audit transaction ended');
					staged.push(encode(input));
				};
				let result: T;
				try {
					result = await run(client, stage);
				} finally {
					open = false;
				}
				const bound = createPostgresDeliveryOutboxStore<string>({
					transaction: (fn) => fn(client)
				});
				for (const item of staged) await bound.enqueue(item);
				return result;
			});
		},
		async runOnce(
			options: AuditDestination & {
				deliver: (event: AuditEnvelope) => Promise<void>;
				leaseMs?: number;
				limit?: number;
			}
		) {
			validate('worker', options);
			const { deliver, leaseMs = 60000, limit = 1 } = options;
			const claims = await store.claimPending({
				...scope(options),
				leaseMs,
				limit
			});
			const results = await Promise.allSettled(
				claims.map((claim) =>
					deliverWebhookClaim(store, claim, async (row) => deliver(decode(row)))
				)
			);
			return {
				claimed: claims.length,
				confirmed: results.filter((r) => r.status === 'fulfilled').length,
				unconfirmed: results.filter((r) => r.status === 'rejected').length
			};
		},
		async reviews(options: AuditDestination & { limit?: number }) {
			const limit = options.limit ?? 100;
			if (!positive(limit) || limit > 1000)
				throw TypeError('Invalid review limit');
			const rows = await store.listIndeterminate({ ...scope(options), limit });
			return rows.map(({ event, reviewId, reviews }) => ({
				...decode(event),
				reviewId,
				reviews
			}));
		},
		resolve(
			options: AuditDestination & { eventId: string },
			review: AuditReview
		) {
			return store.resolve(
				{ ...scope(options), eventId: options.eventId },
				{
					reviewId: review.reviewId,
					actor: review.actor,
					reason: review.reason,
					decision: review.decision
				}
			);
		}
	};
}
