import { afterEach, describe, expect, test } from 'bun:test';
import {
	auditFailure,
	auditFailureKind,
	clearAuditHealthLog,
	recordAuditCall
} from '../src/health';
import { auditHealthEvents } from '../src/healthLog';

afterEach(() => clearAuditHealthLog());

describe('audit health recorders', () => {
	test('hints, errno SQLSTATEs and S3 errors each say their kind', () => {
		expect(auditFailureKind(auditFailure('full'))).toBe('full');
		expect(auditFailureKind({ errno: '42P01', message: 'x' })).toBe('schema');
		expect(auditFailureKind({ errno: '25006' })).toBe('readonly');
		expect(auditFailureKind({ code: 'ENOSPC' })).toBe('space');
		expect(
			auditFailureKind(
				new Error('S3 upload requires review', {
					cause: { name: 'InvalidAccessKeyId' }
				})
			)
		).toBe('credentials');
		expect(
			auditFailureKind({
				name: 'NoSuchBucket',
				$metadata: { httpStatusCode: 404 }
			})
		).toBe('rejected');
		expect(
			auditFailureKind({
				name: 'InternalError',
				$metadata: { httpStatusCode: 503 }
			})
		).toBe('down');
	});

	test('recordAuditCall records the outcome and keeps the error', async () => {
		await recordAuditCall('delivery', 'store.list', async () => 1);
		await expect(
			recordAuditCall('delivery', 'store.list', async () => {
				throw Object.assign(new Error('gone'), { errno: '42P01' });
			})
		).rejects.toThrow('gone');
		expect(auditHealthEvents('delivery')).toMatchObject([
			{ key: 'store.list', ok: true },
			{ key: 'store.list', kind: 'schema', ok: false }
		]);
	});
});

describe('audit_reads', () => {
	test('a sink whose list keeps failing fails the check', async () => {
		const { createAuditHealthChecks } = await import('../src/health');
		const fail = () =>
			recordAuditCall('reads', 'postgres.list', async () => {
				throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
			}).catch(() => undefined);
		await fail();
		await fail();
		await fail();
		const check = createAuditHealthChecks({ graceMs: 0 }).find(
			(entry) => entry.name === 'audit_reads'
		);
		const result = await check?.check();
		expect(result?.status).toBe('fail');
		expect(result?.message).toBe(
			"Reading the audit trail failed 3 times in a row: it can't be reached"
		);
	});
});
