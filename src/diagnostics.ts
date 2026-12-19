import {
	absent,
	scanCalls,
	unknown as unresolved,
	type ImportedCall
} from '@absolutejs/doctor/source';
import type { DiagnosticsProvider, Finding } from '@absolutejs/doctor';
import { dirname, join } from 'node:path';
import * as rules from './rules';
const pkg = '@absolutejs/audit';
const targets = new Set([
	'createAudit',
	'memorySink',
	'consoleSink',
	'bestEffort',
	'withIntegrity',
	'auditSinkDelivery',
	'createAuditOutbox',
	'createPostgresTransactionRunner'
]);
function sameInstallation(file: string) {
	try {
		return (
			Bun.resolveSync(pkg + '/manifest.json', dirname(file)) ===
			join(import.meta.dir, 'manifest.json')
		);
	} catch {
		return false;
	}
}
function inspect(call: ImportedCall): Pick<Finding, 'detail' | 'status'> {
	let partial = false;
	const issues = new Set<string>();
	function add(message?: string) {
		if (message) issues.add(message);
	}
	function read(value: unknown) {
		if (value === unresolved) {
			partial = true;
			return rules.dynamic;
		}
		return value === absent ? undefined : value;
	}
	if (call.invalidOptions) add('Supply an options object.');
	const field = (k: string) => read(call.literal(k));
	if (call.method === 'runOnce') {
		for (const issue of rules.check('worker', field, (k) =>
			read(call.callback!(k))
		))
			add(issue);
	} else if (
		call.name === 'createAuditOutbox' ||
		call.name === 'createPostgresTransactionRunner'
	) {
		const key = call.name === 'createAuditOutbox' ? 'transaction' : 'connect';
		const fn = read(call.callback!(key));
		if (fn !== true && fn !== rules.dynamic)
			add('Supply a ' + key + ' function.');
	} else if (
		['withIntegrity', 'bestEffort', 'auditSinkDelivery'].includes(call.name)
	) {
		for (const issue of rules.check('sink', field, (k) =>
			read(call.callback!(k))
		))
			add(issue);
		if (
			call.name === 'auditSinkDelivery' &&
			call.literal('bestEffort') === true
		)
			add('Use a required sink for outbox delivery.');
		if (call.name === 'withIntegrity') {
			for (const issue of rules.check(
				'integrity',
				(k) => read(call.argumentLiteral!(1, k)),
				() => undefined
			))
				add(issue);
		}
	} else
		for (const issue of rules.check(call.name, field, (k) =>
			read(call.callback!(k))
		))
			add(issue);
	if (call.name === 'createAudit') {
		const list = call.members?.('sinks', 'list');
		const factories = call.factories('sinks');
		if (list) {
			if (!list.length) add('Supply at least one audit sink.');
			for (const [i, item] of list.entries()) {
				const factory = factories[i];
				if (item.object('$self')) {
					for (const issue of rules.check(
						'sink',
						(k) => read(item.literal(k)),
						(k) => read(item.callback(k))
					))
						add(issue);
				} else if (factory === absent || item.callback('$self') === true)
					add('Use a sink object with an append function.');
				else if (
					factory &&
					factory !== unresolved &&
					factory.from === '@absolutejs/logs'
				)
					add('Use an audit sink with append instead of a log writer.');
				else if (!factory || factory === unresolved || factory.from !== pkg)
					partial = true;
				else if (
					factory.asValue ||
					![
						'memorySink',
						'consoleSink',
						'withIntegrity',
						'bestEffort'
					].includes(factory.name) ||
					factory.name === 'createAudit'
				)
					add('Call an audit sink factory before passing it to sinks.');
			}
		} else if (
			call.invalidList?.('sinks') ||
			call.literal('sinks') !== unresolved ||
			(factories[0] &&
				typeof factories[0] === 'object' &&
				factories[0].from === pkg)
		)
			add('Supply a nonempty sinks array.');
		else partial = true;
	}
	if (issues.size) return { status: 'fail', detail: [...issues].join(' ') };
	return partial
		? {
				status: 'skip',
				detail: 'Dynamic Audit inputs need runtime verification.'
			}
		: {
				status: 'ok',
				detail:
					'Static Audit configuration checked. Verify durability and reviewed recovery at runtime.'
			};
}
const provider: DiagnosticsProvider = {
	contract: 1,
	check(ctx) {
		const findings: Finding[] = [];
		const scan = scanCalls(
			ctx.root,
			(code) => code.includes(pkg),
			(call, { id, file, label }) => {
				if (
					call.from !== pkg ||
					(call.method && call.name !== 'createAuditOutbox') ||
					!targets.has(call.name)
				)
					return;
				if (findings.length >= 96) return false;
				const result = sameInstallation(call.importFile ?? file)
					? inspect(call)
					: {
							status: 'skip' as const,
							detail:
								'Different Audit installation. Check from its own project root.'
						};
				findings.push({
					id,
					label: label.slice(-76) + ' ' + call.name,
					...result
				});
			},
			ctx.signal,
			{
				followImports: true,
				methods: new Set(['runOnce'])
			}
		);
		if (
			scan.truncated ||
			scan.skipped ||
			scan.configIssues ||
			scan.presetWarning ||
			findings.length >= 96
		)
			findings.push({
				id: 'partial',
				label: 'Audit discovery',
				status: 'warn',
				detail:
					'Scan may be incomplete. Check source size, syntax and import aliases.'
			});
		if (!findings.length && ctx.scope !== 'quick')
			findings.push({
				id: 'wiring',
				label: 'Audit wiring',
				status: 'skip',
				detail: 'No supported Audit calls found.'
			});
		return findings;
	}
};
export default provider;
