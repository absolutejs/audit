export const dynamic = Symbol('dynamic');
export function positive(v: unknown) {
	return typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
}
export function timestamp(v: unknown) {
	return v === 0 || positive(v);
}
export function text(v: unknown) {
	return typeof v === 'string' && !!v.trim() && !v.includes('\0');
}
export function record(v: unknown): v is Record<string, unknown> {
	return !!v && typeof v === 'object' && !Array.isArray(v);
}
export function check(
	name: string,
	field: (key: string) => unknown,
	callback: (key: string) => unknown
) {
	const issues: string[] = [];
	function option(key: string, ok: (v: unknown) => boolean, required = false) {
		const v = field(key);
		if (v !== dynamic && (required || v !== undefined) && !ok(v))
			issues.push('Invalid ' + key + ' for ' + name + '.');
	}
	function fn(key: string, required = false) {
		const v = callback(key);
		if (v !== dynamic && v !== true && (required || v !== undefined))
			issues.push('Supply a function for ' + key + '.');
	}
	switch (name) {
		case 'worker':
			option('tenant', text, true);
			option('destination', text, true);
			fn('deliver', true);
			option('leaseMs', positive);
			option('limit', (v) => positive(v) && Number(v) <= 100);
			break;
		case 'createAudit':
			option('maxPending', positive);
			fn('clock');
			fn('onError');
			break;
		case 'sink':
			option('bestEffort', (v) => typeof v === 'boolean');
			option('name', text);
			fn('append', true);
			for (const k of ['flush', 'close', 'list', 'prune']) fn(k);
			break;
		case 'memorySink':
			option('max', positive);
			break;
		case 'consoleSink':
			option('stream', (v) => v === 'log' || v === 'error');
			fn('stringify');
			break;
		case 'integrity':
			option('seedScanLimit', positive);
			option('writerId', text);
			fn('loadWriterHead');
			break;
	}
	return issues;
}
export function validate(name: string, value: unknown) {
	if (!record(value)) throw TypeError('Expected ' + name + ' options');
	const issues = check(
		name,
		(k) => value[k],
		(k) => (value[k] === undefined ? undefined : typeof value[k] === 'function')
	);
	if (issues.length) throw TypeError(issues.join(' '));
}

export function snapshot(
	input: import('./index').AuditEvent
): import('./index').AuditEvent {
	const { at, kind, actor, target, metadata } = input;
	if (
		!timestamp(at) ||
		!text(kind) ||
		(actor !== undefined && typeof actor !== 'string') ||
		(target !== undefined && typeof target !== 'string') ||
		(metadata !== undefined && !record(metadata))
	)
		throw TypeError('Invalid audit event');
	const copy = JSON.parse(
		JSON.stringify({ at, kind, actor, target, metadata }, (_, value) => {
			if (
				(typeof value === 'number' && !Number.isFinite(value)) ||
				typeof value === 'function' ||
				typeof value === 'symbol'
			)
				throw TypeError('Invalid audit data');
			return value;
		})
	);
	if (metadata !== undefined && !record(copy.metadata))
		throw TypeError('Invalid metadata');
	return copy;
}
