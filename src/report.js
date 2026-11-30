import { classify, summarize, STATUS } from './classify.js';

const COLOR = {
  ok: '\x1b[32m',
  warning: '\x1b[33m',
  critical: '\x1b[31m',
  expired: '\x1b[31m',
  error: '\x1b[31m',
};
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

export function formatDate(date) {
  if (!date) return '-';
  return date.toISOString().slice(0, 10);
}

export function renderTable(rows, options = {}) {
  const color = options.color ?? false;
  const paint = (text, status) => (color ? `${COLOR[status] || ''}${text}${RESET}` : text);

  const header = ['HOST', 'STATUS', 'DAYS', 'EXPIRES', 'ISSUER', 'NOTE'];
  const body = rows.map(({ target, result, verdict }) => [
    target.label,
    verdict.status.toUpperCase(),
    verdict.days === null || verdict.days === undefined ? '-' : String(verdict.days),
    formatDate(result.validTo),
    result.issuer || '-',
    verdict.message,
  ]);

  const widths = header.map((title, column) =>
    Math.max(title.length, ...body.map((row) => row[column].length)),
  );

  const lines = [];
  lines.push(header.map((title, i) => title.padEnd(widths[i])).join('  ').replace(/\s+$/, ''));
  lines.push(widths.map((width) => '-'.repeat(width)).join('  '));
  for (let r = 0; r < body.length; r += 1) {
    const row = body[r];
    const verdict = rows[r].verdict;
    lines.push(
      row
        .map((cell, i) => (i === 1 ? paint(cell.padEnd(widths[i]), verdict.status) : cell.padEnd(widths[i])))
        .join('  ')
        .replace(/\s+$/, ''),
    );
  }
  return lines.join('\n');
}

export function renderSummary(counts, options = {}) {
  const color = options.color ?? false;
  const paint = (text, status) => (color ? `${COLOR[status] || ''}${text}${RESET}` : text);
  const parts = [];
  if (counts.ok) parts.push(paint(`${counts.ok} ok`, STATUS.OK));
  if (counts.warning) parts.push(paint(`${counts.warning} warning`, STATUS.WARNING));
  if (counts.critical) parts.push(paint(`${counts.critical} critical`, STATUS.CRITICAL));
  if (counts.expired) parts.push(paint(`${counts.expired} expired`, STATUS.EXPIRED));
  if (counts.error) parts.push(paint(`${counts.error} unreachable`, STATUS.ERROR));
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return `${total} host${total === 1 ? '' : 's'} checked: ${parts.join(', ')}`;
}

export function buildRows(targets, results, options = {}) {
  return targets.map((target, index) => {
    const result = results[index];
    return { target, result, verdict: classify(result, options) };
  });
}

export function report(targets, results, options = {}) {
  const rows = buildRows(targets, results, options);
  const { counts, exitCode } = summarize(results, options);
  const lines = [];

  if (options.title) lines.push(options.title, '');

  // Worst first: that is the line the reader needs.
  const order = { expired: 0, critical: 1, error: 2, warning: 3, ok: 4 };
  const sorted = [...rows].sort((a, b) => {
    const delta = order[a.verdict.status] - order[b.verdict.status];
    if (delta !== 0) return delta;
    const da = a.verdict.days ?? Infinity;
    const db = b.verdict.days ?? Infinity;
    return da - db;
  });

  lines.push(renderTable(sorted, options));
  lines.push('');
  lines.push(renderSummary(counts, options));

  return { text: lines.join('\n'), rows: sorted, counts, exitCode };
}

export function toJson(targets, results, options = {}) {
  const rows = buildRows(targets, results, options);
  const { counts, exitCode } = summarize(results, options);
  return {
    checkedAt: new Date().toISOString(),
    thresholds: { warnDays: options.warnDays ?? 30, failDays: options.failDays ?? 7 },
    summary: counts,
    exitCode,
    hosts: rows.map(({ target, result, verdict }) => ({
      host: target.host,
      port: target.port,
      status: verdict.status,
      daysRemaining: verdict.days ?? null,
      message: verdict.message,
      subject: result.subject ?? null,
      issuer: result.issuer ?? null,
      validFrom: result.validFrom ? result.validFrom.toISOString() : null,
      validTo: result.validTo ? result.validTo.toISOString() : null,
      authorized: result.authorized ?? null,
      authorizationError: result.authorizationError ?? null,
      protocol: result.protocol ?? null,
      cipher: result.cipher ?? null,
      altNames: result.altNames ?? [],
      serialNumber: result.serialNumber ?? null,
      elapsedMs: result.elapsedMs ?? null,
    })),
  };
}
