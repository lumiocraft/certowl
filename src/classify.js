// Turn a raw probe result into a status, a severity and one human sentence.

export const STATUS = {
  OK: 'ok',
  WARNING: 'warning',
  CRITICAL: 'critical',
  EXPIRED: 'expired',
  ERROR: 'error',
};

const DAY_MS = 86400000;

export function daysRemaining(validTo, now = Date.now()) {
  if (!validTo) return null;
  return Math.floor((validTo.getTime() - now) / DAY_MS);
}

export function classify(result, options = {}) {
  const warnDays = options.warnDays ?? 30;
  const failDays = options.failDays ?? 7;
  const now = options.now ?? Date.now();

  if (!result.ok) {
    return { status: STATUS.ERROR, severity: 3, message: `could not connect: ${result.error || 'unknown error'}` };
  }

  const days = daysRemaining(result.validTo, now);
  const chainProblem = result.authorized ? null : describeChainError(result.authorizationError);

  if (days === null) return { status: STATUS.ERROR, severity: 3, message: 'certificate has no expiry date', days: null };
  if (days < 0) {
    return {
      status: STATUS.EXPIRED,
      severity: 3,
      message: `expired ${Math.abs(days)} day${Math.abs(days) === 1 ? '' : 's'} ago`,
      days,
    };
  }
  // A chain a browser will refuse outranks the expiry countdown: a certificate
  // that does not verify is already broken today, however many days it has left.
  if (chainProblem) return { status: STATUS.CRITICAL, severity: 3, message: chainProblem, days };
  if (days <= failDays) {
    return { status: STATUS.CRITICAL, severity: 3, message: `expires in ${days} day${days === 1 ? '' : 's'}`, days };
  }
  if (days <= warnDays) return { status: STATUS.WARNING, severity: 1, message: `expires in ${days} days`, days };
  return { status: STATUS.OK, severity: 0, message: `valid for ${days} more days`, days };
}

export function describeChainError(code) {
  switch (code) {
    case 'CERT_HAS_EXPIRED':
      return 'chain contains an expired certificate';
    case 'DEPTH_ZERO_SELF_SIGNED_CERT':
    case 'SELF_SIGNED_CERT_IN_CHAIN':
      return 'self-signed certificate (no public trust path)';
    case 'UNABLE_TO_VERIFY_LEAF_SIGNATURE':
    case 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY':
    case 'UNABLE_TO_GET_ISSUER_CERT':
      return 'incomplete chain (missing intermediate certificate)';
    case 'ERR_TLS_CERT_ALTNAME_INVALID':
      return 'certificate does not match this hostname';
    case 'CERT_REVOKED':
      return 'certificate has been revoked';
    case undefined:
    case null:
      return null;
    default:
      return `chain not trusted: ${code}`;
  }
}

export function summarize(results, options = {}) {
  const counts = { ok: 0, warning: 0, critical: 0, expired: 0, error: 0 };
  for (const item of results) counts[classify(item, options).status] += 1;
  const exitCode = counts.error || counts.expired || counts.critical ? 2 : counts.warning ? 1 : 0;
  return { counts, exitCode };
}
