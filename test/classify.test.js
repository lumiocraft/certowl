import test from 'node:test';
import assert from 'node:assert/strict';
import { classify, describeChainError, summarize, STATUS } from '../src/classify.js';

const NOW = new Date('2026-11-30T12:00:00Z').getTime();
const inDays = (days) => new Date(NOW + days * 86400000);

function cert(overrides = {}) {
  return {
    host: 'example.com',
    port: 443,
    ok: true,
    authorized: true,
    authorizationError: null,
    validTo: inDays(90),
    ...overrides,
  };
}

const opts = { now: NOW, warnDays: 30, failDays: 7 };

test('healthy certificate is ok', () => {
  const verdict = classify(cert(), opts);
  assert.equal(verdict.status, STATUS.OK);
  assert.equal(verdict.days, 90);
});

test('inside the warn window is a warning', () => {
  const verdict = classify(cert({ validTo: inDays(20) }), opts);
  assert.equal(verdict.status, STATUS.WARNING);
  assert.equal(verdict.message, 'expires in 20 days');
});

test('inside the fail window is critical', () => {
  const verdict = classify(cert({ validTo: inDays(3) }), opts);
  assert.equal(verdict.status, STATUS.CRITICAL);
  assert.equal(verdict.message, 'expires in 3 days');
});

test('past expiry is expired and says how long ago', () => {
  const verdict = classify(cert({ validTo: inDays(-12) }), opts);
  assert.equal(verdict.status, STATUS.EXPIRED);
  assert.equal(verdict.message, 'expired 12 days ago');
});

test('a chain problem outranks a long countdown', () => {
  const verdict = classify(
    cert({ authorized: false, authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID', validTo: inDays(200) }),
    opts,
  );
  assert.equal(verdict.status, STATUS.CRITICAL);
  assert.equal(verdict.message, 'certificate does not match this hostname');
});

test('unreachable hosts are errors', () => {
  const verdict = classify({ ok: false, error: 'ENOTFOUND: getaddrinfo ENOTFOUND nope.invalid' }, opts);
  assert.equal(verdict.status, STATUS.ERROR);
  assert.match(verdict.message, /could not connect/);
});

test('chain error codes map to plain language', () => {
  assert.match(describeChainError('DEPTH_ZERO_SELF_SIGNED_CERT'), /self-signed/);
  assert.match(describeChainError('UNABLE_TO_GET_ISSUER_CERT_LOCALLY'), /incomplete chain/);
  assert.match(describeChainError('CERT_HAS_EXPIRED'), /expired certificate/);
  assert.equal(describeChainError(null), null);
  assert.match(describeChainError('SOMETHING_ELSE'), /chain not trusted: SOMETHING_ELSE/);
});

test('summarize picks the worst exit code', () => {
  assert.equal(summarize([cert(), cert()], opts).exitCode, 0);
  assert.equal(summarize([cert(), cert({ validTo: inDays(20) })], opts).exitCode, 1);
  assert.equal(summarize([cert({ validTo: inDays(20) }), cert({ ok: false, error: 'boom' })], opts).exitCode, 2);
  assert.deepEqual(summarize([cert(), cert({ validTo: inDays(-1) })], opts).counts, {
    ok: 1,
    warning: 0,
    critical: 0,
    expired: 1,
    error: 0,
  });
});
