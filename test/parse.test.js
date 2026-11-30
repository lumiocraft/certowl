import test from 'node:test';
import assert from 'node:assert/strict';
import { parseTarget, parseTargets } from '../src/parse.js';

test('bare hostname defaults to port 443 with SNI', () => {
  assert.deepEqual(parseTarget('example.com'), {
    host: 'example.com',
    port: 443,
    servername: 'example.com',
    label: 'example.com',
  });
});

test('explicit port is kept in the label', () => {
  const target = parseTarget('internal.example.com:8443');
  assert.equal(target.port, 8443);
  assert.equal(target.label, 'internal.example.com:8443');
});

test('URLs are reduced to their authority', () => {
  const target = parseTarget('https://Example.COM:9443/some/path?x=1#frag');
  assert.equal(target.host, 'example.com');
  assert.equal(target.port, 9443);
  assert.equal(target.servername, 'example.com');
});

test('userinfo is dropped', () => {
  assert.equal(parseTarget('https://user:pass@example.com/x').host, 'example.com');
});

test('IPv4 addresses are not sent as SNI', () => {
  const target = parseTarget('93.184.216.34');
  assert.equal(target.host, '93.184.216.34');
  assert.equal(target.servername, undefined);
});

test('bracketed IPv6 with a port', () => {
  const target = parseTarget('[2001:db8::1]:8443');
  assert.equal(target.host, '2001:db8::1');
  assert.equal(target.port, 8443);
  assert.equal(target.servername, undefined);
});

test('bare IPv6 without brackets keeps the whole address', () => {
  const target = parseTarget('2001:db8::1');
  assert.equal(target.host, '2001:db8::1');
  assert.equal(target.port, 443);
});

test('trailing dot is stripped', () => {
  assert.equal(parseTarget('example.com.').host, 'example.com');
});

test('bad ports and empty input throw', () => {
  assert.throws(() => parseTarget('example.com:https'), /bad port/);
  assert.throws(() => parseTarget('example.com:99999'), /out of range/);
  assert.throws(() => parseTarget('   '), /empty target/);
  assert.throws(() => parseTarget('https:///path'), /no host/);
});

test('parseTargets skips comments, blanks and duplicates', () => {
  const { targets, errors } = parseTargets(['# prod', '', 'a.com', 'https://a.com/x', 'b.com:8443', 'nope:']);
  assert.deepEqual(targets.map((t) => t.label), ['a.com', 'b.com:8443']);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].input, 'nope:');
});
