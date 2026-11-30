import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';

const BIN = new URL('../bin/ssl-expiry-check.js', import.meta.url).pathname;

// The TLS server lives in this process, so the CLI must run asynchronously:
// spawnSync would block the event loop and the server could never accept.
function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [BIN, ...args], { encoding: 'utf8' }, (error, stdout, stderr) => {
      resolve({ status: error?.code ?? 0, stdout, stderr });
    });
  });
}

function makeCert(dir) {
  const key = join(dir, 'key.pem');
  const cert = join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
    '-keyout', key, '-out', cert,
    '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
  ], { stdio: 'ignore' });
  // tls.createServer wants PEM contents, not file paths.
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

function startServer({ key, cert }) {
  return new Promise((resolve) => {
    const server = tls.createServer({ key, cert }, (socket) => socket.end());
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

test('a self-signed local server is reported as critical and exits 2', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sslcheck-'));
  const server = await startServer(makeCert(dir));
  const port = server.address().port;
  try {
    const result = await runCli([`localhost:${port}`, '--no-color']);
    assert.equal(result.status, 2);
    assert.match(result.stdout, /CRITICAL/);
    assert.match(result.stdout, /self-signed/);
    assert.match(result.stdout, /1 host checked/);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('--json returns one record per host with dates and status', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sslcheck-'));
  const server = await startServer(makeCert(dir));
  const port = server.address().port;
  try {
    const result = await runCli([`localhost:${port}`, '--json']);
    assert.equal(result.status, 2);
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.hosts.length, 1);
    assert.equal(payload.hosts[0].host, 'localhost');
    assert.equal(payload.hosts[0].port, port);
    assert.equal(payload.hosts[0].status, 'critical');
    assert.match(payload.hosts[0].validTo, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(payload.thresholds.warnDays, 30);
    assert.equal(payload.exitCode, 2);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a closed port is an error, not a crash', () => {
  const result = spawnSync(process.execPath, [BIN, '127.0.0.1:1', '--timeout', '1500', '--no-color'], {
    encoding: 'utf8',
  });
  assert.equal(result.status, 2);
  assert.match(result.stdout, /ERROR/);
});

test('usage errors exit 64', () => {
  const noArgs = spawnSync(process.execPath, [BIN], { encoding: 'utf8' });
  assert.equal(noArgs.status, 64);
  assert.match(noArgs.stderr, /no hosts given/);

  const badFlag = spawnSync(process.execPath, [BIN, 'example.com', '--nope'], { encoding: 'utf8' });
  assert.equal(badFlag.status, 64);
  assert.match(badFlag.stderr, /unknown option/);

  const badNumber = spawnSync(process.execPath, [BIN, 'example.com', '--warn-days', 'soon'], { encoding: 'utf8' });
  assert.equal(badNumber.status, 64);
});

test('--help prints usage and exits 0', () => {
  const result = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /ssl-expiry-check <host/);
  assert.match(result.stdout, /Exit codes/);
});
