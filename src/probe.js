import tls from 'node:tls';

const DEFAULT_TIMEOUT_MS = 10000;

// One TLS handshake, no HTTP request. rejectUnauthorized stays false so an
// expired or untrusted certificate still yields its dates instead of a throw;
// whether the chain verified is recorded separately.
export function probe(target, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const started = Date.now();

  return new Promise((resolve) => {
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      resolve({ host: target.host, port: target.port, elapsedMs: Date.now() - started, ...result });
      socket.destroy();
    };

    const socket = tls.connect(
      {
        host: target.host,
        port: target.port,
        servername: target.servername,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
        timeout: timeoutMs,
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        if (!cert || !cert.valid_to) {
          finish({ ok: false, error: 'server presented no certificate' });
          return;
        }
        finish({
          ok: true,
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          validFrom: new Date(cert.valid_from),
          validTo: new Date(cert.valid_to),
          serialNumber: cert.serialNumber,
          fingerprint256: cert.fingerprint256,
          altNames: splitAltNames(cert.subjectaltname),
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        });
      },
    );

    socket.on('timeout', () => finish({ ok: false, error: `timed out after ${timeoutMs}ms`, errorCode: 'ETIMEDOUT' }));
    socket.on('error', (err) =>
      finish({
        ok: false,
        error: err.code ? `${err.code}: ${err.message}` : err.message,
        errorCode: err.code || null,
      }),
    );
  });
}

export function splitAltNames(text) {
  if (!text) return [];
  return String(text)
    .split(',')
    .map((part) => part.trim().replace(/^DNS:/, '').replace(/^IP Address:/, ''))
    .filter(Boolean);
}

// Some servers drop the first handshake when several arrive at once. Those are
// transient socket errors, so one retry separates a flaky network from a host
// that is really down. A name that does not resolve is never retried.
export const TRANSIENT_ERRORS = new Set(['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'EPIPE', 'ECONNREFUSED']);

async function probeWithRetry(target, options) {
  const retries = Math.max(0, options.retries ?? 1);
  let result = await probe(target, options);
  for (let attempt = 0; attempt < retries; attempt += 1) {
    if (result.ok || !TRANSIENT_ERRORS.has(result.errorCode)) break;
    await new Promise((resolve) => setTimeout(resolve, 250));
    result = await probe(target, options);
  }
  return result;
}

// A small concurrency cap keeps a 200-host list from opening 200 sockets at once.
export async function probeAll(targets, options = {}) {
  const concurrency = Math.max(1, options.concurrency ?? 5);
  const results = new Array(targets.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(concurrency, targets.length) }, async () => {
    for (;;) {
      const index = next++;
      if (index >= targets.length) return;
      results[index] = await probeWithRetry(targets[index], options);
    }
  });
  await Promise.all(workers);
  return results;
}
