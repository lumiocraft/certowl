// Normalise the many ways people paste a host into one {host, port, servername}.

const DEFAULT_PORT = 443;

export function parseTarget(input) {
  if (typeof input !== 'string') throw new TypeError('target must be a string');
  let raw = input.trim();
  if (!raw) throw new Error('empty target');

  // Strip an optional scheme. Anything after the authority is irrelevant for TLS.
  const schemeMatch = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (schemeMatch) raw = raw.slice(schemeMatch[0].length);

  // Drop userinfo, path, query and fragment.
  raw = raw.replace(/^[^@/]*@/, '');
  raw = raw.split(/[/?#]/)[0];
  if (!raw) throw new Error(`no host in "${input}"`);

  let host = raw;
  let port = DEFAULT_PORT;

  if (raw.startsWith('[')) {
    const close = raw.indexOf(']');
    if (close === -1) throw new Error(`unterminated IPv6 literal in "${input}"`);
    host = raw.slice(1, close);
    const rest = raw.slice(close + 1);
    if (rest.startsWith(':')) port = parsePort(rest.slice(1), input);
    else if (rest) throw new Error(`unexpected "${rest}" after IPv6 literal`);
  } else {
    const first = raw.indexOf(':');
    const last = raw.lastIndexOf(':');
    if (first !== -1 && first === last) {
      host = raw.slice(0, first);
      port = parsePort(raw.slice(first + 1), input);
    } else if (first !== -1) {
      // Bare IPv6 without brackets: use it whole, no port.
      host = raw;
    }
  }

  host = host.toLowerCase().replace(/\.$/, '');
  if (!host) throw new Error(`no host in "${input}"`);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`port out of range in "${input}"`);
  }

  // SNI is a DNS-name field: never send an IP address as servername.
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
  const servername = isIp ? undefined : host;

  return { host, port, servername, label: port === DEFAULT_PORT ? host : `${host}:${port}` };
}

function parsePort(text, input) {
  if (!/^\d+$/.test(text)) throw new Error(`bad port "${text}" in "${input}"`);
  return Number(text);
}

export function parseTargets(lines) {
  const targets = [];
  const errors = [];
  const seen = new Set();
  for (const line of lines) {
    const trimmed = String(line).trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    try {
      const target = parseTarget(trimmed);
      const key = `${target.host}:${target.port}`;
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push(target);
    } catch (err) {
      errors.push({ input: trimmed, message: err.message });
    }
  }
  return { targets, errors };
}
