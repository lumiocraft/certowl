#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseTarget, parseTargets } from '../src/parse.js';
import { probeAll } from '../src/probe.js';
import { report, toJson, renderTable, renderSummary } from '../src/report.js';
import { summarize } from '../src/classify.js';

const HELP = `ssl-expiry-check - check TLS certificate expiry and chain health for many hosts at once

Usage
  ssl-expiry-check <host...> [options]
  ssl-expiry-check --file hosts.txt [options]

Hosts can be bare (example.com), with a port (example.com:8443), or a full
URL (https://example.com/path). Lines starting with # are ignored.

Options
  -f, --file <path>       read one host per line from a file
      --warn-days <n>     warn when a certificate expires within n days (default 30)
      --fail-days <n>     fail when a certificate expires within n days (default 7)
      --timeout <ms>      per-host connect timeout in ms (default 10000)
  -c, --concurrency <n>   parallel handshakes (default 5)
      --json              machine-readable output
      --no-color          plain text, even on a TTY
      --quiet             only print hosts that are not ok
  -h, --help              show this help
  -v, --version           print the version

Exit codes
  0  every certificate is healthy
  1  at least one certificate expires within --warn-days
  2  a certificate is expired, within --fail-days, unreachable, or untrusted
  64 bad usage
`;

function main(argv) {
  const options = {
    warnDays: 30,
    failDays: 7,
    timeoutMs: 10000,
    concurrency: 5,
    json: false,
    color: process.stdout.isTTY === true && !process.env.NO_COLOR,
    quiet: false,
    file: null,
  };
  const inputs = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = () => {
      const next = argv[++i];
      if (next === undefined) fail(`missing value for ${arg}`);
      return next;
    };
    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(HELP);
        return 0;
      case '-v':
      case '--version': {
        const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
        process.stdout.write(`${pkg.version}\n`);
        return 0;
      }
      case '-f':
      case '--file':
        options.file = value();
        break;
      case '--warn-days':
        options.warnDays = numberOption(arg, value());
        break;
      case '--fail-days':
        options.failDays = numberOption(arg, value());
        break;
      case '--timeout':
        options.timeoutMs = numberOption(arg, value());
        break;
      case '-c':
      case '--concurrency':
        options.concurrency = numberOption(arg, value());
        break;
      case '--json':
        options.json = true;
        break;
      case '--no-color':
        options.color = false;
        break;
      case '--quiet':
        options.quiet = true;
        break;
      default:
        if (arg.startsWith('-')) fail(`unknown option ${arg}`);
        inputs.push(arg);
    }
  }

  if (options.file) {
    let text;
    try {
      text = readFileSync(options.file, 'utf8');
    } catch (err) {
      fail(`cannot read ${options.file}: ${err.message}`);
    }
    inputs.push(...text.split(/\r?\n/));
  }

  if (inputs.length === 0) fail('no hosts given (pass hosts as arguments or use --file)');

  const { targets, errors } = parseTargets(inputs);
  for (const error of errors) process.stderr.write(`skipped "${error.input}": ${error.message}\n`);
  if (targets.length === 0) fail('no usable hosts after parsing');

  return run(targets, options);
}

async function run(targets, options) {
  const results = await probeAll(targets, {
    timeoutMs: options.timeoutMs,
    concurrency: options.concurrency,
  });

  if (options.json) {
    process.stdout.write(`${JSON.stringify(toJson(targets, results, options), null, 2)}\n`);
    const { exitCode } = toJson(targets, results, options);
    return exitCode;
  }

  const { text, rows, exitCode } = report(targets, results, options);
  if (options.quiet) {
    const problems = rows.filter((row) => row.verdict.status !== 'ok');
    if (problems.length === 0) return exitCode;
    const { counts } = summarize(results, options);
    process.stdout.write(`${renderTable(problems, options)}\n\n${renderSummary(counts, options)}\n`);
    return exitCode;
  }

  process.stdout.write(`${text}\n`);
  return exitCode;
}

function numberOption(name, raw) {
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) fail(`${name} needs a non-negative number, got "${raw}"`);
  return value;
}

function fail(message) {
  process.stderr.write(`ssl-expiry-check: ${message}\n\n${HELP}`);
  process.exit(64);
}

process.exitCode = await main(process.argv.slice(2));
