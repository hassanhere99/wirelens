import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { pcap } from './support/captures.js';
import { conversation, httpMessages, SECRETS, tlsMessages } from './support/traffic.js';

const cli = fileURLToPath(new URL('../bin/cli.js', import.meta.url));
const directory = mkdtempSync(join(tmpdir(), 'wirelens-cli-'));
after(() => rmSync(directory, { recursive: true, force: true }));

const file = (name, bytes) => {
  const path = join(directory, name);
  writeFileSync(path, bytes);
  return path;
};
const plain = file('http.pcap', pcap(conversation(httpMessages)));
const secure = file('tls.pcap', pcap(conversation(tlsMessages)));

const wirelens = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

test('analyze prints a report and exits 0', () => {
  const run = wirelens('analyze', plain);
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Stream 1: HTTP/);
  assert.match(run.stdout, /4 exposed secrets found/);
  for (const secret of SECRETS) assert.ok(!run.stdout.includes(secret));
});

test('--json prints the same findings as data', () => {
  const run = wirelens('analyze', plain, '--json');
  assert.equal(JSON.parse(run.stdout).summary.findings, 4);
  for (const secret of SECRETS) assert.ok(!run.stdout.includes(secret));
});

test('--fail-on-cleartext exits 2 only when there is cleartext HTTP', () => {
  assert.equal(wirelens('analyze', plain, '--fail-on-cleartext').status, 2);
  assert.equal(wirelens('analyze', secure, '--fail-on-cleartext').status, 0);
});

test('--fail-on-cleartext does not pass a capture it could only partly check', () => {
  const whole = pcap(conversation(tlsMessages));
  const cut = file('cut.pcap', whole.subarray(0, whole.length - 3));
  const run = wirelens('analyze', cut, '--fail-on-cleartext');
  assert.equal(run.status, 1);
  assert.match(run.stderr, /Only part of the capture/);
  assert.equal(wirelens('analyze', cut).status, 0);
});

test('read errors exit 1 with a message', () => {
  const big = file('big.pcap', '');
  truncateSync(big, 256 * 1024 * 1024 + 1);
  for (const [path, message] of [
    [join(directory, 'missing'), /no such file/],
    [file('text.pcap', 'not a capture at all'), /not a pcap/],
    [directory, /not a regular file/],
    [big, /larger than 256 MB/],
  ]) {
    const run = wirelens('analyze', path, '--fail-on-cleartext');
    assert.equal(run.status, 1);
    assert.match(run.stderr, message);
    assert.equal(run.stdout, '');
  }
});

test('usage errors exit 1, help exits 0', () => {
  for (const args of [[], ['nope'], ['analyze'], ['analyze', plain, plain], ['analyze', plain, '--save', 'x'], ['demo', '--json'], ['demo', 'x'], ['--bogus'], ['toString']]) {
    const run = wirelens(...args);
    assert.equal(run.status, 1, args.join(' '));
    assert.match(run.stderr, /wirelens:/);
  }
  assert.match(wirelens('--help').stdout, /wirelens analyze <file>/);
});

test('terminal codes in a file name are escaped', () => {
  const run = wirelens('analyze', join(directory, '\u001b[2J'));
  assert.ok(!run.stderr.includes('\u001b'));
});

test('demo compares the two and can save the packets', () => {
  const run = wirelens('demo', '--save', join(directory, 'demo.pcap'));
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /HTTPS/);
  assert.match(run.stdout, /Saved the packets/);
  assert.equal(wirelens('analyze', join(directory, 'demo.pcap'), '--fail-on-cleartext').status, 2);
});
