import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

import { analyzeCapture } from '../src/analyze.js';
import { FAKE_LOGIN, makeCertificate, runDemo, toPackets } from '../src/demo.js';

const directory = await mkdtemp(join(tmpdir(), 'wirelens-test-'));
after(() => rm(directory, { recursive: true, force: true }));

const bytesOf = ({ events }) => Buffer.concat(events.map((event) => event.data));

test('the password is readable over HTTP and absent from HTTPS', async () => {
  const save = join(directory, 'demo.pcap');
  const { text, result, recordings } = await runDemo({ save });

  assert.ok(bytesOf(recordings.plain).includes(FAKE_LOGIN.password));
  assert.ok(bytesOf(recordings.secure).length > 0);
  for (const secret of [FAKE_LOGIN.password, FAKE_LOGIN.cookie, FAKE_LOGIN.session, '/login']) {
    assert.ok(!bytesOf(recordings.secure).includes(secret), secret);
  }

  const [http, tls] = result.streams;
  assert.deepEqual([http.protocol, tls.protocol], ['HTTP', 'TLS']);
  assert.ok(http.findings.some((f) => f.name === 'password' && f.value === 'n*** (23 chars)'));
  assert.deepEqual(http.findings.map((f) => f.name).sort(), ['password', 'session', 'visitor']);
  assert.equal(tls.findings.length, 0);
  assert.equal(tls.tls.clientHello.sni, 'localhost');
  assert.equal(tls.tls.serverHello.version, 'TLS 1.3');
  assert.match(text, /HTTP +\| HTTPS/);
  assert.match(text, /password: n\*\*\* \(23 chars\) +\| +encrypted/);
  assert.ok(!text.includes(FAKE_LOGIN.password));

  const saved = analyzeCapture(await readFile(save));
  assert.deepEqual(saved.summary, result.summary);
  await assert.rejects(runDemo({ save }), { code: 'EEXIST' });
});

test('the temporary directory holding the key is always removed', async () => {
  const { key, cert } = await makeCertificate({ root: directory });
  assert.match(String(cert), /BEGIN CERTIFICATE/);
  assert.ok(key.length > 0);
  await assert.rejects(makeCertificate({ root: directory, openssl: 'false' }), /openssl could not make/);
  await assert.rejects(makeCertificate({ root: directory, openssl: 'no-such-openssl' }), /openssl program .* not found/);
  assert.deepEqual((await readdir(directory)).filter((name) => name.startsWith('wirelens-')), []);
});

test('long recordings are split into segments that reassemble', () => {
  const data = Buffer.from(`GET / HTTP/1.1\r\nX-Big: ${'a'.repeat(5_000)}\r\n\r\n`);
  const packets = toPackets({ events: [{ from: 'client', data, time: 5 }], ports: { client: 5_000, server: 80 } });
  assert.equal(packets.length, 3 + 4 + 3);
  assert.ok(packets.every((p) => p.data.length <= 1_440));
});
