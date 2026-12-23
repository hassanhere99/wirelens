import assert from 'node:assert/strict';
import { test } from 'node:test';

import { looksLikeTls, parseTls } from '../src/tls.js';
import { alpn, clientHello, extension, record, serverHello, sni, u16 } from './support/tls.js';

const hello = clientHello(sni('example.test'), alpn('h2', 'http/1.1'));
const answer = serverHello(0x1302, extension(0x002b, u16(0x0304)));

test('reads SNI, ALPN, version and cipher suite', () => {
  assert.deepEqual(parseTls(record(hello), record(answer)), {
    clientHello: { sni: 'example.test', alpn: ['h2', 'http/1.1'], ech: false },
    serverHello: { version: 'TLS 1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384' },
  });
});

test('without supported_versions the legacy version counts; unknown values show as hex', () => {
  const old = parseTls(Buffer.alloc(0), record(serverHello(0xabcd)));
  assert.deepEqual(old.serverHello, { version: 'TLS 1.2', cipherSuite: '0xabcd' });
  const odd = parseTls(Buffer.alloc(0), record(serverHello(1, extension(0x002b, u16(0x7f1c)))));
  assert.equal(odd.serverHello.version, '0x7f1c');
});

test('joins a ClientHello split across records and notes ECH', () => {
  const split = Buffer.concat([record(hello.subarray(0, 3)), record(hello.subarray(3, 60)), record(hello.subarray(60))]);
  assert.equal(parseTls(split, Buffer.alloc(0)).clientHello.sni, 'example.test');
  const hidden = clientHello(sni('cover.test'), extension(0xfe0d, Buffer.alloc(8)));
  assert.equal(parseTls(record(hidden), Buffer.alloc(0)).clientHello.ech, true);
});

test('does not read past a ChangeCipherSpec', () => {
  const bytes = Buffer.concat([record(Buffer.from([1]), 20), record(hello)]);
  assert.equal(parseTls(bytes, bytes).clientHello, null);
});

test('every truncation is handled, and a half name is never reported', () => {
  const client = record(hello);
  const server = record(answer);
  for (let length = 0; length <= client.length; length += 1) {
    const found = parseTls(client.subarray(0, length), server.subarray(0, length));
    const name = found.clientHello?.sni ?? null;
    assert.ok(name === null || name === 'example.test', `length ${length}`);
  }
});

test('skips other handshake messages and survives lying lengths', () => {
  const other = Buffer.from([4, 0, 0, 1, 0]);
  assert.equal(parseTls(record(Buffer.concat([other, hello])), Buffer.alloc(0)).clientHello.sni, 'example.test');
  const lying = Buffer.from([1, 0xff, 0xff, 0xff, 3, 3]);
  assert.deepEqual(parseTls(record(lying), record(lying)).clientHello, { sni: null, alpn: [], ech: false });
  const notHost = clientHello(extension(0, u16(3), Buffer.from([9, 0, 0])));
  assert.equal(parseTls(record(notHost), Buffer.alloc(0)).clientHello.sni, null);
});

test('recognises record headers', () => {
  assert.equal(looksLikeTls(record(hello)), true);
  assert.equal(looksLikeTls(Buffer.from([23, 3, 3])), true);
  for (const bytes of [[22, 3], [71, 69, 84], [22, 2, 0], [22, 3, 9], [22, 3, 3, 0, 0], [22, 3, 3, 0xff, 0]]) {
    assert.equal(looksLikeTls(Buffer.from(bytes)), false, String(bytes));
  }
});
