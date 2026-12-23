import assert from 'node:assert/strict';
import { test } from 'node:test';

import { analyzeCapture } from '../src/analyze.js';
import { formatJson, formatReport } from '../src/report.js';
import { pcap, pcapng } from './support/captures.js';
import { ipv4, tcp } from './support/packets.js';
import { conversation, httpMessages, SECRETS, tlsMessages } from './support/traffic.js';

const analyze = (frames) => analyzeCapture(pcap(frames));
const only = (frames) => {
  const { streams } = analyze(frames);
  assert.equal(streams.length, 1);
  return streams[0];
};

test('reports HTTP, TLS and unknown streams from one capture', () => {
  const result = analyzeCapture(
    pcapng([
      ...conversation(httpMessages, { dport: 9999 }),
      ...conversation(tlsMessages, { sport: 40_001, dport: 80 }),
      ...conversation([['server', 'SSH-2.0-x\r\n']], { sport: 40_002, dport: 22 }),
    ]),
  );
  assert.deepEqual(result.streams.map((s) => s.protocol), ['HTTP', 'TLS', 'unknown']);
  assert.deepEqual(result.summary, { streams: 3, http: 1, tls: 1, unknown: 1, cleartextHttp: 1, findings: 4 });

  const [http, tls] = result.streams;
  assert.equal(http.http.requests[0].target, '/login?api_key=q*** (14 chars)');
  assert.equal(http.http.responses[0].status, 200);
  assert.deepEqual(http.findings.map((f) => f.type).sort(), ['bearer-token', 'body-field', 'cookie', 'query-secret']);
  assert.equal(tls.tls.clientHello.sni, 'secure.test');
  assert.equal(tls.tls.serverHello.version, 'TLS 1.3');
  assert.ok(tls.visible.some((line) => line.includes('secure.test')));
});

test('no secret appears anywhere in either output', () => {
  const result = analyze(conversation(httpMessages));
  for (const output of [formatReport(result), formatJson(result), JSON.stringify(result)]) {
    for (const secret of SECRETS) assert.ok(!output.includes(secret), secret);
    assert.match(output, /h\*\*\* \(16 chars\)/);
  }
});

test('a lost segment does not splice the two sides of the hole together', () => {
  const frames = conversation([
    ['client', 'GET /a HTTP/1.1\r\nHost: '],
    ['client', 'LOST'],
    ['client', 'SHOULD-NOT-BE-SHOWN\r\n\r\nGET /b HTTP/1.1\r\n\r\n'],
  ]);
  frames.splice(3, 1);
  const stream = only(frames);
  assert.equal(stream.missingBytes, 4);
  assert.equal(stream.incomplete, true);
  assert.deepEqual(stream.http.requests.map((r) => r.target), ['/a', '/b']);
  assert.ok(!formatJson(stream).includes('SHOULD-NOT'));
});

test('works out directions for streams joined halfway', () => {
  // The server port is the higher one, so the first guess is wrong.
  const options = { sport: 80, dport: 9000, handshake: false };
  for (const messages of [httpMessages, [httpMessages[1], httpMessages[0]], [httpMessages[1]]]) {
    assert.equal(only(conversation(messages, options)).server, '10.0.0.2:9000');
  }
  assert.equal(only(conversation(tlsMessages.slice(0, 2), options)).server, '10.0.0.2:9000');
});

test('says so when the ClientHello is missing or a name is a cover name', () => {
  const late = only(conversation([['client', tlsMessages[2][1]]], { handshake: false }));
  assert.equal(late.protocol, 'TLS');
  assert.match(late.notes.join(), /ClientHello is not in the capture/);
  assert.match(formatReport(analyze(conversation([tlsMessages[2]]))), /server name \(SNI\): not seen/);
});

test('counts unencrypted HTTP/2 as cleartext without parsing it', () => {
  const result = analyze(conversation([['client', 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n']]));
  assert.equal(result.summary.cleartextHttp, 1);
  assert.equal(result.streams[0].protocol, 'unknown');
});

test('notes compressed bodies, skipped bytes, tunnels and long streams', () => {
  const stream = only(
    conversation([
      ['client', `junk ${'GET / HTTP/1.1\r\n\r\n'.repeat(101)}`],
      ['server', 'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nzz'],
      ['server', 'HTTP/1.1 101 Switching Protocols\r\n\r\n'],
    ]),
  );
  assert.equal(stream.http.requests.length, 100);
  assert.equal(stream.http.requestCount, 101);
  const notes = stream.notes.join('\n');
  assert.match(notes, /5 bytes did not belong/);
  assert.match(notes, /1 compressed bodies/);
  assert.match(notes, /switched protocols/);
  assert.match(formatReport({ ...analyze([]), streams: [stream] }), /101 requests and 2 responses in all/);
});

test('shows CONNECT targets as they are', () => {
  const stream = only(conversation([['client', 'CONNECT host-1234567890.test:443 HTTP/1.1\r\n\r\n']]));
  assert.equal(stream.http.requests[0].target, 'host-1234567890.test:443');
});

test('warns about damage and unsupported link types', () => {
  const report = formatReport(analyzeCapture(pcap([Buffer.alloc(40)], { linkType: 147 }).subarray(0)));
  assert.match(report, /unsupported link type 147/);
  const cut = pcap(conversation(httpMessages));
  assert.match(formatReport(analyzeCapture(cut.subarray(0, cut.length - 5))), /partial result/);
});

test('says how many streams were over the limit', () => {
  const frames = Array.from({ length: 20_002 }, (_, n) =>
    ipv4(tcp({ sport: 1_000 + n, payload: 'x' })),
  );
  const result = analyze(frames);
  assert.equal(result.omittedStreams, 2);
  assert.match(formatReport(result), /2 streams over the limit were not analysed/);
});

test('control characters from a capture never reach the output', () => {
  const evil = '\u001b[2J\u009b31m\u0007';
  const result = analyze([
    ...conversation([
      ['client', Buffer.from(`GET /${evil} HTTP/1.1\r\nHost: ${evil}\r\n\r\n`, 'latin1')],
      ['server', Buffer.from(`HTTP/1.1 200 ${evil}\r\n\r\n`, 'latin1')],
    ]),
    ipv4(tcp({ payload: '' })),
  ]);
  for (const output of [formatReport(result), formatJson(result)]) {
    assert.doesNotMatch(output, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
    assert.match(output, /\\u001b|\\u009b/);
  }
  // Escaping changes only how characters are written, not their value.
  assert.deepEqual(JSON.parse(formatJson(result)), JSON.parse(JSON.stringify(result)));
});
