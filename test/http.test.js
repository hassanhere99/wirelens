import assert from 'node:assert/strict';
import { test } from 'node:test';

import { header, MAX_MESSAGES, parseHttp } from '../src/http.js';

const parse = (text, kind = 'request', methods) => parseHttp([Buffer.from(text)], kind, methods);
const bodies = ({ messages }) => messages.map((m) => m.body.toString());

test('reads several requests on one connection', () => {
  const result = parse(
    'POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc\r\nGET /b HTTP/1.0\r\n\r\n',
  );
  assert.deepEqual(result.messages.map((m) => [m.method, m.target, m.version]), [
    ['POST', '/a', '1.1'],
    ['GET', '/b', '1.0'],
  ]);
  assert.deepEqual(bodies(result), ['abc', '']);
  assert.equal(header(result.messages[0].headers, 'host'), 'x');
  assert.ok(result.messages.every((m) => m.complete));
  assert.equal(result.skipped, 0);
});

test('reads chunked bodies with extensions and trailers', () => {
  const result = parse(
    'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\nHTTP/1.1 201 Made\r\nContent-Length: 0\r\n\r\n',
    'response',
  );
  assert.deepEqual(bodies(result), ['abc0123456789', '']);
  assert.deepEqual(result.messages.map((m) => [m.status, m.reason, m.complete]), [
    [200, 'OK', true],
    [201, 'Made', true],
  ]);
});

test('broken or cut chunked bodies are partial', () => {
  const start = 'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n';
  for (const [rest, body] of [
    ['zz\r\n', ''],
    ['ffffffffffff\r\nab', 'ab'],
    ['2\r\nab\r\n', 'ab'],
    ['2\r\nab\r\n0\r\n', 'ab'],
    ['2', ''],
  ]) {
    const [message] = parse(start + rest).messages;
    assert.equal(message.body.toString(), body, rest);
    assert.equal(message.complete, false, rest);
  }
});

test('HEAD, 1xx, 204 and 304 have no body', () => {
  const text = [
    'HTTP/1.1 100 Continue\r\n\r\n',
    'HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n',
    'HTTP/1.1 204 No Content\r\nContent-Length: 50\r\n\r\n',
    'HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n',
    'HTTP/1.1 200 OK\r\n\r\nrest of the stream',
  ].join('');
  const result = parse(text, 'response', ['HEAD', 'GET', 'GET', 'GET']);
  assert.deepEqual(result.messages.map((m) => m.status), [100, 200, 204, 304, 200]);
  assert.deepEqual(bodies(result), ['', '', '', '', 'rest of the stream']);
});

test('stops where the connection turns into a tunnel', () => {
  for (const [status, method] of [
    ['101 Switching Protocols', 'GET'],
    ['200 Established', 'CONNECT'],
  ]) {
    const result = parse(`HTTP/1.1 ${status}\r\n\r\nHTTP/1.1 200 no\r\n\r\n`, 'response', [method]);
    assert.equal(result.messages.length, 1);
    assert.equal(result.tunnelled, true);
  }
});

test('keeps what there is of an unfinished message', () => {
  const [cut] = parse('GET /x HTTP/1.1\r\nAuthorization: Bea').messages;
  assert.deepEqual(cut.headers, [['Authorization', 'Bea']]);
  assert.equal(cut.complete, false);
  const [line] = parse('GET /reset?token=abc').messages;
  assert.equal(line.target, '/reset?token=abc');
  assert.equal(line.complete, false);
  const [short] = parse('POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\nab').messages;
  assert.equal(short.body.toString(), 'ab');
  assert.equal(short.complete, false);
});

test('finds the next message when joined halfway or after a hole', () => {
  const result = parseHttp(
    [Buffer.from('tail of a body GET /a HTTP/1.1\r\n\r\njunk'), Buffer.from('ie: x\r\n\r\nPUT /b HTTP/1.1\r\n\r\n')],
    'request',
  );
  assert.deepEqual(result.messages.map((m) => m.target), ['/a', '/b']);
  assert.equal(result.skipped, 15 + 4 + 9);
  assert.equal(parse('..HTTP/1.1 404 Nope\r\n\r\n', 'response').messages[0].status, 404);
});

test('joins folded header lines and ignores lines without a colon', () => {
  const [message] = parse('GET / HTTP/1.1\nA: one\n  two\nnonsense\n\n').messages;
  assert.deepEqual(message.headers, [['A', 'one two']]);
  assert.equal(message.complete, true);
});

test('text that is not HTTP gives no messages', () => {
  for (const text of ['', '\r\n\r\n', 'SSH-2.0-OpenSSH\r\n', 'PRI * HTTP/2.0\r\n\r\n', 'GET ']) {
    assert.deepEqual(parse(text).messages, [], JSON.stringify(text));
  }
});

test('bounds the number of messages and stays fast on hostile input', { timeout: 20_000 }, () => {
  const flood = parse('GET / HTTP/1.1\r\n\r\n'.repeat(MAX_MESSAGES + 5));
  assert.equal(flood.messages.length, MAX_MESSAGES);
  assert.equal(parse('GET '.repeat(500_000)).messages.length, 0);
  assert.equal(parse('x'.repeat(3_000_000)).skipped, 3_000_000);
  assert.ok(parse('HTTP/1.1 '.repeat(200_000), 'response').messages.length <= 1);
  for (const nearMiss of ['HTTP/1.1 200\rx', 'HTTP/1.1 200 \r']) {
    const started = Date.now();
    parse(`z${nearMiss.repeat(150_000)}`, 'response');
    assert.ok(Date.now() - started < 2_000, `${Date.now() - started} ms`);
  }
});
