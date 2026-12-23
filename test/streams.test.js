import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildStreams, reassemble } from '../src/streams.js';
import { segment } from './support/packets.js';

const piece = (sequence, text) => ({ sequence: sequence >>> 0, payload: Buffer.from(text) });
const joined = ({ runs }) => runs.map(String);

test('orders segments and drops retransmissions', () => {
  const result = reassemble([piece(100, 'abc'), piece(106, 'ghi'), piece(103, 'def'), piece(100, 'abc')]);
  assert.deepEqual(joined(result), ['abcdefghi']);
  assert.equal(result.missing, 0);
});

test('where overlapping segments disagree, the first captured wins', () => {
  assert.deepEqual(joined(reassemble([piece(10, 'AAAA'), piece(12, 'bbbb')])), ['AAAAbb']);
  assert.deepEqual(joined(reassemble([piece(12, 'BBBB'), piece(10, 'aaaaaaaa')])), ['aaBBBBaa']);
  assert.deepEqual(joined(reassemble([piece(10, 'AA'), piece(10, 'bbbb')])), ['AAbb']);
});

test('matches a byte-by-byte model on random overlaps', () => {
  let seed = 7;
  const random = (limit) => (seed = (seed * 48_271) % 2_147_483_647) % limit;
  for (let round = 0; round < 300; round += 1) {
    const model = [];
    const pieces = Array.from({ length: 1 + random(8) }, (_, n) => {
      const at = random(30);
      const text = String.fromCharCode(97 + n).repeat(1 + random(8));
      for (let i = 0; i < text.length; i += 1) model[at + i] ??= text[i];
      return piece(at, text);
    });
    const first = Math.min(...pieces.map((p) => p.sequence));
    const expected = Array.from(model.slice(first), (c) => c ?? ' ').join('');
    const result = reassemble(pieces);
    assert.deepEqual(joined(result), expected.split(/ +/));
    assert.equal(result.missing, expected.split(' ').length - 1);
  }
});

test('a hole splits the stream and is counted', () => {
  const result = reassemble([piece(0, 'abc'), piece(10, 'xyz')]);
  assert.deepEqual(joined(result), ['abc', 'xyz']);
  assert.equal(result.missing, 7);
});

test('copes with sequence numbers wrapping around', () => {
  const result = reassemble([piece(2, 'ef'), piece(0xfffffffe, 'abcd')]);
  assert.deepEqual(joined(result), ['abcdef']);
});

test('counts a lost first segment when the start is known', () => {
  const result = reassemble([piece(105, 'late')], 100);
  assert.deepEqual(joined(result), ['late']);
  assert.equal(result.missing, 5);
  assert.deepEqual(joined(reassemble([piece(98, 'xxok')], 100)), ['ok']);
  assert.deepEqual(reassemble([]), { runs: [], missing: 0 });
});

const only = (segments) => {
  const { streams } = buildStreams(segments);
  assert.equal(streams.length, 1);
  return streams[0];
};

test('builds both directions of a connection', () => {
  const stream = only([
    segment({ syn: true, seq: 0xffffffff, time: 10 }),
    segment({ from: 'server', syn: true, ack: true, seq: 500 }),
    segment({ seq: 0, payload: 'question' }),
    segment({ from: 'server', seq: 501, payload: 'answer', time: 35 }),
  ]);
  assert.equal(stream.client, '10.0.0.1:50000');
  assert.equal(stream.server, '10.0.0.2:80');
  assert.deepEqual(joined(stream.sent), ['question']);
  assert.deepEqual(joined(stream.received), ['answer']);
  assert.equal(stream.sent.length, 8);
  assert.equal(stream.durationMs, 25);
  assert.equal(stream.incomplete, false);
});

test('reuse of a port starts a new stream', () => {
  const { streams } = buildStreams([
    segment({ syn: true, seq: 1 }),
    segment({ seq: 2, payload: 'one' }),
    segment({ syn: true, seq: 1 }),
    segment({ syn: true, seq: 9_000 }),
    segment({ seq: 9_001, payload: 'two' }),
  ]);
  assert.deepEqual(streams.map((s) => joined(s.sent)), [['one'], ['two']]);
});

test('reuse is noticed even when the first connection was joined halfway', () => {
  const { streams } = buildStreams([
    segment({ seq: 700, payload: 'old' }),
    segment({ syn: true, seq: 5_000_000 }),
    segment({ seq: 5_000_001, payload: 'new' }),
  ]);
  assert.deepEqual(streams.map((s) => joined(s.sent)), [['old'], ['new']]);
});

test('a SYN recorded after its data stays in the same stream', () => {
  const stream = only([segment({ seq: 101, payload: 'data' }), segment({ syn: true, seq: 100 })]);
  assert.deepEqual(joined(stream.sent), ['data']);
});

test('works out who is the server when joined halfway', () => {
  for (const segments of [
    [segment({ seq: 1, payload: 'q' })],
    [segment({ from: 'server', seq: 1, payload: 'a' })],
    [segment({ from: 'server', syn: true, ack: true }), segment({ seq: 1, payload: 'q' })],
  ]) {
    assert.equal(only(segments).server, '10.0.0.2:80');
  }
});

test('ignores reset payloads and empty connections, and reports damage', () => {
  assert.deepEqual(buildStreams([segment({ syn: true })]), { streams: [], omitted: 0 });
  assert.deepEqual(buildStreams([segment({ rst: true, payload: 'why' })]).streams, []);
  assert.equal(only([segment({ payload: 'x', cut: true })]).incomplete, true);
  const holed = only([segment({ seq: 0, payload: 'a' }), segment({ seq: 5, payload: 'b', time: null })]);
  assert.equal(holed.incomplete, true);
  assert.equal(holed.durationMs, null);
});

test('reports how many connections were over the limit', () => {
  const segments = [1, 2, 3].map((n) => segment({ port: 50_000 + n, payload: 'x' }));
  const { streams, omitted } = buildStreams(segments, { limit: 2 });
  assert.equal(streams.length, 2);
  assert.equal(omitted, 1);
});

test('many reversed segments are handled quickly', { timeout: 20_000 }, () => {
  const pieces = Array.from({ length: 100_000 }, (_, n) => piece((100_000 - n) * 2, 'abcd'));
  assert.equal(reassemble(pieces).runs[0].length, 200_002);
});
