import assert from 'node:assert/strict';
import { test } from 'node:test';

import { analyzeCapture } from '../src/analyze.js';
import { formatJson, formatReport } from '../src/report.js';
import { pcap, pcapng } from './support/captures.js';
import { conversation, httpMessages, tlsMessages } from './support/traffic.js';

const SEED = 20_261_223;
const ROUNDS = 1_500;

/** A small seeded generator (mulberry32), so failures can be repeated. */
const generator = (seed) => (limit) => {
  seed = (seed + 0x6d2b79f5) | 0;
  let value = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
  return ((value ^ (value >>> 14)) >>> 0) % limit;
};

const frames = [
  ...conversation(httpMessages),
  ...conversation(tlsMessages, { sport: 40_001, dport: 443 }),
];
const originals = [
  pcap(frames),
  pcap(frames, { endian: 'BE', nanos: true }),
  pcapng(frames),
  pcapng(frames, { endian: 'BE', tsresol: 9 }),
];

const check = (bytes, label) => {
  let result;
  try {
    result = analyzeCapture(bytes);
  } catch (error) {
    assert.equal(error.code, 'BAD_CAPTURE', `${label}: ${error.stack}`);
    return;
  }
  const report = formatReport(result);
  assert.doesNotMatch(report, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/, label);
  JSON.parse(formatJson(result));
};

test('truncated and corrupted captures never crash', { timeout: 120_000 }, () => {
  const random = generator(SEED);
  for (let round = 0; round < ROUNDS; round += 1) {
    const original = originals[random(originals.length)];
    const bytes = Buffer.from(original.subarray(0, random(3) === 0 ? random(original.length + 1) : original.length));
    for (let flips = random(12); flips > 0 && bytes.length > 0; flips -= 1) {
      // Every third change writes 0xff, which makes lengths enormous.
      bytes[random(bytes.length)] = random(3) === 0 ? 0xff : random(256);
    }
    check(bytes, `seed ${SEED}, round ${round}`);
  }
});

test('every truncation point is handled', { timeout: 120_000 }, () => {
  for (const original of originals) {
    for (let length = 0; length <= original.length; length += 1) {
      check(original.subarray(0, length), `length ${length}`);
    }
  }
});

test('random bytes after a real header never crash', { timeout: 120_000 }, () => {
  const random = generator(SEED + 1);
  for (let round = 0; round < 500; round += 1) {
    const noise = Buffer.from(Array.from({ length: random(600) }, () => random(256)));
    const original = originals[random(originals.length)];
    check(Buffer.concat([original.subarray(0, 24 + random(60)), noise]), `round ${round}`);
  }
});
