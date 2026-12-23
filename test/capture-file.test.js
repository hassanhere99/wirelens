import assert from 'node:assert/strict';
import { test } from 'node:test';

import { readCapture, writeCapture } from '../src/capture-file.js';
import {
  block,
  enhancedPacket,
  interfaceBlock,
  pcap,
  pcapng,
  sectionHeader,
  simplePacket,
} from './support/captures.js';

const frames = [Buffer.from('first packet'), Buffer.from('second')];
const data = (capture) => capture.packets.map((packet) => packet.data.toString());
const BAD = { code: 'BAD_CAPTURE' };

for (const endian of ['LE', 'BE']) {
  for (const nanos of [false, true]) {
    test(`reads ${endian} pcap, ${nanos ? 'nano' : 'micro'}second timestamps`, () => {
      const capture = readCapture(pcap(frames, { endian, nanos, linkType: 1 }));
      assert.deepEqual(data(capture), ['first packet', 'second']);
      assert.equal(capture.packets[0].linkType, 1);
      assert.equal(capture.packets[0].time, 100_005);
      assert.equal(capture.truncated, false);
    });
  }

  test(`reads ${endian} pcapng`, () => {
    const capture = readCapture(pcapng(frames, { endian, linkType: 1 }));
    assert.deepEqual(data(capture), ['first packet', 'second']);
    assert.equal(capture.packets[1].linkType, 1);
    assert.equal(capture.packets[1].time, 2_000);
    assert.equal(capture.truncated, false);
  });
}

test('honours the pcapng timestamp resolution, decimal and binary', () => {
  const time = (tsresol, units) =>
    readCapture(
      Buffer.concat([
        sectionHeader('LE'),
        interfaceBlock('LE', { tsresol }),
        enhancedPacket('LE', frames[0], { units }),
      ]),
    ).packets[0].time;
  assert.equal(time(3, 1_500), 1_500);
  assert.equal(time(0x80 | 10, 2_048), 2_000);
});

test('reads simple packet blocks and respects the snap length', () => {
  const file = Buffer.concat([
    sectionHeader('BE'),
    interfaceBlock('BE', { snapLength: 5 }),
    simplePacket('BE', frames[0]),
    block('BE', 0x99, Buffer.alloc(4)),
  ]);
  const capture = readCapture(file);
  assert.deepEqual(data(capture), ['first']);
  assert.equal(capture.packets[0].time, null);
});

test('keeps whole records from a file that was cut off', () => {
  for (const build of [pcap, pcapng]) {
    const whole = build(frames);
    const capture = readCapture(whole.subarray(0, whole.length - 3));
    assert.deepEqual(data(capture), ['first packet']);
    assert.equal(capture.truncated, true);
  }
});

test('a huge declared length is truncation, not an allocation', () => {
  const file = pcap(frames);
  file.writeUInt32LE(0xffffffff, 24 + 8);
  assert.deepEqual(readCapture(file), { packets: [], truncated: true });
});

test('rejects things that are not captures', () => {
  assert.throws(() => readCapture(Buffer.alloc(0)), BAD);
  assert.throws(() => readCapture(Buffer.from('hello, this is a text file')), BAD);
  assert.throws(() => readCapture(pcap([]).subarray(0, 20)), BAD);
});

test('damage before any packet is an error, after one it is a partial result', () => {
  const badLength = Buffer.alloc(12);
  const badOrder = sectionHeader('LE');
  badOrder.writeUInt32LE(7, 8);
  const orphan = enhancedPacket('LE', frames[0], { id: 9 });
  const start = [sectionHeader('LE'), interfaceBlock('LE')];

  for (const damage of [badLength, badOrder, orphan]) {
    assert.throws(() => readCapture(Buffer.concat([...start, damage])), BAD);
    const partial = readCapture(
      Buffer.concat([...start, enhancedPacket('LE', frames[1]), damage]),
    );
    assert.deepEqual(data(partial), ['second']);
    assert.equal(partial.truncated, true);
  }
  assert.throws(() => readCapture(Buffer.concat([sectionHeader('LE'), simplePacket('LE', frames[0])])), BAD);
});

test('stops at the packet limit and says so', () => {
  for (const build of [pcap, pcapng]) {
    const capture = readCapture(build(frames), { limit: 1 });
    assert.equal(capture.packets.length, 1);
    assert.equal(capture.truncated, true);
  }
});

test('what it writes, it reads back', () => {
  const written = writeCapture([
    { data: frames[0], time: 1_700_000_000_123.5 },
    { data: frames[1], time: 1_700_000_001_000 },
  ]);
  const capture = readCapture(written);
  assert.deepEqual(data(capture), ['first packet', 'second']);
  assert.equal(capture.packets[0].linkType, 101);
  assert.equal(capture.packets[0].time, 1_700_000_000_123.5);
});
