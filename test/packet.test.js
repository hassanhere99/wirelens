import assert from 'node:assert/strict';
import { test } from 'node:test';

import { decodeTcp, isSupportedLink } from '../src/packet.js';
import { ethernet, ipv4, ipv6, tcp } from './support/packets.js';

const decode = (data, linkType = 1) => decodeTcp({ linkType, data });
const text = (decoded) => decoded.payload.toString();

test('decodes addresses, ports, sequence, flags and payload', () => {
  const found = decode(
    ethernet(ipv4(tcp({ sport: 1234, dport: 8080, seq: 0xfffffffe, flags: 0x12, payload: 'hi' }))),
  );
  assert.deepEqual(found.source, { address: '10.0.0.1', port: 1234 });
  assert.deepEqual(found.destination, { address: '10.0.0.2', port: 8080 });
  assert.equal(found.sequence, 0xfffffffe);
  assert.deepEqual([found.syn, found.ack, found.rst], [true, true, false]);
  assert.equal(text(found), 'hi');
});

test('Ethernet padding is not payload', () => {
  const frame = ethernet(ipv4(tcp({ payload: '' })));
  assert.equal(frame.length, 60);
  assert.equal(decode(frame).payload.length, 0);
  assert.equal(text(decode(ethernet(ipv6(tcp({ payload: 'x' })), { type: 0x86dd }))), 'x');
});

test('steps over one or two VLAN tags and TCP options', () => {
  for (const vlans of [[0x8100], [0x88a8, 0x8100]]) {
    const frame = ethernet(ipv4(tcp({ payload: 'tagged', options: 12 })), { vlans });
    assert.equal(text(decode(frame)), 'tagged');
  }
});

test('decodes IPv6, including extension headers', () => {
  const extensions = Buffer.from([6, 0, 0, 0, 0, 0, 0, 0]);
  const found = decode(ipv6(tcp({ payload: 'six' }), { next: 0, extensions }), 101);
  assert.equal(found.source.address, '0:0:0:0:0:0:0:1');
  assert.equal(text(found), 'six');
});

test('finds IP in every supported link type', () => {
  const packet = ipv4(tcp({ payload: 'ok' }));
  const headers = { 0: 4, 101: 0, 108: 4, 113: 16, 228: 0, 276: 20 };
  for (const [linkType, size] of Object.entries(headers)) {
    const frame = Buffer.concat([Buffer.alloc(size), packet]);
    assert.equal(text(decode(frame, Number(linkType))), 'ok', `link type ${linkType}`);
  }
  assert.equal(text(decode(ipv6(tcp({ payload: 'ok' })), 229)), 'ok');
});

test('marks a packet the capture cut short', () => {
  const whole = ipv4(tcp({ payload: 'a long payload' }));
  assert.equal(decode(whole.subarray(0, whole.length - 4), 101).cut, true);
  assert.equal(decode(whole, 101).cut, false);
  const six = ipv6(tcp({ payload: 'a long payload' }));
  assert.equal(decode(six.subarray(0, six.length - 4), 101).cut, true);
});

test('a zero total length means the whole packet', () => {
  assert.equal(text(decode(ipv4(tcp({ payload: 'tso' }), { total: 0 }), 101)), 'tso');
});

test('returns null for anything that is not a whole TCP segment', () => {
  const badOffset = tcp();
  badOffset[12] = 0xf0;
  const cases = [
    Buffer.alloc(0),
    Buffer.alloc(13),
    ethernet(Buffer.alloc(28), { type: 0x0806 }),
    ethernet(ipv4(tcp(), { protocol: 17 })),
    ethernet(ipv4(tcp(), { fragment: 0x2000 })),
    ethernet(ipv4(tcp(), { fragment: 1 })),
    ethernet(ipv4(Buffer.alloc(8))),
    ethernet(ipv4(badOffset)),
    ethernet(ipv6(tcp(), { next: 17 }), { type: 0x86dd }),
    ethernet(ipv6(tcp(), { next: 44 }), { type: 0x86dd }),
    ethernet(Buffer.from([0x45, 0, 0])),
    ethernet(Buffer.from([0x60, 0, 0])),
    ethernet(Buffer.from([0x20, 0, 0])),
  ];
  for (const data of cases) assert.equal(decode(data), null);
  assert.equal(decode(ipv4(tcp()), 9999), null);
  assert.equal(isSupportedLink(9999), false);
});

test('never throws on random or cut frames', () => {
  const whole = ethernet(ipv6(tcp({ payload: 'abc' }), { next: 60, extensions: Buffer.from([6, 200, 0, 0, 0, 0, 0, 0]) }), { type: 0x86dd });
  for (const linkType of [0, 1, 101, 113, 276]) {
    for (let length = 0; length <= whole.length; length += 1) {
      assert.doesNotThrow(() => decode(whole.subarray(0, length), linkType));
    }
  }
});
