/** Reads and writes capture files: classic pcap, and pcapng (Wireshark's default). */

/** More records than this are ignored, so a file of tiny packets cannot exhaust memory. */
export const MAX_PACKETS = 1_000_000;

const bad = (message) => Object.assign(new Error(message), { code: 'BAD_CAPTURE' });

// First four bytes of a classic pcap file: byte order and timestamp fractions per millisecond.
const PCAP_MAGIC = new Map([
  ['a1b2c3d4', { endian: 'BE', perMs: 1_000 }],
  ['d4c3b2a1', { endian: 'LE', perMs: 1_000 }],
  ['a1b23c4d', { endian: 'BE', perMs: 1_000_000 }],
  ['4d3cb2a1', { endian: 'LE', perMs: 1_000_000 }],
]);

const reader = (bytes, endian) => ({
  u16: (offset) => (endian === 'LE' ? bytes.readUInt16LE(offset) : bytes.readUInt16BE(offset)),
  u32: (offset) => (endian === 'LE' ? bytes.readUInt32LE(offset) : bytes.readUInt32BE(offset)),
});

const readPcap = (bytes, { endian, perMs }, limit) => {
  if (bytes.length < 24) throw bad('The capture file is cut short');
  const { u32 } = reader(bytes, endian);
  const linkType = u32(20) & 0x0fffffff;
  const packets = [];
  let offset = 24;
  while (offset + 16 <= bytes.length && packets.length < limit) {
    const length = u32(offset + 8);
    const end = offset + 16 + length;
    if (end > bytes.length) return { packets, truncated: true };
    const time = u32(offset) * 1_000 + u32(offset + 4) / perMs;
    packets.push({ linkType, data: bytes.subarray(offset + 16, end), time });
    offset = end;
  }
  return { packets, truncated: offset !== bytes.length };
};

/** Timestamp units per second, from the if_tsresol option of an interface block. */
const resolution = (bytes, u16, start, end) => {
  let offset = start;
  while (offset + 4 <= end) {
    const code = u16(offset);
    const length = u16(offset + 2);
    if (code === 0) break;
    if (code === 9 && length === 1 && offset + 5 <= end) {
      const value = bytes[offset + 4];
      return value & 0x80 ? 2 ** (value & 0x7f) : 10 ** value;
    }
    offset += 4 + Math.ceil(length / 4) * 4;
  }
  return 1_000_000;
};

const readPcapng = (bytes, limit) => {
  const packets = [];
  let endian = 'LE';
  let interfaces = [];
  let offset = 0;
  // Damage after good packets keeps what was read; damage before any is an error.
  const damaged = (message) => {
    if (packets.length === 0) throw bad(message);
    return { packets, truncated: true };
  };

  while (offset + 12 <= bytes.length && packets.length < limit) {
    if (bytes.readUInt32BE(offset) === 0x0a0d0d0a) {
      const order = bytes.readUInt32BE(offset + 8);
      if (order !== 0x1a2b3c4d && order !== 0x4d3c2b1a) return damaged('Bad pcapng byte order');
      endian = order === 0x1a2b3c4d ? 'BE' : 'LE';
      interfaces = [];
    }
    const { u16, u32 } = reader(bytes, endian);
    const type = u32(offset);
    const length = u32(offset + 4);
    if (length < 12 || length % 4 !== 0) return damaged('Bad pcapng block length');
    const end = offset + length;
    if (end > bytes.length) return { packets, truncated: true };

    if (type === 1 && length >= 20) {
      interfaces.push({
        linkType: u16(offset + 8),
        snapLength: u32(offset + 12),
        perSecond: resolution(bytes, u16, offset + 16, end - 4),
      });
    } else if (type === 6 && length >= 32) {
      const source = interfaces[u32(offset + 8)];
      const start = offset + 28;
      const captured = u32(offset + 20);
      if (!source || start + captured > end - 4) return damaged('Bad pcapng packet block');
      const units = u32(offset + 12) * 2 ** 32 + u32(offset + 16);
      const time = (units / source.perSecond) * 1_000;
      packets.push({
        linkType: source.linkType,
        data: bytes.subarray(start, start + captured),
        time: Number.isFinite(time) ? time : null,
      });
    } else if (type === 3 && length >= 16) {
      const source = interfaces[0];
      if (!source) return damaged('Bad pcapng packet block');
      const snap = source.snapLength || Infinity;
      const captured = Math.min(u32(offset + 8), snap, length - 16);
      packets.push({
        linkType: source.linkType,
        data: bytes.subarray(offset + 12, offset + 12 + captured),
        time: null,
      });
    }
    offset = end;
  }
  return { packets, truncated: offset !== bytes.length };
};

/**
 * Returns `{ packets: [{ linkType, data, time }], truncated }`. `time` is in
 * milliseconds, or null when the file does not say.
 */
export const readCapture = (bytes, { limit = MAX_PACKETS } = {}) => {
  if (bytes.length < 12) throw bad('That is not a pcap or pcapng file');
  const magic = bytes.toString('hex', 0, 4);
  if (magic === '0a0d0d0a') return readPcapng(bytes, limit);
  if (PCAP_MAGIC.has(magic)) return readPcap(bytes, PCAP_MAGIC.get(magic), limit);
  throw bad('That is not a pcap or pcapng file');
};

/** Writes `{ data, time }` raw-IP packets as classic pcap, readable by other tools. */
export const writeCapture = (packets) => {
  const header = Buffer.alloc(24);
  header.writeUInt32LE(0xa1b2c3d4, 0);
  header.writeUInt16LE(2, 4);
  header.writeUInt16LE(4, 6);
  header.writeUInt32LE(262_144, 16);
  header.writeUInt32LE(101, 20);
  const records = packets.flatMap(({ data, time }) => {
    const micros = Math.round(time * 1_000);
    const record = Buffer.alloc(16);
    record.writeUInt32LE(Math.floor(micros / 1_000_000), 0);
    record.writeUInt32LE(micros % 1_000_000, 4);
    record.writeUInt32LE(data.length, 8);
    record.writeUInt32LE(data.length, 12);
    return [record, data];
  });
  return Buffer.concat([header, ...records]);
};
