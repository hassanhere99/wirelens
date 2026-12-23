/** Builds capture files byte by byte, independently of the code under test. */

const number = (endian, size, value) => {
  const buffer = Buffer.alloc(size);
  buffer[`writeUInt${size * 8}${endian}`](value >>> 0, 0);
  return buffer;
};

export const pcap = (frames, { linkType = 101, endian = 'LE', nanos = false } = {}) => {
  const u16 = (value) => number(endian, 2, value);
  const u32 = (value) => number(endian, 4, value);
  return Buffer.concat([
    u32(nanos ? 0xa1b23c4d : 0xa1b2c3d4),
    u16(2),
    u16(4),
    u32(0),
    u32(0),
    u32(262_144),
    u32(linkType),
    ...frames.flatMap((frame, index) => [
      u32(100 + index),
      u32(nanos ? 5_000_000 : 5_000),
      u32(frame.length),
      u32(frame.length),
      frame,
    ]),
  ]);
};

const pad = (bytes) => Buffer.concat([bytes, Buffer.alloc((4 - (bytes.length % 4)) % 4)]);

export const block = (endian, type, body) => {
  const length = number(endian, 4, body.length + 12);
  return Buffer.concat([number(endian, 4, type), length, body, length]);
};

export const sectionHeader = (endian) =>
  block(
    endian,
    0x0a0d0d0a,
    Buffer.concat([
      number(endian, 4, 0x1a2b3c4d),
      number(endian, 2, 1),
      number(endian, 2, 0),
      Buffer.alloc(8, 0xff),
    ]),
  );

export const interfaceBlock = (endian, { linkType = 101, snapLength = 0, tsresol } = {}) =>
  block(
    endian,
    1,
    Buffer.concat([
      number(endian, 2, linkType),
      number(endian, 2, 0),
      number(endian, 4, snapLength),
      ...(tsresol === undefined
        ? []
        : [number(endian, 2, 9), number(endian, 2, 1), pad(Buffer.from([tsresol])), Buffer.alloc(4)]),
    ]),
  );

export const enhancedPacket = (endian, frame, { id = 0, units = 2_000_000 } = {}) =>
  block(
    endian,
    6,
    Buffer.concat([
      ...[id, Math.floor(units / 2 ** 32), units % 2 ** 32, frame.length, frame.length].map(
        (value) => number(endian, 4, value),
      ),
      pad(frame),
    ]),
  );

export const simplePacket = (endian, frame) =>
  block(endian, 3, Buffer.concat([number(endian, 4, frame.length), pad(frame)]));

export const pcapng = (frames, { endian = 'LE', ...options } = {}) =>
  Buffer.concat([
    sectionHeader(endian),
    interfaceBlock(endian, options),
    ...frames.map((frame) => enhancedPacket(endian, frame)),
  ]);
