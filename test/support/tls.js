/** Builds handshake messages field by field, as RFC 8446 lays them out. */

export const u16 = (value) => Buffer.from([value >> 8, value & 0xff]);
export const vector = (size, ...parts) => {
  const body = Buffer.concat(parts);
  const length = Buffer.alloc(size);
  length.writeUIntBE(body.length, 0, size);
  return Buffer.concat([length, body]);
};
export const extension = (type, ...parts) => Buffer.concat([u16(type), vector(2, ...parts)]);

export const sni = (name) =>
  extension(0, vector(2, Buffer.from([0]), vector(2, Buffer.from(name))));
export const alpn = (...names) =>
  extension(16, vector(2, ...names.map((name) => vector(1, Buffer.from(name)))));

const message = (type, body) => Buffer.concat([Buffer.from([type]), vector(3, body)]);

export const clientHello = (...extensions) =>
  message(
    1,
    Buffer.concat([
      u16(0x0303),
      Buffer.alloc(32, 1),
      vector(1, Buffer.alloc(32, 2)),
      vector(2, u16(0x1301)),
      vector(1, Buffer.from([0])),
      vector(2, ...extensions),
    ]),
  );

export const serverHello = (cipher, ...extensions) =>
  message(
    2,
    Buffer.concat([
      u16(0x0303),
      Buffer.alloc(32, 3),
      vector(1),
      u16(cipher),
      Buffer.from([0]),
      vector(2, ...extensions),
    ]),
  );

export const record = (payload, type = 22) =>
  Buffer.concat([Buffer.from([type, 3, 3]), vector(2, payload)]);
