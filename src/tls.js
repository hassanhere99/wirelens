/**
 * Recognises TLS and reads the two messages sent before encryption starts.
 * Nothing is decrypted. Every read is bounds-checked: lengths come from the wire.
 */

const HANDSHAKE = 22;
const MAX_RECORD = 16_384 + 2_048;
const MAX_HANDSHAKE_BYTES = 131_072;

const VERSIONS = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3',
};

const CIPHER_SUITES = {
  0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA',
  0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256',
  0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384',
  0x1301: 'TLS_AES_128_GCM_SHA256',
  0x1302: 'TLS_AES_256_GCM_SHA384',
  0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
  0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
};

const hex = (value) => `0x${value.toString(16).padStart(4, '0')}`;

/** Whether the bytes begin with a plausible TLS record header. */
export const looksLikeTls = (bytes) =>
  bytes.length >= 3 &&
  bytes[0] >= 20 &&
  bytes[0] <= 23 &&
  bytes[1] === 3 &&
  bytes[2] <= 4 &&
  (bytes.length < 5 || (bytes.readUInt16BE(3) > 0 && bytes.readUInt16BE(3) <= MAX_RECORD));

/** The handshake bytes sent in the clear, joined across records. */
const clearHandshake = (bytes) => {
  const fragments = [];
  let size = 0;
  let offset = 0;
  while (size < MAX_HANDSHAKE_BYTES) {
    const record = bytes.subarray(offset);
    if (record.length < 5 || !looksLikeTls(record) || record[0] !== HANDSHAKE) break;
    const length = record.readUInt16BE(3);
    const fragment = record.subarray(5, 5 + length);
    fragments.push(fragment);
    size += fragment.length;
    offset += 5 + length;
  }
  return Buffer.concat(fragments);
};

/** The first handshake message of a type, cut short if the data is. */
const findMessage = (handshake, type) => {
  let offset = 0;
  while (offset + 4 <= handshake.length) {
    const end = offset + 4 + handshake.readUIntBE(offset + 1, 3);
    if (handshake[offset] === type) return handshake.subarray(offset + 4, end);
    offset = end;
  }
  return null;
};

/** Reads forward through a message; each method returns null past the end. */
const cursor = (bytes) => {
  let offset = 0;
  const take = (length) => {
    if (offset + length > bytes.length) return null;
    offset += length;
    return bytes.subarray(offset - length, offset);
  };
  const number = (size) => take(size)?.readUIntBE(0, size) ?? null;
  return {
    take,
    number,
    /** A length-prefixed field, which may be cut short by the end of the data. */
    vector: (size) => {
      const length = number(size);
      return length === null ? null : take(Math.min(length, bytes.length - offset));
    },
  };
};

const extensions = (reader) => {
  const found = new Map();
  const block = reader.vector(2);
  if (!block) return found;
  const each = cursor(block);
  for (;;) {
    const type = each.number(2);
    const data = type === null ? null : each.vector(2);
    if (!data) return found;
    if (!found.has(type)) found.set(type, data);
  }
};

const serverName = (data) => {
  const list = cursor(data ?? Buffer.alloc(0));
  list.number(2);
  if (list.number(1) !== 0) return null;
  const length = list.number(2);
  // A name cut in half would be a different name, so it must be whole.
  return length === null ? null : (list.take(length)?.toString('latin1') ?? null);
};

const protocolNames = (data) => {
  const list = cursor(data ?? Buffer.alloc(0));
  const names = [];
  list.number(2);
  for (;;) {
    const length = list.number(1);
    const name = length === null ? null : list.take(length);
    if (!name) return names;
    names.push(name.toString('latin1'));
  }
};

const clientHello = (body) => {
  const reader = cursor(body);
  reader.take(34); // version and random
  reader.vector(1); // session id
  reader.vector(2); // cipher suites
  reader.vector(1); // compression methods
  const found = extensions(reader);
  return {
    sni: serverName(found.get(0)),
    alpn: protocolNames(found.get(16)),
    // Encrypted Client Hello: the name above is then only a public cover name.
    ech: found.has(0xfe0d),
  };
};

const serverHello = (body) => {
  const reader = cursor(body);
  const legacy = reader.number(2);
  reader.take(32);
  reader.vector(1);
  const cipher = reader.number(2);
  reader.number(1);
  const selected = extensions(reader).get(0x002b);
  // TLS 1.3 hides its real version in an extension.
  const version = selected?.length >= 2 ? selected.readUInt16BE(0) : legacy;
  return {
    version: version === null ? null : (VERSIONS[version] ?? hex(version)),
    cipherSuite: cipher === null ? null : (CIPHER_SUITES[cipher] ?? hex(cipher)),
  };
};

/** `clientBytes` and `serverBytes` must start at the beginning of each direction. */
export const parseTls = (clientBytes, serverBytes) => {
  const hello = findMessage(clearHandshake(clientBytes), 1);
  const answer = findMessage(clearHandshake(serverBytes), 2);
  return {
    clientHello: hello ? clientHello(hello) : null,
    serverHello: answer ? serverHello(answer) : null,
  };
};
