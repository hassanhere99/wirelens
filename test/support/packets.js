/** Hand-built frames, so the decoder is not tested against its own encoder. */

const u16 = (value) => {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16BE(value);
  return bytes;
};

export const tcp = ({
  sport = 40_000,
  dport = 80,
  seq = 0,
  flags = 0x18,
  payload = '',
  options = 0,
} = {}) => {
  const header = Buffer.alloc(20 + options);
  header.writeUInt16BE(sport, 0);
  header.writeUInt16BE(dport, 2);
  header.writeUInt32BE(seq >>> 0, 4);
  header[12] = ((20 + options) / 4) << 4;
  header[13] = flags;
  return Buffer.concat([header, Buffer.from(payload)]);
};

export const ipv4 = (segment, { src = 1, dst = 2, protocol = 6, fragment = 0, total } = {}) => {
  const header = Buffer.alloc(20);
  header[0] = 0x45;
  header.writeUInt16BE(total ?? 20 + segment.length, 2);
  header.writeUInt16BE(fragment, 6);
  header[9] = protocol;
  header.set([10, 0, 0, src], 12);
  header.set([10, 0, 0, dst], 16);
  return Buffer.concat([header, segment]);
};

export const ipv6 = (segment, { next = 6, extensions = Buffer.alloc(0) } = {}) => {
  const header = Buffer.alloc(40);
  header[0] = 0x60;
  header.writeUInt16BE(extensions.length + segment.length, 4);
  header[6] = next;
  header[23] = 1;
  header[39] = 2;
  return Buffer.concat([header, extensions, segment]);
};

export const ethernet = (packet, { type = 0x0800, vlans = [] } = {}) => {
  const frame = Buffer.concat([
    Buffer.alloc(12),
    ...vlans.map((tag) => Buffer.concat([u16(tag), u16(7)])),
    u16(type),
    packet,
  ]);
  // Ethernet pads short frames to 60 bytes.
  return Buffer.concat([frame, Buffer.alloc(Math.max(0, 60 - frame.length), 0x5a)]);
};

/** A decoded segment, as `buildStreams` receives it. */
export const segment = ({
  from = 'client',
  seq = 0,
  syn = false,
  ack = !syn,
  rst = false,
  payload = '',
  cut = false,
  time = 0,
  port = 50_000,
} = {}) => {
  const client = { address: '10.0.0.1', port };
  const server = { address: '10.0.0.2', port: 80 };
  return {
    source: from === 'client' ? client : server,
    destination: from === 'client' ? server : client,
    sequence: seq >>> 0,
    syn,
    ack,
    rst,
    payload: Buffer.from(payload),
    cut,
    time,
  };
};
