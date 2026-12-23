/** Unwraps one captured frame down to its TCP segment. */

const VLAN_TAGS = new Set([0x8100, 0x88a8]);
const EXTENSION_HEADERS = new Set([0, 43, 60]);

const ethernetPayload = (frame) => {
  let offset = 12;
  while (offset + 4 <= frame.length && VLAN_TAGS.has(frame.readUInt16BE(offset))) offset += 4;
  if (offset + 2 > frame.length) return null;
  const type = frame.readUInt16BE(offset);
  return type === 0x0800 || type === 0x86dd ? frame.subarray(offset + 2) : null;
};

/** Finds the IP packet inside each link type Wireshark commonly records. */
const LINK_LAYERS = {
  0: (frame) => frame.subarray(4), // BSD/macOS loopback
  1: ethernetPayload,
  101: (frame) => frame, // raw IP
  108: (frame) => frame.subarray(4), // OpenBSD loopback
  113: (frame) => frame.subarray(16), // Linux "any" interface
  228: (frame) => frame, // raw IPv4
  229: (frame) => frame, // raw IPv6
  276: (frame) => frame.subarray(20), // Linux "any" interface, v2
};

const ipv4 = (packet) => {
  if (packet.length < 20) return null;
  const headerLength = (packet[0] & 0x0f) * 4;
  const totalLength = packet.readUInt16BE(2);
  // Fragments are skipped. TCP avoids them, so in practice this loses nothing.
  const fragmented = (packet.readUInt16BE(6) & 0x3fff) !== 0;
  if (packet[9] !== 6 || headerLength < 20 || fragmented) return null;
  // A length of 0 means the network card was going to fill it in (TSO).
  const end = totalLength === 0 ? packet.length : Math.min(totalLength, packet.length);
  return {
    source: packet.subarray(12, 16).join('.'),
    destination: packet.subarray(16, 20).join('.'),
    segment: packet.subarray(headerLength, end),
    cut: totalLength > packet.length,
  };
};

const ipv6Text = (bytes) =>
  Array.from({ length: 8 }, (_, n) => bytes.readUInt16BE(n * 2).toString(16)).join(':');

const ipv6 = (packet) => {
  if (packet.length < 40) return null;
  const payloadLength = packet.readUInt16BE(4);
  const fullEnd = 40 + payloadLength;
  const end = payloadLength === 0 ? packet.length : Math.min(fullEnd, packet.length);
  let next = packet[6];
  let offset = 40;
  while (EXTENSION_HEADERS.has(next) && offset + 2 <= end) {
    next = packet[offset];
    offset += (packet[offset + 1] + 1) * 8;
  }
  if (next !== 6) return null;
  return {
    source: ipv6Text(packet.subarray(8, 24)),
    destination: ipv6Text(packet.subarray(24, 40)),
    segment: packet.subarray(offset, end),
    cut: fullEnd > packet.length,
  };
};

const ip = (packet) => {
  if (!packet?.length) return null;
  const version = packet[0] >> 4;
  if (version === 4) return ipv4(packet);
  return version === 6 ? ipv6(packet) : null;
};

export const isSupportedLink = (linkType) => Object.hasOwn(LINK_LAYERS, linkType);

/** Returns the TCP segment in a frame, or null when it holds something else. */
export const decodeTcp = ({ linkType, data }) => {
  if (!isSupportedLink(linkType)) return null;
  const network = ip(LINK_LAYERS[linkType](data));
  if (!network || network.segment.length < 20) return null;
  const { source, destination, segment, cut } = network;
  const headerLength = (segment[12] >> 4) * 4;
  if (headerLength < 20 || headerLength > segment.length) return null;
  const flags = segment[13];
  return {
    source: { address: source, port: segment.readUInt16BE(0) },
    destination: { address: destination, port: segment.readUInt16BE(2) },
    sequence: segment.readUInt32BE(4),
    syn: (flags & 0x02) !== 0,
    ack: (flags & 0x10) !== 0,
    rst: (flags & 0x04) !== 0,
    payload: segment.subarray(headerLength),
    cut,
  };
};
