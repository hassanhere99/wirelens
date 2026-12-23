/** Whole conversations as raw-IP packets, built with the test frame builders. */

import { ipv4, tcp } from './packets.js';
import { alpn, clientHello, extension, record, serverHello, sni, u16 } from './tls.js';

export const conversation = (messages, { sport = 40_000, dport = 80, handshake = true } = {}) => {
  const next = { client: 100, server: 900 };
  const send = (from, payload, flags = 0x18) => {
    const forward = from === 'client';
    const frame = ipv4(
      tcp({
        sport: forward ? sport : dport,
        dport: forward ? dport : sport,
        seq: next[from],
        flags,
        payload,
      }),
      { src: forward ? 1 : 2, dst: forward ? 2 : 1 },
    );
    next[from] += payload.length + (flags & 0x02 ? 1 : 0);
    return frame;
  };
  const opening = handshake ? [send('client', '', 0x02), send('server', '', 0x12)] : [];
  return [...opening, ...messages.map(([from, payload]) => send(from, payload))];
};

export const SECRETS = ['hunter2-password', 'sk_token_value', 'cookie-crumbs', 'query-secret-1'];

export const httpMessages = [
  [
    'client',
    `POST /login?api_key=${SECRETS[3]} HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer ${SECRETS[1]}\r\n` +
      `Cookie: sid=${SECRETS[2]}\r\nContent-Type: application/json\r\nContent-Length: 31\r\n\r\n{"password":"${SECRETS[0]}"}`,
  ],
  ['server', 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n'],
];

export const tlsMessages = [
  ['client', record(clientHello(sni('secure.test'), alpn('http/1.1')))],
  ['server', record(serverHello(0x1301, extension(0x002b, u16(0x0304))))],
  ['client', record(Buffer.from('opaque application data'), 23)],
];
