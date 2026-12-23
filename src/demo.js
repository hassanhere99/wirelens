/**
 * A self-contained comparison on 127.0.0.1: the same fake login over HTTP and
 * HTTPS. Nothing is sniffed. Each server sits behind a small proxy that records
 * the bytes passing through it, and packets are then built from those bytes.
 */

import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { analyzeCapture } from './analyze.js';
import { writeCapture } from './capture-file.js';
import { formatComparison } from './report.js';

const run = promisify(execFile);
const HOST = '127.0.0.1';
const SEGMENT_SIZE = 1_400;
const TIMEOUT_MS = 10_000;

/** Obviously fake. Never put a real password here. */
export const FAKE_LOGIN = {
  username: 'demo-user',
  password: 'not-a-real-password-123',
  cookie: 'fake-visitor-cookie',
  session: 'fake-session-value',
};

/** A throwaway certificate for localhost. The key never outlives the temp directory. */
export const makeCertificate = async ({ openssl = 'openssl', root = tmpdir() } = {}) => {
  const directory = await mkdtemp(join(root, 'wirelens-'));
  const keyFile = join(directory, 'key.pem');
  const certFile = join(directory, 'cert.pem');
  try {
    await run(
      openssl,
      [
        ...['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1'],
        ...['-keyout', keyFile, '-out', certFile, '-subj', '/CN=localhost'],
        ...['-addext', 'subjectAltName=DNS:localhost'],
      ],
      { timeout: 60_000 },
    );
    return { key: await readFile(keyFile), cert: await readFile(certFile) };
  } catch (error) {
    if (error.code === 'ENOENT') {
      throw new Error('The demo needs the openssl program to make a test certificate, and it was not found.', {
        cause: error,
      });
    }
    throw new Error(`openssl could not make a certificate: ${error.message}`, { cause: error });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};

const listen = async (server) => {
  server.listen(0, HOST);
  await once(server, 'listening');
  return server.address().port;
};

/** Forwards one connection to `port`, keeping a copy of everything that passes. */
const recorder = async (port) => {
  const events = [];
  const sockets = [];
  let finished;
  const done = new Promise((resolve) => {
    finished = resolve;
  });
  const ports = {};

  const server = net.createServer((client) => {
    const upstream = net.connect(port, HOST);
    sockets.push(client, upstream);
    ports.client = client.remotePort;
    const forward = (from, source, target) => {
      source.on('data', (data) => {
        events.push({ from, data, time: Date.now() });
        target.write(data);
      });
      source.on('end', () => target.end());
      source.on('error', () => target.destroy());
    };
    forward('client', client, upstream);
    forward('server', upstream, client);
    Promise.all([client, upstream].map((socket) => once(socket, 'close').catch(() => {}))).then(
      finished,
    );
  });
  ports.server = await listen(server);

  return {
    events,
    ports,
    done,
    close: () => {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
};

const checksum = (bytes) => {
  let sum = 0;
  for (let offset = 0; offset < bytes.length; offset += 2) {
    sum += (bytes[offset] << 8) | (bytes[offset + 1] ?? 0);
  }
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
};

/** An IPv4 packet from 127.0.0.1 to 127.0.0.1 holding one TCP segment. */
const packet = ({ sport, dport, sequence, acknowledgement, flags, payload = Buffer.alloc(0) }) => {
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(40 + payload.length, 2);
  ip.writeUInt16BE(0x4000, 6);
  ip[8] = 64;
  ip[9] = 6;
  ip.set([127, 0, 0, 1, 127, 0, 0, 1], 12);
  ip.writeUInt16BE(checksum(ip), 10);

  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(sport, 0);
  tcp.writeUInt16BE(dport, 2);
  tcp.writeUInt32BE(sequence >>> 0, 4);
  tcp.writeUInt32BE(acknowledgement >>> 0, 8);
  tcp[12] = 0x50;
  tcp[13] = flags;
  tcp.writeUInt16BE(65_535, 14);
  const pseudo = Buffer.alloc(12);
  ip.copy(pseudo, 0, 12, 20);
  pseudo[9] = 6;
  pseudo.writeUInt16BE(20 + payload.length, 10);
  tcp.writeUInt16BE(checksum(Buffer.concat([pseudo, tcp, payload])), 16);
  return Buffer.concat([ip, tcp, payload]);
};

const [FIN, SYN, PSH, ACK] = [0x01, 0x02, 0x08, 0x10];

/** Rebuilds a plausible TCP conversation around the recorded bytes. */
export const toPackets = ({ events, ports }) => {
  const next = { client: 1_000, server: 5_000 };
  const packets = [];
  let time = events[0]?.time ?? Date.now();
  const send = (from, flags, payload = Buffer.alloc(0)) => {
    const other = from === 'client' ? 'server' : 'client';
    const data = packet({
      sport: ports[from],
      dport: ports[other],
      sequence: next[from],
      acknowledgement: flags & ACK ? next[other] : 0,
      flags,
      payload,
    });
    packets.push({ data, time });
    next[from] += payload.length + (flags & (SYN | FIN) ? 1 : 0);
  };

  send('client', SYN);
  send('server', SYN | ACK);
  send('client', ACK);
  for (const event of events) {
    time = event.time;
    for (let offset = 0; offset < event.data.length; offset += SEGMENT_SIZE) {
      send(event.from, PSH | ACK, event.data.subarray(offset, offset + SEGMENT_SIZE));
    }
  }
  send('client', FIN | ACK);
  send('server', FIN | ACK);
  send('client', ACK);
  return packets;
};

const answer = (request, response) => {
  request.resume();
  request.on('end', () => {
    response.writeHead(200, {
      'Content-Type': 'application/json',
      'Set-Cookie': `session=${FAKE_LOGIN.session}; HttpOnly`,
    });
    response.end('{"ok":true}');
  });
};

const logIn = async (client, port, options) => {
  const { username, password, cookie } = FAKE_LOGIN;
  const body = new URLSearchParams({ username, password }).toString();
  const request = client.request({
    host: HOST,
    port,
    path: '/login',
    method: 'POST',
    agent: false,
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: {
      Host: 'localhost',
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(body),
      Cookie: `visitor=${cookie}`,
    },
    ...options,
  });
  request.end(body);
  const [response] = await once(request, 'response');
  response.resume();
  await once(response, 'end');
};

/** Runs one login through a recording proxy and returns what was recorded. */
const record = async (server, client, options) => {
  let proxy;
  try {
    proxy = await recorder(await listen(server));
    await logIn(client, proxy.ports.server, options);
    await proxy.done;
    return { events: proxy.events, ports: proxy.ports };
  } finally {
    proxy?.close();
    server.close();
    server.closeAllConnections();
  }
};

/**
 * Returns the printable comparison, the analysis and the raw recordings. With
 * `save`, also writes the packets to a new pcap file.
 */
export const runDemo = async ({ save, openssl } = {}) => {
  const { key, cert } = await makeCertificate({ openssl });
  const plain = await record(http.createServer(answer), http, {});
  // The certificate is trusted by name, so verification stays on.
  const secure = await record(https.createServer({ key, cert }, answer), https, {
    ca: cert,
    servername: 'localhost',
  });

  const capture = writeCapture([...toPackets(plain), ...toPackets(secure)]);
  if (save !== undefined) await writeFile(save, capture, { flag: 'wx', mode: 0o600 });

  const result = analyzeCapture(capture);
  const [first, second] = result.streams;
  return { text: formatComparison(first, second), result, recordings: { plain, secure } };
};
