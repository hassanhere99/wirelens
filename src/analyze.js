/** The pipeline: capture bytes -> packets -> TCP streams -> HTTP, TLS or unknown. */

import { readCapture } from './capture-file.js';
import { findSecrets, isEncoded, maskHeaders, maskTarget } from './findings.js';
import { MAX_MESSAGES, parseHttp } from './http.js';
import { decodeTcp, isSupportedLink } from './packet.js';
import { buildStreams } from './streams.js';
import { looksLikeTls, parseTls } from './tls.js';

/** Per stream. Secrets are searched for in every message, not only those listed. */
const MAX_LISTED = 100;
const MAX_FINDINGS = 200;
const H2_PREFACE = 'PRI * HTTP/2.0';
const REQUEST_START = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE) /;

const firstRun = ({ runs }) => runs[0] ?? Buffer.alloc(0);
const startOf = (direction) => firstRun(direction).toString('latin1', 0, 16);

const describeRequest = ({ method, target, version, headers, body, complete }) => ({
  method,
  // A CONNECT target is a host and port, not a path.
  target: method === 'CONNECT' ? target : maskTarget(target),
  version,
  headers: maskHeaders(headers),
  bodyBytes: body.length,
  complete,
});

const describeResponse = ({ status, reason, version, headers, body, complete }) => ({
  status,
  reason,
  version,
  headers: maskHeaders(headers),
  bodyBytes: body.length,
  complete,
});

const collectFindings = (sides) => {
  const unique = new Map();
  for (const [direction, messages] of sides) {
    for (const message of messages) {
      for (const found of findSecrets(message)) {
        if (unique.size >= MAX_FINDINGS) return [...unique.values()];
        const key = JSON.stringify([direction, found.type, found.name, found.value]);
        unique.set(key, { direction, ...found });
      }
    }
  }
  return [...unique.values()];
};

const sizes = (stream) =>
  `${stream.sent.length} bytes sent and ${stream.received.length} bytes received`;

const visibleAlways = (stream) => [
  `who talked to whom: ${stream.client} and ${stream.server}`,
  `how much: ${sizes(stream)}`,
  stream.durationMs === null
    ? 'when each packet was sent'
    : `timing: ${Math.round(stream.durationMs)} ms from first to last packet`,
];

const analyzeTls = (stream) => {
  let { sent, received, client, server } = stream;
  let tls = parseTls(firstRun(sent), firstRun(received));
  if (!tls.clientHello && !tls.serverHello) {
    // Joined halfway, the two ends may have been guessed the wrong way round.
    const swapped = parseTls(firstRun(received), firstRun(sent));
    if (swapped.clientHello || swapped.serverHello) {
      tls = swapped;
      [client, server] = [server, client];
      [sent, received] = [received, sent];
    }
  }
  const turned = { ...stream, client, server, sent, received };
  const hello = tls.clientHello;
  const visible = visibleAlways(turned);
  if (hello?.sni) visible.push(`the server name (SNI): ${hello.sni}`);
  if (hello?.alpn.length) visible.push(`the protocols offered (ALPN): ${hello.alpn.join(', ')}`);
  const notes = [];
  if (hello?.ech) {
    notes.push('Encrypted Client Hello was offered, so the SNI shown may only be a cover name.');
  }
  if (!hello) notes.push('The ClientHello is not in the capture, so there is no server name.');
  return { stream: turned, protocol: 'TLS', cleartext: false, tls, findings: [], visible, notes };
};

const analyzeHttp = (stream) => {
  let { sent, received, client, server } = stream;
  if (startOf(sent).startsWith('HTTP/1.') || REQUEST_START.test(startOf(received))) {
    [client, server] = [server, client];
    [sent, received] = [received, sent];
  }
  const requests = parseHttp(sent.runs, 'request');
  const methods = requests.messages.map((message) => message.method);
  const responses = parseHttp(received.runs, 'response', methods);
  if (requests.messages.length + responses.messages.length === 0) return null;

  const all = [...requests.messages, ...responses.messages];
  const notes = [];
  const skipped = requests.skipped + responses.skipped;
  const encoded = all.filter(isEncoded).length;
  if (skipped > 0) notes.push(`${skipped} bytes did not belong to any message and were skipped.`);
  if (encoded > 0) notes.push(`${encoded} compressed bodies were not searched for secrets.`);
  if (requests.tunnelled || responses.tunnelled) {
    notes.push('The connection switched protocols; what followed was not analysed.');
  }
  if ([requests, responses].some(({ messages }) => messages.length >= MAX_MESSAGES)) {
    notes.push(`Only the first ${MAX_MESSAGES} messages in each direction were read.`);
  }
  const turned = { ...stream, client, server, sent, received };
  return {
    stream: turned,
    protocol: 'HTTP',
    cleartext: true,
    http: {
      requests: requests.messages.slice(0, MAX_LISTED).map(describeRequest),
      responses: responses.messages.slice(0, MAX_LISTED).map(describeResponse),
      requestCount: requests.messages.length,
      responseCount: responses.messages.length,
    },
    findings: collectFindings([
      ['request', requests.messages],
      ['response', responses.messages],
    ]),
    visible: [...visibleAlways(turned), 'every URL, header and body, readable as sent'],
    notes,
  };
};

const analyzeUnknown = (stream) => {
  const http2 = [stream.sent, stream.received].some((side) => startOf(side).startsWith(H2_PREFACE));
  return {
    stream,
    protocol: 'unknown',
    cleartext: http2,
    findings: [],
    visible: visibleAlways(stream),
    notes: [
      http2
        ? 'This is unencrypted HTTP/2. It is readable on the wire, but wirelens does not parse it.'
        : 'Not recognised as HTTP/1 or TLS. The contents may or may not be readable.',
    ],
  };
};

const analyzeStream = (found, index) => {
  const isTls = [found.sent, found.received].some((side) => looksLikeTls(firstRun(side)));
  const { stream, ...result } = isTls
    ? analyzeTls(found)
    : (analyzeHttp(found) ?? analyzeUnknown(found));
  return {
    id: index + 1,
    client: stream.client,
    server: stream.server,
    bytes: { toServer: stream.sent.length, toClient: stream.received.length },
    durationMs: stream.durationMs,
    incomplete: stream.incomplete,
    missingBytes: stream.sent.missing + stream.received.missing,
    ...result,
  };
};

/** Whether anything in the capture went unexamined, so "nothing found" is not proven. */
export const isPartial = ({ truncated, omittedStreams, unsupportedLinkTypes }) =>
  truncated || omittedStreams > 0 || unsupportedLinkTypes.length > 0;

/** Throws an error with code BAD_CAPTURE when the bytes are not a readable capture. */
export const analyzeCapture = (bytes) => {
  const { packets, truncated } = readCapture(bytes);
  const unsupported = new Set();
  const segments = [];
  for (const packet of packets) {
    if (!isSupportedLink(packet.linkType)) unsupported.add(packet.linkType);
    const segment = decodeTcp(packet);
    if (segment) segments.push({ ...segment, time: packet.time });
  }
  const built = buildStreams(segments);
  const streams = built.streams.map(analyzeStream);
  const count = (test) => streams.filter(test).length;
  return {
    packets: packets.length,
    tcpPackets: segments.length,
    truncated,
    omittedStreams: built.omitted,
    unsupportedLinkTypes: [...unsupported],
    summary: {
      streams: streams.length,
      http: count((s) => s.protocol === 'HTTP'),
      tls: count((s) => s.protocol === 'TLS'),
      unknown: count((s) => s.protocol === 'unknown'),
      cleartextHttp: count((s) => s.cleartext),
      findings: streams.reduce((total, s) => total + s.findings.length, 0),
    },
    streams,
  };
};
