/** Turns an analysis into text or JSON that is safe to print to a terminal. */

// Control, line-separator and text-direction characters can rewrite a terminal.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;

const code = (character) => character.charCodeAt(0).toString(16).padStart(4, '0');

export const clean = (value) =>
  String(value).replace(UNSAFE, (character) => `\\u${code(character)}`);

const clip = (value, width = 160) => {
  const text = clean(value);
  return text.length > width ? `${text.slice(0, width - 3)}...` : text;
};

export const formatJson = (result) =>
  // JSON.stringify escapes only the first 32 characters; its own newlines stay.
  JSON.stringify(result, null, 2).replace(UNSAFE, (character) =>
    character === '\n' ? character : `\\u${code(character)}`,
  );

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

const headerLines = (headers) => headers.map((h) => `      ${clip(`${h.name}: ${h.value}`)}`);

const messageLines = (first, message) => [
  `    ${clip(first)}${message.complete ? '' : '  (incomplete)'}`,
  ...headerLines(message.headers),
  ...(message.bodyBytes > 0 ? [`      [${plural(message.bodyBytes, 'byte')} of body]`] : []),
];

const httpLines = ({ requests, responses, requestCount, responseCount }) => [
  ...requests.flatMap((r) => messageLines(`> ${r.method} ${r.target} HTTP/${r.version}`, r)),
  ...responses.flatMap((r) => messageLines(`< HTTP/${r.version} ${r.status} ${r.reason}`, r)),
  ...(requestCount > requests.length || responseCount > responses.length
    ? [`    (${requestCount} requests and ${responseCount} responses in all; not all listed)`]
    : []),
];

const tlsLines = ({ clientHello, serverHello }) => [
  `    server name (SNI): ${clip(clientHello?.sni ?? 'not seen')}`,
  `    version: ${clip(serverHello?.version ?? 'not seen')}`,
  `    cipher suite: ${clip(serverHello?.cipherSuite ?? 'not seen')}`,
];

export const findingText = ({ type, name, value, direction }) =>
  clip(`${type} in ${direction}: ${name} = ${value}`);

const streamLines = (stream) => [
  '',
  clean(`Stream ${stream.id}: ${stream.protocol}  ${stream.client} -> ${stream.server}`),
  ...(stream.http ? httpLines(stream.http) : []),
  ...(stream.tls ? tlsLines(stream.tls) : []),
  '  An eavesdropper can see:',
  ...stream.visible.map((line) => `    - ${clip(line)}`),
  ...(stream.findings.length > 0 ? ['  Exposed secrets (masked here, not on the wire):'] : []),
  ...stream.findings.map((found) => `    ! ${findingText(found)}`),
  ...(stream.missingBytes > 0
    ? [`  ${plural(stream.missingBytes, 'byte')} missing from the capture.`]
    : []),
  ...stream.notes.map((note) => `  Note: ${clip(note, 300)}`),
];

export const formatReport = (result) => {
  const { summary, packets, tcpPackets, truncated, unsupportedLinkTypes, omittedStreams } = result;
  const lines = [
    `${plural(packets, 'packet')} (${tcpPackets} TCP), ${plural(summary.streams, 'stream')} with data: ` +
      `${summary.http} HTTP, ${summary.tls} TLS, ${summary.unknown} unknown`,
  ];
  if (truncated) lines.push('Warning: the capture ends early or is damaged; this is a partial result.');
  if (unsupportedLinkTypes.length > 0) {
    lines.push(`Warning: unsupported link type ${unsupportedLinkTypes.join(', ')} was skipped.`);
  }
  if (omittedStreams > 0) {
    lines.push(`Warning: ${plural(omittedStreams, 'stream')} over the limit were not analysed.`);
  }
  for (const stream of result.streams) lines.push(...streamLines(stream));
  lines.push('', `${plural(summary.findings, 'exposed secret')} found.`);
  return `${lines.join('\n')}\n`;
};

/** Breaks at spaces, or mid-word when a word is wider than the column. */
const wrap = (text, width) => {
  const lines = [];
  let rest = text;
  while (rest.length > width) {
    const space = rest.lastIndexOf(' ', width);
    // Breaking inside the indent would give an empty line.
    const cut = space > rest.search(/\S/) ? space : width;
    lines.push(rest.slice(0, cut));
    rest = rest.slice(cut).trimStart();
  }
  return [...lines, rest];
};

const columns = (left, right, width) => {
  const a = wrap(clean(left), width);
  const b = wrap(clean(right), width);
  return Array.from({ length: Math.max(a.length, b.length) }, (_, row) =>
    `${(a[row] ?? '').padEnd(width)} | ${b[row] ?? ''}`.trimEnd(),
  );
};

/** The demo's two streams, row by row. */
export const formatComparison = (http, tls, width = 48) => {
  const [request] = http.http.requests;
  const header = (name) => request.headers.find((h) => h.name.toLowerCase() === name)?.value;
  const secrets = http.findings.map((f) => `${f.name}: ${f.value}`);
  const hidden = 'encrypted';
  const rows = [
    ['HTTP', 'HTTPS'],
    ['-'.repeat(width), '-'.repeat(width)],
    [`addresses: ${http.client} -> ${http.server}`, `addresses: ${tls.client} -> ${tls.server}`],
    [`sent ${http.bytes.toServer} B, got ${http.bytes.toClient} B`, `sent ${tls.bytes.toServer} B, got ${tls.bytes.toClient} B`],
    [`server name: ${header('host')}`, `server name (SNI): ${tls.tls.clientHello?.sni}`],
    [`request: ${request.method} ${request.target}`, `request: ${hidden}`],
    [`headers: ${request.headers.map((h) => h.name).join(', ')}`, `headers: ${hidden}`],
    [`body: ${request.bodyBytes} bytes, readable`, `body: ${hidden}`],
    [`secrets found: ${secrets.length}`, `secrets found: ${tls.findings.length}`],
    ...secrets.map((secret) => [`  ${secret}`, `  ${hidden}`]),
    ['', `${tls.tls.serverHello?.version}, ${tls.tls.serverHello?.cipherSuite}`],
  ];
  return `${rows.flatMap(([left, right]) => columns(left, right, width)).join('\n')}\n`;
};
