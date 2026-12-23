/**
 * Reads HTTP/1.x messages out of one direction of a stream. The bytes come from
 * a capture, so they may start halfway, stop early or be nonsense.
 */

export const MAX_MESSAGES = 10_000;
const MAX_LINE = 65_536;
const MAX_HEADERS = 1_000;

const METHODS = 'GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE';

const KINDS = {
  request: {
    line: /^([!#$%&'*+.^`|~\w-]{1,30}) +([^ ]+) +HTTP\/(1\.\d) *$/,
    // A first line the capture cut off.
    partial: new RegExp(`^(${METHODS}) +([^ ]+)(?: +[HTP/1.]*)?$`),
    search: () => new RegExp(`(?:${METHODS}) [^ \\r\\n]+ HTTP/1\\.\\d\\r?\\n`, 'g'),
    fields: ([, method, target, version = '']) => ({ method, target, version }),
  },
  response: {
    line: /^HTTP\/(1\.\d) +(\d{3})(?: (.*))?$/s,
    partial: /^HTTP\/(1\.\d) +(\d{3})(?: (.*))?$/s,
    // Every match must parse, or a long line full of near misses is read over and over.
    search: () => /HTTP\/1\.\d \d{3}(?: |\r?\n)/g,
    fields: ([, version, status, reason = '']) => ({ version, status: Number(status), reason }),
  },
};

/** The line starting at `offset`. `ended` is false when the data stops first. */
const readLine = (bytes, offset) => {
  const newline = bytes.indexOf(0x0a, offset);
  const stop = newline === -1 ? bytes.length : newline;
  let text = bytes.toString('latin1', offset, Math.min(stop, offset + MAX_LINE));
  if (text.endsWith('\r')) text = text.slice(0, -1);
  return { text, next: newline === -1 ? bytes.length : newline + 1, ended: newline !== -1 };
};

const startLine = (bytes, offset, kind) => {
  const line = readLine(bytes, offset);
  const match = (line.ended ? kind.line : kind.partial).exec(line.text);
  return match ? { fields: kind.fields(match), next: line.next, ended: line.ended } : null;
};

const readHeaders = (bytes, offset) => {
  const headers = [];
  let next = offset;
  while (next < bytes.length) {
    const line = readLine(bytes, next);
    next = line.next;
    if (line.text === '' && line.ended) return { headers, next, ended: true };
    const last = headers.at(-1);
    if (/^[ \t]/.test(line.text)) {
      // An old-style folded line continues the header above it.
      if (last && last[1].length < MAX_LINE) last[1] = `${last[1]} ${line.text.trim()}`;
      continue;
    }
    const colon = line.text.indexOf(':');
    if (colon > 0 && headers.length < MAX_HEADERS) {
      headers.push([line.text.slice(0, colon).trim(), line.text.slice(colon + 1).trim()]);
    }
  }
  return { headers, next, ended: false };
};

export const header = (headers, name) =>
  headers.find(([key]) => key.toLowerCase() === name)?.[1];

const readChunked = (bytes, offset) => {
  const chunks = [];
  let next = offset;
  const result = (complete) => ({ body: Buffer.concat(chunks), next, complete });
  while (next < bytes.length) {
    const line = readLine(bytes, next);
    const size = /^([0-9a-f]{1,12})[ \t]*(?:;.*)?$/i.exec(line.text);
    if (!line.ended || !size) return result(false);
    next = line.next;
    const length = Number.parseInt(size[1], 16);
    if (length === 0) {
      // Trailers, then an empty line.
      const trailers = readHeaders(bytes, next);
      next = trailers.next;
      return result(trailers.ended);
    }
    chunks.push(bytes.subarray(next, next + length));
    if (next + length > bytes.length) {
      next = bytes.length;
      return result(false);
    }
    next += length;
    if (bytes[next] === 0x0d) next += 1;
    if (bytes[next] === 0x0a) next += 1;
  }
  return result(false);
};

const readBody = (bytes, offset, headers, toEnd) => {
  if (/\bchunked\b/i.test(header(headers, 'transfer-encoding') ?? '')) {
    return readChunked(bytes, offset);
  }
  const declared = header(headers, 'content-length');
  if (declared !== undefined && /^\d{1,15}$/.test(declared)) {
    const end = offset + Number(declared);
    return {
      body: bytes.subarray(offset, end),
      next: Math.min(end, bytes.length),
      complete: end <= bytes.length,
    };
  }
  const end = toEnd ? bytes.length : offset;
  return { body: bytes.subarray(offset, end), next: end, complete: true };
};

/** Parses one unbroken run of bytes, appending to `state.messages`. */
const parseRun = (bytes, kind, methods, state) => {
  let offset = 0;
  let text;
  const search = kind.search();
  while (offset < bytes.length && !state.stopped) {
    if (bytes[offset] === 0x0d || bytes[offset] === 0x0a) {
      offset += 1;
      continue;
    }
    let start = startLine(bytes, offset, kind);
    if (!start) {
      // Not at the start of a message: look for the next one.
      text ??= bytes.toString('latin1');
      search.lastIndex = offset + 1;
      const found = search.exec(text);
      const to = found ? found.index : bytes.length;
      state.skipped += to - offset;
      offset = to;
      start = found ? startLine(bytes, offset, kind) : null;
      if (!start) {
        if (found) {
          state.skipped += 1;
          offset += 1;
        }
        continue;
      }
    }
    if (state.messages.length >= MAX_MESSAGES) {
      state.stopped = true;
      break;
    }

    const { headers, next, ended } = start.ended
      ? readHeaders(bytes, start.next)
      : { headers: [], next: bytes.length, ended: false };
    const message = { ...start.fields, headers, body: Buffer.alloc(0), complete: ended };
    state.messages.push(message);
    offset = next;
    if (!ended) continue;

    const { status } = message;
    let toEnd = false;
    if (status !== undefined) {
      const informational = status < 200;
      const method = methods[state.answered];
      if (!informational) state.answered += 1;
      // After these, the connection stops carrying HTTP/1.
      if (status === 101 || (method === 'CONNECT' && status >= 200 && status < 300)) {
        state.stopped = true;
        state.tunnelled = true;
        continue;
      }
      if (informational || status === 204 || status === 304 || method === 'HEAD') continue;
      toEnd = true;
    }
    const body = readBody(bytes, offset, headers, toEnd);
    message.body = body.body;
    message.complete = body.complete;
    offset = body.next;
  }
};

/**
 * `runs` are the unbroken pieces of one direction. `kind` is "request" or
 * "response"; for responses, `methods` lists the request methods in order.
 * `skipped` counts bytes that belong to no recognised message.
 */
export const parseHttp = (runs, kind, methods = []) => {
  const state = { messages: [], skipped: 0, answered: 0, stopped: false, tunnelled: false };
  for (const run of runs) parseRun(run, KINDS[kind], methods, state);
  const { messages, skipped, tunnelled } = state;
  return { messages, skipped, tunnelled };
};
