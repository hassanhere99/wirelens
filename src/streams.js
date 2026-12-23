/** Turns loose TCP segments back into the two byte streams of each conversation. */

const endpoint = ({ address, port }) =>
  address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`;

/** Sequence numbers wrap at 2^32, so compare by signed distance. */
const distance = (sequence, origin) => (sequence - origin) | 0;

/** A binary min-heap of segments, ordered by the position they had in the capture. */
const push = (heap, item) => {
  let at = heap.push(item) - 1;
  while (at > 0) {
    const parent = (at - 1) >> 1;
    if (heap[parent].order <= item.order) break;
    heap[at] = heap[parent];
    at = parent;
  }
  heap[at] = item;
};

const pop = (heap) => {
  const last = heap.pop();
  if (heap.length === 0) return;
  let at = 0;
  for (;;) {
    let child = at * 2 + 1;
    if (child >= heap.length) break;
    if (heap[child + 1]?.order < heap[child].order) child += 1;
    if (heap[child].order >= last.order) break;
    heap[at] = heap[child];
    at = child;
  }
  heap[at] = last;
};

/**
 * Orders `{ sequence, payload }` segments, given in capture order, and drops
 * repeated bytes. Where segments disagree about a byte, the one captured first
 * wins. Missing bytes are counted, never invented: the result is a list of
 * unbroken `runs` with the holes between them. `start` is the sequence number of
 * the first byte, when the handshake was seen.
 */
export const reassemble = (segments, start) => {
  const origin = start ?? segments[0]?.sequence;
  const ordered = segments
    .map(({ sequence, payload }, order) => {
      const at = distance(sequence, origin);
      return { order, at, end: at + payload.length, payload };
    })
    .sort((a, b) => a.at - b.at || a.order - b.order);

  const runs = [];
  const active = [];
  let run = [];
  let missing = 0;
  let position = start === undefined ? (ordered[0]?.at ?? 0) : 0;
  let index = 0;
  const closeRun = () => {
    if (run.length > 0) runs.push(Buffer.concat(run));
    run = [];
  };

  while (index < ordered.length || active.length > 0) {
    while (index < ordered.length && ordered[index].at <= position) push(active, ordered[index++]);
    while (active.length > 0 && active[0].end <= position) pop(active);
    if (active.length === 0) {
      if (index >= ordered.length) break;
      const next = ordered[index].at;
      if (next > position) {
        closeRun();
        missing += next - position;
        position = next;
      }
      continue;
    }
    const { at, end, payload } = active[0];
    const stop = Math.min(end, ordered[index]?.at ?? end);
    run.push(payload.subarray(position - at, stop - at));
    position = stop;
  }
  closeRun();
  return { runs, missing };
};

const newFlow = (segment) => {
  // Without the opening SYN, guess: a SYN-ACK comes from the server, and
  // otherwise the lower port is probably the server's.
  const fromServer = segment.syn || segment.source.port < segment.destination.port;
  return {
    client: endpoint(fromServer ? segment.destination : segment.source),
    server: endpoint(fromServer ? segment.source : segment.destination),
    isn: null,
    starts: new Map(),
    data: new Map(),
    first: segment.time,
    last: segment.time,
    cut: false,
  };
};

/** Whether a SYN starts a new connection on a pair of ports that was already in use. */
const isReuse = (flow, segment) => {
  if (flow.isn !== null) return flow.isn !== segment.sequence;
  if (flow.data.size === 0) return false;
  // The SYN may simply have been recorded after the data that followed it.
  const [early] = flow.data.get(endpoint(segment.source)) ?? [];
  if (!early) return true;
  const gap = distance(early.sequence, (segment.sequence + 1) >>> 0);
  return gap < 0 || gap > 1_000_000;
};

const sizeOf = (runs) => runs.reduce((total, run) => total + run.length, 0);

const direction = (flow, from) => {
  const { runs, missing } = reassemble(flow.data.get(from) ?? [], flow.starts.get(from));
  return { runs, missing, length: sizeOf(runs) };
};

/** Connections reported from one capture. Each costs far more memory than its packets. */
export const MAX_STREAMS = 20_000;

/**
 * Groups decoded segments into connections, in the order they first appear.
 * Returns `{ streams, omitted }`, where `omitted` counts those over the limit.
 */
export const buildStreams = (segments, { limit = MAX_STREAMS } = {}) => {
  const open = new Map();
  const flows = [];

  for (const segment of segments) {
    const from = endpoint(segment.source);
    const key = [from, endpoint(segment.destination)].sort().join('|');
    const opening = segment.syn && !segment.ack;
    let flow = open.get(key);
    if (!flow || (opening && isReuse(flow, segment))) {
      flow = newFlow(segment);
      open.set(key, flow);
      flows.push(flow);
    }
    if (opening) {
      flow.isn = segment.sequence;
      flow.client = from;
      flow.server = endpoint(segment.destination);
    }
    const dataStart = (segment.sequence + (segment.syn ? 1 : 0)) >>> 0;
    if (segment.syn) flow.starts.set(from, dataStart);
    flow.last = segment.time;
    flow.cut ||= segment.cut;
    // A reset may carry an explanation, which is not part of the stream.
    if (segment.payload.length === 0 || segment.rst) continue;

    if (!flow.data.has(from)) flow.data.set(from, []);
    flow.data.get(from).push({ sequence: dataStart, payload: segment.payload });
  }

  const withData = flows.filter((flow) => flow.data.size > 0);
  const streams = withData.slice(0, limit).map((flow) => {
    const sent = direction(flow, flow.client);
    const received = direction(flow, flow.server);
    const timed = Number.isFinite(flow.first) && Number.isFinite(flow.last);
    return {
      client: flow.client,
      server: flow.server,
      sent,
      received,
      durationMs: timed ? Math.max(0, flow.last - flow.first) : null,
      incomplete: flow.cut || sent.missing + received.missing > 0,
    };
  });
  return { streams, omitted: withData.length - streams.length };
};
