#!/usr/bin/env node
import { readFileSync, statSync } from 'node:fs';
import { parseArgs } from 'node:util';

import { analyzeCapture, isPartial } from '../src/analyze.js';
import { runDemo } from '../src/demo.js';
import { clean, formatJson, formatReport } from '../src/report.js';

const MAX_FILE_BYTES = 256 * 1024 * 1024;

const USAGE = `wirelens: see what HTTP exposes and HTTPS hides

  wirelens analyze <file> [--json] [--fail-on-cleartext]
  wirelens demo [--save <file.pcap>]

analyze reads a pcap or pcapng file you already have. It never captures traffic.
demo compares a fake login over HTTP and HTTPS on 127.0.0.1.

Exit codes: 0 done, 1 usage or read error, 2 cleartext HTTP seen (--fail-on-cleartext).
With --fail-on-cleartext, a capture that could only be partly checked exits 1.
Only capture traffic on networks you own or are allowed to test.
`;

const fail = (message) => {
  throw Object.assign(new Error(message), { code: 'USAGE' });
};

const loadCapture = (path) => {
  const stats = statSync(path);
  if (!stats.isFile()) fail(`${path} is not a regular file`);
  if (stats.size > MAX_FILE_BYTES) {
    fail(`${path} is larger than 256 MB. Split it first, for example with: editcap -c 100000`);
  }
  return readFileSync(path);
};

const COMMANDS = {
  analyze: {
    options: ['json', 'fail-on-cleartext'],
    operands: 1,
    run: ([path], values) => {
      const result = analyzeCapture(loadCapture(path));
      process.stdout.write(values.json ? `${formatJson(result)}\n` : formatReport(result));
      if (!values['fail-on-cleartext']) return;
      if (result.summary.cleartextHttp > 0) process.exitCode = 2;
      // A check must not pass on what it never looked at.
      else if (isPartial(result)) fail('Only part of the capture could be checked, so this is not a pass');
    },
  },
  demo: {
    options: ['save'],
    operands: 0,
    run: async (_, { save }) => {
      const { text } = await runDemo({ save });
      process.stdout.write(text);
      if (save !== undefined) process.stdout.write(`\nSaved the packets to ${clean(save)}\n`);
    },
  },
};

const main = async () => {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: 'boolean' },
      'fail-on-cleartext': { type: 'boolean' },
      save: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stdout.write(USAGE);
    return;
  }
  const [name, ...operands] = positionals;
  const command = Object.hasOwn(COMMANDS, name ?? '') ? COMMANDS[name] : null;
  const allowed = command && Object.keys(values).every((key) => command.options.includes(key));
  if (!allowed || operands.length !== command.operands) fail(`Wrong usage.\n\n${USAGE}`);
  await command.run(operands, values);
};

// Piping into `head` closes the output early, which is not a failure.
process.stdout.on('error', (error) => {
  if (error.code !== 'EPIPE') throw error;
});

try {
  await main();
} catch (error) {
  // Every line is escaped: a file name may hold terminal codes.
  const lines = String(error.message).split('\n').map(clean).join('\n');
  process.stderr.write(`wirelens: ${lines}\n`);
  process.exitCode = 1;
}
