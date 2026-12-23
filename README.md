# wirelens

See what HTTP exposes and HTTPS hides. wirelens reads a capture file saved by Wireshark or tcpdump and tells you, for each TCP connection, what an eavesdropper could read.

It is an offline teaching and checking tool. It does **not** capture live traffic, decrypt TLS or intercept anything. No runtime dependencies, no classes.

> Capture traffic only on networks you own or have permission to test. A capture holds other people's passwords and browsing just as readily as yours, so treat the file as a secret.

## Try it

Needs Node.js 22 or newer. The demo also needs the `openssl` program.

```bash
npm link          # makes `wirelens` available
wirelens demo
```

The demo starts an HTTP and an HTTPS server on `127.0.0.1`, sends the same fake login to both, and prints what was on the wire:

```
HTTP                                             | HTTPS
------------------------------------------------ | ------------------------------------------------
server name: localhost                           | server name (SNI): localhost
request: POST /login                             | request: encrypted
body: 51 bytes, readable                         | body: encrypted
  password: n*** (23 chars)                      |   encrypted
```

(An excerpt.) Nothing is sniffed: each server sits behind a small proxy that records the bytes, packets are built from them, and they go through the same analysis as your own files. `--save demo.pcap` writes those packets to a new file (an existing file is not overwritten). The certificate is made for that run in a temporary directory, which is then removed.

## Analyze a capture

```bash
tcpdump -i lo -w traffic.pcap tcp      # or save from Wireshark
wirelens analyze traffic.pcap
wirelens analyze traffic.pcap --json
wirelens analyze traffic.pcap --fail-on-cleartext
```

| Exit code | Meaning |
|---|---|
| `0` | Analysed |
| `1` | Wrong usage, the file could not be read, or `--fail-on-cleartext` could only check part of it |
| `2` | With `--fail-on-cleartext`: unencrypted HTTP was seen |

`--fail-on-cleartext` suits CI: record the traffic of your integration tests, then fail the build if any of it was plain HTTP. A cut-off file, an unsupported link type or a hit limit means it does not pass. It can only judge what is in the capture, so check that the capture holds the traffic you expect. An empty one passes.

Files up to 256 MB are accepted (pcap and pcapng).

## What is reported

| Stream | Shown |
|---|---|
| HTTP | Requests, responses, headers and exposed secrets |
| TLS | Server name (SNI), offered protocols (in JSON and the visible list), version, cipher suite, sizes, timing |
| unknown | Addresses, sizes, timing |

Secrets looked for: Basic and bearer authorization, cookies, secret-looking headers, credentials and secrets in URLs, and password-like fields in form, JSON and multipart bodies.

**Secrets are always masked**, to a first character and a length (`h*** (7 chars)`), in text and JSON alike. There is no option to unmask. To be safe, more is masked than is reported: every query value, long random-looking path segments, and every header value except a short list of harmless ones. Bodies are never printed. Names of fields, headers and cookies are shown.

Masking limits what wirelens repeats. It does not clean the capture file, and a secret in a short path segment (`/invite/abc123`) or in the SNI is shown.

## Design

```
file ─> capture-file.js ─> packet.js ─> streams.js ─┬─> http.js ─> findings.js ─┬─> report.js
        pcap, pcapng       link, IP,    reassembly  └─> tls.js ─────────────────┘
                           TCP
```

Captures are untrusted input. Every length is checked, lists are capped, damaged files give a partial result or a clear error, and control characters are escaped before printing. Tests truncate and corrupt valid captures thousands of times with a fixed seed.

Where bytes are missing, the pieces on either side are read separately, never glued together. Where two packets disagree about a byte, the first captured wins.

## Limits

- **HTTP/1.x only.** Unencrypted HTTP/2 is recognised and counted as cleartext, but not parsed. HTTP/3 and QUIC run over UDP and are ignored.
- **No TLS decryption**, even if you have the keys. Encrypted Client Hello hides the real server name.
- **No IP fragments.** They are skipped.
- **Protocols are recognised by content, not port.** A stream that starts in the middle of a TLS record, or that upgrades to TLS partway (STARTTLS), is reported as unknown or as what it started as. After `CONNECT` or `101 Switching Protocols`, the rest is not analysed.
- **Gaps lose information.** Data before the first complete request or status line is skipped. Data missing from the end of a stream may go unnoticed.
- **Compressed bodies are not searched.** Only the first 1 MB of each body is searched.
- **Caps:** 1 million packets and 20,000 streams per file; per stream, 10,000 messages each way, 100 listed and 200 findings.
- Secrets are recognised by name. A password in a field called `x7` is missed, so "no secrets found" is not proof that there are none.
- Only connections that carried data are listed.
- Saved demo files have not been checked in Wireshark as part of this project's tests.

## Development

```bash
npm ci
npm run check   # lint + tests with coverage limits
```
