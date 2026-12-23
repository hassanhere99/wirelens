import assert from 'node:assert/strict';
import { test } from 'node:test';

import { findSecrets, mask, maskHeaders, maskTarget } from '../src/findings.js';

const message = ({ target, headers = [], body = '' } = {}) => ({
  target,
  headers,
  body: Buffer.from(body),
});
const typed = (type, body) => message({ headers: [['Content-Type', type]], body });
const summary = (input) => findSecrets(input).map((f) => `${f.type} ${f.name} ${f.value}`);

test('masks to a first character and a length', () => {
  assert.equal(mask('hunter2'), 'h*** (7 chars)');
  assert.equal(mask('abc'), '*** (3 chars)');
  assert.equal(mask('a'), '*** (1 char)');
  assert.equal(mask('\u{1F511}key'), '\u{1F511}*** (4 chars)');
});

test('finds Basic, bearer and other authorization', () => {
  const basic = `Basic ${Buffer.from('alice:open:sesame').toString('base64')}`;
  assert.deepEqual(
    summary(
      message({
        headers: [
          ['Authorization', basic],
          ['Proxy-Authorization', 'Bearer abcdef123'],
          ['Authorization', 'Basic bm9jb2xvbg=='],
          ['Authorization', 'weird-thing'],
          ['X-Api-Key', 'zzzzzz'],
          ['X-Empty-Token', ''],
        ],
      }),
    ),
    [
      'basic-auth Authorization user a*** (5 chars), password o*** (11 chars)',
      'bearer-token Proxy-Authorization a*** (9 chars)',
      'authorization Authorization Basic b*** (12 chars)',
      'authorization Authorization w*** (11 chars)',
      'secret-header X-Api-Key z*** (6 chars)',
    ],
  );
});

test('finds cookies and secrets in URLs', () => {
  assert.deepEqual(
    summary(
      message({
        target: 'http://bob:pw@host/p?q=cats&api_key=K123456&password=',
        headers: [
          ['Cookie', 'sid=s3cr3t; theme=dark; lonely'],
          ['Set-Cookie', 'auth=tok3n; Path=/; HttpOnly'],
          ['Location', '/cb?access_token=qwerty'],
        ],
      }),
    ),
    [
      'url-credentials URL b*** (6 chars)',
      'query-secret api_key K*** (7 chars)',
      'cookie sid s*** (6 chars)',
      'cookie theme d*** (4 chars)',
      'cookie (unnamed) l*** (6 chars)',
      'set-cookie auth t*** (5 chars)',
      'query-secret access_token q*** (6 chars)',
    ],
  );
});

test('finds password fields in form, JSON and multipart bodies', () => {
  assert.deepEqual(summary(typed('application/x-www-form-urlencoded', 'user=al&pass%77ord=a+b%21c')), [
    'body-field password a*** (5 chars)',
  ]);
  assert.deepEqual(summary(message({ body: 'pwd=abcd' })), ['body-field pwd a*** (4 chars)']);
  assert.deepEqual(
    summary(typed('application/json', '{"login":{"password":"abcde","pin":1234},"tokens":["xyzzy"],"n":null}')),
    ['body-field password a*** (5 chars)', 'body-field pin 1*** (4 chars)', 'body-field tokens x*** (5 chars)'],
  );
  const parts = '--B\r\nContent-Disposition: form-data; name="password"\r\n\r\nletmein\r\n--B\r\nContent-Disposition: form-data; name="who"\r\n\r\nme\r\n--B--\r\n';
  assert.deepEqual(summary(typed('multipart/form-data; boundary=B', parts)), [
    'body-field password l*** (7 chars)',
  ]);
});

test('still finds a password in JSON that was cut short', () => {
  assert.deepEqual(summary(typed('application/json', '{"password":"abcdef","x":"')), [
    'body-field password a*** (6 chars)',
  ]);
  assert.deepEqual(summary(typed('text/plain', '{"password":"abc')), ['body-field password *** (3 chars)']);
});

test('does not search compressed bodies or prose', () => {
  const zipped = message({ headers: [['Content-Encoding', 'gzip']], body: 'password=abcd' });
  assert.deepEqual(summary(zipped), []);
  assert.deepEqual(summary(typed('text/plain', 'my password = abcd and more')), []);
});

test('hostile bodies are processed quickly', { timeout: 20_000 }, () => {
  const deep = `${'['.repeat(100_000)}${']'.repeat(100_000)}`;
  assert.deepEqual(summary(typed('application/json', deep)), []);
  assert.deepEqual(summary(typed('application/json', `{${'"\\'.repeat(300_000)}`)), []);
});

test('masks paths', () => {
  assert.equal(maskTarget('/a/b'), '/a/b');
  assert.equal(maskTarget('/search?q=cats&flag#top'), '/search?q=c*** (4 chars)&f*** (8 chars)');
  assert.equal(maskTarget('/reset/9f8e7d6c5b4a3f2e/x;jsessionid=ABCD'), '/reset/9*** (16 chars)/x;jsessionid=A*** (4 chars)');
  assert.equal(maskTarget('https://me:pw@h.test/x#frag'), 'https://m*** (5 chars)@h.test/x#f*** (4 chars)');
});

test('shows only known-harmless header values', () => {
  const shown = maskHeaders([
    ['Host', 'example.test'],
    ['Authorization', 'Bearer secretvalue'],
    ['Cookie', 'a=secretvalue'],
    ['Set-Cookie', 'b=secretvalue; Path=/'],
    ['Set-Cookie', ''],
    ['Referer', 'http://h/p?t=secretvalue'],
    ['X-Anything', 'secretvalue'],
    ['Cookie sid=secretvalue', 'x'],
  ]);
  assert.equal(shown.at(-1).name, 'C*** (22 chars)');
  assert.deepEqual(shown.map((h) => h.value), [
    'example.test',
    'Bearer s*** (11 chars)',
    'a=s*** (11 chars)',
    'b=s*** (11 chars)',
    '',
    'http://h/p?t=s*** (11 chars)',
    's*** (11 chars)',
    '*** (1 char)',
  ]);
});
