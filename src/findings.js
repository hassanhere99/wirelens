/**
 * What an eavesdropper could take from cleartext HTTP. Every secret is masked
 * here, before anything is stored for a report, and there is no way to unmask.
 */

import { header } from './http.js';

const MAX_BODY = 1_048_576;
const MAX_PARAMS = 1_000;

/** Header values that are safe to show. All others are masked. */
const PLAIN_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'connection',
  'content-encoding',
  'content-length',
  'content-type',
  'date',
  'host',
  'server',
  'transfer-encoding',
  'user-agent',
]);
const URL_HEADERS = new Set(['location', 'content-location', 'referer']);
const SCHEMES = /^(basic|bearer|digest|token|apikey|negotiate|ntlm)[ \t]+(.+)$/i;
const SECRET_NAME =
  /passw|passphrase|passcode|^pass$|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credential|session|card[-_]?num|^(?:auth|authorization|key|sig|signature|code|jwt|sid|otp|pin|cvv|cvc|ssn)$/i;
// A header name is a single token. Anything else could be a stray secret.
const HEADER_NAME = /^[!#$%&'*+.^`|~\w-]{1,60}$/;
const SECRET_HEADER = /api[-_]?key|token|secret|session|auth|passw|credential/i;

/** The first character and the length: enough to recognise, not to use. */
export const mask = (value) => {
  const characters = Array.from(String(value));
  const count = characters.length;
  const first = count >= 4 ? characters[0] : '';
  return `${first}*** (${count} ${count === 1 ? 'char' : 'chars'})`;
};

const decode = (text) => {
  const spaced = text.replaceAll('+', ' ');
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
};

/** Splits `a=1&b=2` into pairs. A part with no `=` is all value. */
const pairs = (text) =>
  text
    .split('&', MAX_PARAMS)
    .filter(Boolean)
    .map((part) => {
      const equals = part.indexOf('=');
      return equals === -1
        ? [null, decode(part)]
        : [decode(part.slice(0, equals)), decode(part.slice(equals + 1))];
    });

const queryOf = (target) => /[?#](.*)$/s.exec(target)?.[1] ?? '';

// Long segments mixing letters and digits are usually reset links and the like.
const opaque = (segment) =>
  segment.length >= 32 || (segment.length >= 16 && /\d/.test(segment) && /[a-z]/i.test(segment));

const maskSegment = (segment) => {
  const [name, ...parameters] = segment.split(';');
  const masked = parameters.map((parameter) => parameter.replace(/=(.*)$/s, (_, v) => `=${mask(v)}`));
  return [opaque(name) ? mask(name) : name, ...masked].join(';');
};

/** A URL or path with credentials, query values and likely tokens masked. */
export const maskTarget = (target) => {
  const [, origin = '', rest] = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)?(.*)$/is.exec(target);
  const authority = origin.replace(/\/\/(.*)@/s, (_, user) => `//${mask(user)}@`);
  const cut = rest.search(/[?#]/);
  const path = (cut === -1 ? rest : rest.slice(0, cut)).split('/').map(maskSegment).join('/');
  if (cut === -1) return authority + path;
  const query = pairs(rest.slice(cut + 1))
    .map(([name, value]) => (name === null ? mask(value) : `${name}=${mask(value)}`))
    .join('&');
  return `${authority}${path}${rest[cut]}${query}`;
};

const cookiePairs = (value) =>
  value
    .split(';', MAX_PARAMS)
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const equals = part.indexOf('=');
      return equals === -1
        ? [null, part]
        : [part.slice(0, equals).trim(), part.slice(equals + 1).trim()];
    });

const showCookie = ([name, value]) => (name === null ? mask(value) : `${name}=${mask(value)}`);

const maskHeader = (name, value) => {
  const key = name.toLowerCase();
  if (PLAIN_HEADERS.has(key)) return value;
  if (URL_HEADERS.has(key)) return maskTarget(value);
  if (key === 'cookie') return cookiePairs(value).map(showCookie).join('; ');
  if (key === 'set-cookie') {
    const [first] = cookiePairs(value);
    return first ? showCookie(first) : '';
  }
  const scheme = /authorization$/.test(key) && SCHEMES.exec(value);
  return scheme ? `${scheme[1]} ${mask(scheme[2])}` : mask(value);
};

/** Headers as they may be shown or exported. */
export const maskHeaders = (headers) =>
  headers.map(([name, value]) => ({
    name: HEADER_NAME.test(name) ? name : mask(name),
    value: maskHeader(name, value),
  }));

const finding = (type, name, value) => ({ type, name, value });

const authorization = (name, value) => {
  const scheme = SCHEMES.exec(value);
  const kind = scheme?.[1].toLowerCase();
  if (kind === 'basic') {
    const text = Buffer.from(scheme[2], 'base64').toString('utf8');
    const colon = text.indexOf(':');
    if (colon !== -1) {
      return finding(
        'basic-auth',
        name,
        `user ${mask(text.slice(0, colon))}, password ${mask(text.slice(colon + 1))}`,
      );
    }
  }
  if (kind === 'bearer') return finding('bearer-token', name, mask(scheme[2]));
  return finding('authorization', name, maskHeader(name, value));
};

const fromHeader = ([name, value]) => {
  const key = name.toLowerCase();
  if (value === '') return [];
  if (/^(?:proxy-)?authorization$/.test(key)) return [authorization(name, value)];
  if (key === 'cookie') {
    return cookiePairs(value).map(([n, v]) => finding('cookie', n ?? '(unnamed)', mask(v)));
  }
  if (key === 'set-cookie') {
    return cookiePairs(value)
      .slice(0, 1)
      .map(([n, v]) => finding('set-cookie', n ?? '(unnamed)', mask(v)));
  }
  if (URL_HEADERS.has(key)) return fromTarget(value);
  return SECRET_HEADER.test(key) && HEADER_NAME.test(name) && !PLAIN_HEADERS.has(key)
    ? [finding('secret-header', name, mask(value))]
    : [];
};

const secretFields = (type, fields) =>
  fields
    .filter(([name, value]) => name !== null && value !== '' && SECRET_NAME.test(name))
    .map(([name, value]) => finding(type, name, mask(value)));

const fromTarget = (target) => {
  const user = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)@/i.exec(target);
  return [
    ...(user ? [finding('url-credentials', 'URL', mask(user[1]))] : []),
    ...secretFields('query-secret', pairs(queryOf(target))),
  ];
};

/** Name and value of every string or number in a JSON document. */
const jsonFields = (document) => {
  const fields = [];
  const pending = [[null, document]];
  while (pending.length > 0 && fields.length < MAX_PARAMS * 10) {
    const [name, value] = pending.pop();
    if (typeof value === 'string' || typeof value === 'number') {
      fields.push([name, String(value)]);
    } else if (value !== null && typeof value === 'object') {
      for (const [key, child] of Object.entries(value)) {
        // Items of an array keep the name of the array.
        pending.push([Array.isArray(value) ? name : key, child]);
      }
    }
  }
  return fields.reverse();
};

/** For JSON the capture cut short. The repeat limits keep the search linear. */
const brokenJsonFields = (text) =>
  Array.from(
    text.matchAll(/"((?:[^"\\\n]|\\.){1,100})"\s*:\s*"((?:[^"\\]|\\.){0,1000})/g),
    ([, name, value]) => [name, value],
  );

const multipartFields = (text, boundary) =>
  text.split(`--${boundary}`, MAX_PARAMS).flatMap((part) => {
    const gap = /\r?\n\r?\n/.exec(part);
    if (!gap) return [];
    const name = /\bname="([^"\r\n]*)"/i.exec(part.slice(0, gap.index))?.[1];
    return name ? [[name, part.slice(gap.index + gap[0].length).replace(/\r?\n$/, '')]] : [];
  });

const bodyFields = (body, contentType) => {
  const text = body.toString('utf8', 0, MAX_BODY);
  const boundary = /^multipart\/.*?boundary="?([^";]+)/i.exec(contentType)?.[1];
  if (boundary) return multipartFields(text, boundary);
  if (/json/i.test(contentType) || /^\s*[[{]/.test(text)) {
    try {
      return jsonFields(JSON.parse(text));
    } catch {
      return brokenJsonFields(text);
    }
  }
  const form = /x-www-form-urlencoded/i.test(contentType) || /^[\w.%+[\]-]+=[^\s]*$/.test(text);
  return form ? pairs(text) : [];
};

/** Whether a body is compressed, and so was not searched. */
export const isEncoded = ({ headers, body }) =>
  body.length > 0 && !/^(identity)?$/i.test(header(headers, 'content-encoding') ?? '');

/** The masked secrets in one parsed request or response. */
export const findSecrets = (message) => [
  ...(message.target === undefined ? [] : fromTarget(message.target)),
  ...message.headers.flatMap(fromHeader),
  ...(isEncoded(message)
    ? []
    : secretFields(
        'body-field',
        bodyFields(message.body, header(message.headers, 'content-type') ?? ''),
      )),
];
