// 按来源读取并校验演练资料。记录保持资料顺序，并附带不可枚举的 __order，
// 用来在时间相同时稳定地决定先后。

import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { normalizeAddress } from './policy.mjs';

const directory = new URL('../data/', import.meta.url);

export const FIELDS = {
  mail: ['id', 'class', 'recipients'],
  rules: ['id', 'domain', 'since', 'protected', 'allowed'],
  dns: ['id', 'at', 'domain', 'mx', 'preference'],
  transport: ['id', 'at', 'mx', 'tls', 'peer', 'certValid'],
  attempts: ['id', 'at', 'mail', 'transport', 'recipients'],
  responses: ['id', 'at', 'mail', 'recipient', 'mx', 'code', 'attempt'],
};

export const REFERENCES = {
  attempts: [['mail', 'mail', false], ['transport', 'transport', false]],
  responses: [['mail', 'mail', false], ['attempt', 'attempts', false]],
};

// 资料里可能出现的应答；服务运行时额外写 rejected，表示收件端明确拒收。
export const RESPONSE_CODES = new Set(['accepted', 'timeout', 'temporary', 'confirmed']);

export const MAIL_CLASSES = new Set(['private', 'routine']);

export async function readFeed(name) {
  if (!/^[a-z][a-zA-Z0-9]*$/.test(name)) {
    throw new TypeError('资料名含无效字符');
  }
  const path = new URL(name + '.ndjson', directory);
  const lines = (await readFile(path, 'utf8')).trimEnd().split('\n');
  return lines.filter(Boolean).map((line, index) => {
    try {
      return JSON.parse(line);
    } catch (error) {
      throw new Error(name + ' 第 ' + String(index + 1) + ' 行无法解析', { cause: error });
    }
  });
}

export async function listFeeds() {
  return (await readdir(directory))
    .filter(name => name.endsWith('.ndjson'))
    .map(name => name.slice(0, -7))
    .sort();
}

function withOrder(rows) {
  return rows.map((row, index) =>
    Object.defineProperty(row, '__order', { value: index, enumerable: false }));
}

function isRuntimeRow(row) {
  return Object.hasOwn(row, 'kind');
}

function assertRecord(feed, row, fields, index) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) {
    throw new TypeError(feed + ' 第 ' + (index + 1) + ' 条不是对象');
  }
  if (fields.some(field => !Object.hasOwn(row, field))) {
    throw new TypeError(feed + '/' + (row.id ?? index) + ' 缺少字段');
  }
  if (!isRuntimeRow(row)) {
    // 资料行必须与发布者导出字段完全一致；运行时补登行可以带内部字段。
    const keys = Object.keys(row);
    if (keys.length !== fields.length || fields.some(field => !keys.includes(field))) {
      throw new TypeError(feed + '/' + (row.id ?? index) + ' 字段与契约不符');
    }
  }
  if (typeof row.id !== 'string' || !row.id) {
    throw new TypeError(feed + ' 第 ' + (index + 1) + ' 条缺少 id');
  }
}

function assertTime(feed, row) {
  if (!Number.isInteger(row.at) || row.at < 0) {
    throw new TypeError(feed + '/' + row.id + ' 的 at 必须是非负整数');
  }
}

function assertUnique(feed, rows) {
  const seen = new Set();
  for (const row of rows) {
    if (seen.has(row.id)) throw new TypeError(feed + ' 出现重复 id ' + row.id);
    seen.add(row.id);
  }
}

export function validateMail({ id, class: mailClass, recipients }) {
  if (typeof id !== 'string' || !/^[a-z][a-z0-9._-]*$/i.test(id)) {
    throw new TypeError('通知 id 只能包含字母、数字、点、下划线和连字符');
  }
  if (!MAIL_CLASSES.has(mailClass)) {
    throw new TypeError('mail/' + id + ' 的类别未知: ' + String(mailClass));
  }
  if (!Array.isArray(recipients) || !recipients.length) {
    throw new TypeError('mail/' + id + ' 缺少收件人');
  }
  const normalized = [];
  for (const recipient of recipients) {
    const parsed = normalizeAddress(recipient);
    if (!parsed) throw new TypeError('mail/' + id + ' 的收件人无效: ' + String(recipient));
    normalized.push(parsed.address);
  }
  if (new Set(normalized).size !== normalized.length) {
    throw new TypeError('mail/' + id + ' 重复列出同一收件人');
  }
  return normalized;
}

function assertMail(row) {
  validateMail(row);
}

function assertRule(row) {
  if (!Number.isInteger(row.since) || row.since < 0) {
    throw new TypeError('rules/' + row.id + ' 的 since 必须是非负整数');
  }
  if (!Array.isArray(row.protected) || row.protected.some(value => !MAIL_CLASSES.has(value))) {
    throw new TypeError('rules/' + row.id + ' 的 protected 含未知类别');
  }
  if (!Array.isArray(row.allowed) || row.allowed.some(value => typeof value !== 'string' || !value)) {
    throw new TypeError('rules/' + row.id + ' 的 allowed 必须是非空 MX 身份');
  }
}

function assertDns(row) {
  assertTime('dns', row);
  if (typeof row.domain !== 'string' || !row.domain) {
    throw new TypeError('dns/' + row.id + ' 缺少 domain');
  }
  if (typeof row.mx !== 'string' || !row.mx) {
    throw new TypeError('dns/' + row.id + ' 缺少 mx');
  }
  if (!Number.isInteger(row.preference)) {
    throw new TypeError('dns/' + row.id + ' 的 preference 必须是整数');
  }
}

function assertTransport(row) {
  assertTime('transport', row);
  if (typeof row.mx !== 'string' || !row.mx) {
    throw new TypeError('transport/' + row.id + ' 缺少 mx');
  }
  if (typeof row.tls !== 'boolean' || typeof row.certValid !== 'boolean') {
    throw new TypeError('transport/' + row.id + ' 的 tls 与 certValid 必须是布尔值');
  }
  if (row.peer !== null && (typeof row.peer !== 'string' || !row.peer)) {
    throw new TypeError('transport/' + row.id + ' 的 peer 必须是非空身份或 null');
  }
  if (row.tls === false && row.peer !== null) {
    throw new TypeError('transport/' + row.id + ' 未启用 TLS 时不应记录证书身份');
  }
}

function assertAttempt(row, mail, transport) {
  assertTime('attempts', row);
  if (!mail.has(row.mail)) {
    throw new TypeError('attempts/' + row.id + ' 引用了未知通知 ' + row.mail);
  }
  if (!transport.has(row.transport)) {
    throw new TypeError('attempts/' + row.id + ' 引用了未知连接观察 ' + row.transport);
  }
  if (!Array.isArray(row.recipients) || !row.recipients.length) {
    throw new TypeError('attempts/' + row.id + ' 缺少信封收件人');
  }
  for (const recipient of row.recipients) {
    if (!normalizeAddress(recipient)) {
      throw new TypeError('attempts/' + row.id + ' 的收件人无效');
    }
    if (!mail.get(row.mail).recipients.some(value =>
      normalizeAddress(value).address === normalizeAddress(recipient).address)) {
      throw new TypeError('attempts/' + row.id + ' 的收件人不在通知信封中');
    }
  }
}

function assertResponse(row, mail, attempts) {
  assertTime('responses', row);
  if (!mail.has(row.mail)) {
    throw new TypeError('responses/' + row.id + ' 引用了未知通知 ' + row.mail);
  }
  if (!attempts.has(row.attempt)) {
    throw new TypeError('responses/' + row.id + ' 引用了未知投递事务 ' + row.attempt);
  }
  if (typeof row.recipient !== 'string' || !normalizeAddress(row.recipient)) {
    throw new TypeError('responses/' + row.id + ' 的收件人无效');
  }
  if (typeof row.mx !== 'string' || !row.mx) {
    throw new TypeError('responses/' + row.id + ' 缺少 mx');
  }
  if (!RESPONSE_CODES.has(row.code)) {
    throw new TypeError('responses/' + row.id + ' 的应答代码未知: ' + String(row.code));
  }
  // 回证声明与事务不一致是演练要处理的观察，不做结构拒绝；
  // 是否真的对应当前事务由 transactions.mjs 逐条核对。
}

/**
 * 读取全部演练资料并交叉校验。后续服务只信任这里通过校验的内容。
 */
export async function loadDrillData({ feed = readFeed, extra = null } = {}) {
  const names = ['mail', 'rules', 'dns', 'transport', 'attempts', 'responses'];
  const raw = {};
  for (const name of names) raw[name] = await feed(name);
  // 值班员可能把新的资料追加到单独的文件；内容与发布字段相同的行一起校验。
  if (extra) {
    for (const [name, rows] of Object.entries(extra)) {
      if (!names.includes(name)) throw new TypeError('未知资料: ' + name);
      raw[name] = [...raw[name], ...rows];
    }
  }

  for (const [name, fields] of Object.entries(FIELDS)) {
    raw[name].forEach((row, index) => assertRecord(name, row, fields, index));
    assertUnique(name, raw[name]);
  }
  raw.mail.forEach(assertMail);
  raw.rules.forEach(assertRule);
  raw.dns.forEach(assertDns);
  raw.transport.forEach(assertTransport);

  const mail = new Map(raw.mail.map(row => [row.id, row]));
  const transport = new Map(raw.transport.map(row => [row.id, row]));
  const attemptRows = withOrder(raw.attempts);
  for (const row of attemptRows) assertAttempt(row, mail, transport);
  const attempts = new Map(attemptRows.map(row => [row.id, row]));
  const responseRows = withOrder(raw.responses);
  for (const row of responseRows) assertResponse(row, mail, attempts);

  return {
    mail: withOrder(raw.mail),
    rules: withOrder(raw.rules),
    dns: withOrder(raw.dns),
    transport: withOrder(raw.transport),
    attempts: attemptRows,
    responses: responseRows,
    indexes: {
      mail,
      transport,
      attempts,
      responseById: new Map(responseRows.map(row => [row.id, row])),
      responsesByAttempt: groupBy(responseRows, row => row.attempt),
      attemptsByMail: groupBy(attemptRows, row => row.mail),
    },
  };
}

function groupBy(rows, key) {
  const map = new Map();
  for (const row of rows) {
    const value = key(row);
    if (!map.has(value)) map.set(value, []);
    map.get(value).push(row);
  }
  return map;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const name = process.argv[2];
  const report = name ? await readFeed(name) : await Promise.all(
    (await listFeeds()).map(async feed => ({ feed, records: (await readFeed(feed)).length }))
  );
  console.log(JSON.stringify(report, null, 2));
}
