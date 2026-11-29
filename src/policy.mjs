// 传输策略、DNS 快照与线路候选的纯函数实现。
// 所有时间均为资料中的逻辑时间（整数），不读取系统时钟。

export function normalizeHost(value) {
  return String(value ?? '').trim().toLowerCase().replace(/\.$/, '');
}

export function normalizeAddress(value) {
  const address = String(value ?? '').trim().toLowerCase();
  if (!address || /[\s<>]/.test(address)) return null;
  const at = address.lastIndexOf('@');
  if (at <= 0 || at === address.length - 1) return null;
  const local = address.slice(0, at);
  const domain = address.slice(at + 1);
  if (!local || !domain || !domain.includes('.')) return null;
  return { address, local, domain };
}

export function requireAddress(value) {
  const parsed = normalizeAddress(value);
  if (!parsed) throw new TypeError('模拟邮箱格式无效: ' + String(value));
  return parsed;
}

export function orderOf(record) {
  return Number.isInteger(record?.__order) ? record.__order : 0;
}

function after(a, b, field) {
  if (a[field] !== b[field]) return a[field] > b[field];
  return orderOf(a) > orderOf(b);
}

/**
 * 某个域在 at 时刻生效的约定。since 小于等于 at 的记录里取最新一条，
 * 同一 since 以资料顺序靠后者为准。
 */
export function resolveRule(rules, domain, at) {
  const host = normalizeHost(domain);
  let current = null;
  for (const rule of rules) {
    if (normalizeHost(rule.domain) !== host) continue;
    if (!Number.isFinite(rule.since) || rule.since > at) continue;
    if (!current || after(rule, current, 'since')) current = rule;
  }
  if (!current) return null;
  return {
    id: current.id,
    domain: current.domain,
    since: current.since,
    record: current,
    protected: new Set(current.protected),
    allowed: new Set(current.allowed.map(normalizeHost)),
    protects: mailClass => current.protected.includes(mailClass),
  };
}

/**
 * 同一 domain、at 的记录组成一次完整观测。取 at 之前最近的一次完整观测；
 * 新观测中没有出现的 MX 视为已撤下。返回按 preference 升序的 MX 列表。
 */
export function dnsSnapshotAt(records, domain, at) {
  const host = normalizeHost(domain);
  const latestAt = latestDnsObservation(records, host, at);
  if (latestAt === null) return null;

  const byMx = new Map();
  for (const record of records) {
    if (normalizeHost(record.domain) !== host) continue;
    if (record.at !== latestAt) continue;
    const mx = normalizeHost(record.mx);
    const existing = byMx.get(mx);
    if (!existing || record.preference < existing.preference ||
        (record.preference === existing.preference && orderOf(record) > orderOf(existing.record))) {
      byMx.set(mx, { mx, preference: record.preference, record });
    }
  }
  const mx = [...byMx.values()].sort((a, b) =>
    a.preference - b.preference || orderOf(a.record) - orderOf(b.record));
  return { at: latestAt, mx };
}

/**
 * 域在 at 及之前最近一次完整 DNS 观测的时间。没有观测时返回 null。
 * 一次观测由同一 domain、at 的全部记录组成；无记录的 MX 视为已撤下。
 */
export function latestDnsObservation(records, domain, at) {
  const host = normalizeHost(domain);
  let latest = null;
  for (const record of records) {
    if (normalizeHost(record.domain) !== host) continue;
    if (!Number.isFinite(record.at) || record.at > at) continue;
    if (latest === null || record.at > latest) latest = record.at;
  }
  return latest;
}

/** 某个 MX 在 at 之前最近一条连接观察。 */
export function latestTransportAt(records, mx, at) {
  const host = normalizeHost(mx);
  let current = null;
  for (const record of records) {
    if (normalizeHost(record.mx) !== host) continue;
    if (!Number.isFinite(record.at) || record.at > at) continue;
    if (!current || after(record, current, 'at')) current = record;
  }
  return current;
}

/**
 * 连接身份是否满足受保护类别的线路要求。
 * 证书链有效、TLS 已启用，并且证书身份就是这次实际连接的 MX。
 * 只在别的 MX 上观察到的加密不能算作当前路径的证据。
 */
export function isSecureTransport(record, mx) {
  if (!record) return false;
  return record.tls === true &&
    record.certValid === true &&
    normalizeHost(record.peer) === normalizeHost(mx);
}

const HOLD_TEXT = {
  invalid_address: detail => '收件人 ' + detail.recipient + ' 不是可解析的模拟邮箱',
  no_policy: detail => '域 ' + detail.domain + ' 在 ' + detail.at + ' 没有生效的传输约定',
  no_mx: detail => '域 ' + detail.domain + ' 在 ' + detail.at + ' 没有完整的 MX 观察',
  mx_not_allowed: detail =>
    '域 ' + detail.domain + ' 在 ' + detail.at + ' 的 MX 都不在伙伴准许的身份内',
  no_secure_transport: detail =>
    '域 ' + detail.domain + ' 在 ' + detail.at + ' 没有可供 ' + detail.mailClass +
    ' 通知使用的已验证 TLS 线路',
  awaiting_receipt: detail =>
    '收件人 ' + detail.recipient + ' 的投递事务 ' + detail.attempt +
    ' 没有收到最终应答，需等待或补登回证',
  explicitly_undelivered: detail =>
    '收件人 ' + detail.recipient + ' 已被明确判定未投递',
  permanent_failure: detail =>
    '收件人 ' + detail.recipient + ' 被收件端明确拒收: ' + (detail.detail || ''),
  delivery_failed: detail =>
    '域 ' + detail.domain + ' 的线路均未完成投递: ' + (detail.detail || ''),
};

export function holdReason(code, detail = {}) {
  const text = HOLD_TEXT[code];
  return {
    code,
    ...detail,
    message: text ? text(detail) : code,
  };
}

/**
 * 在给定逻辑时间计算某个收件人的静态路由视图。
 * 这里只使用已记录的资料；真实投递前还要用当前连接握手复核。
 */
export function planRoute({ rules, dns, transport }, mailClass, recipient, at) {
  const parsed = normalizeAddress(recipient);
  if (!parsed) {
    return { ok: false, hold: holdReason('invalid_address', { recipient, at }) };
  }
  const rule = resolveRule(rules, parsed.domain, at);
  if (!rule) {
    return {
      ok: false,
      domain: parsed.domain,
      hold: holdReason('no_policy', { domain: parsed.domain, at }),
    };
  }
  const snapshot = dnsSnapshotAt(dns, parsed.domain, at);
  if (!snapshot) {
    return {
      ok: false,
      domain: parsed.domain,
      rule,
      hold: holdReason('no_mx', { domain: parsed.domain, at }),
    };
  }
  const allowed = snapshot.mx.filter(entry => rule.allowed.has(entry.mx));
  if (!allowed.length) {
    return {
      ok: false,
      domain: parsed.domain,
      rule,
      dns: snapshot,
      hold: holdReason('mx_not_allowed', { domain: parsed.domain, at }),
    };
  }
  const protectedClass = rule.protects(mailClass);
  const candidates = allowed.map(entry => {
    const evidence = latestTransportAt(transport, entry.mx, at);
    return {
      mx: entry.mx,
      preference: entry.preference,
      evidence,
      secure: isSecureTransport(evidence, entry.mx),
    };
  });
  return {
    ok: true,
    at,
    domain: parsed.domain,
    rule,
    dns: snapshot,
    protectedClass,
    candidates,
    secureCandidate: candidates.some(candidate => candidate.secure),
  };
}
