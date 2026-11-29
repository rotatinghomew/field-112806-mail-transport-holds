// 投递事务状态判定。
//
// 规则来源：
// - accepted 是这次连接上的最终接受；
// - timeout 只表示没拿到最终应答，收件方可能已经接收；
// - temporary 是可以再试的明确失败；
// - rejected 是收件端明确拒绝；
// - confirmed 是收件方事后回证，必须对应它声称的那笔事务、该事务的连接、
//   信封收件人和同一 MX，才能更新那笔事务，不能挪用到别的尝试上。

import { normalizeAddress, normalizeHost } from './policy.mjs';

export function normalizeAttempt(attempt, transport, order) {
  return {
    id: attempt.id,
    at: attempt.at,
    mail: attempt.mail,
    transport: attempt.transport,
    mx: normalizeHost(transport?.mx ?? attempt.mx ?? ''),
    recipients: (attempt.recipients ?? []).map(value => normalizeAddress(value)?.address ?? value),
    order: order ?? attempt.order ?? 0,
    source: attempt.source ?? 'feed',
  };
}

export function normalizeResponse(response, order) {
  return {
    id: response.id,
    at: response.at,
    mail: response.mail,
    recipient: normalizeAddress(response.recipient)?.address ?? response.recipient,
    mx: normalizeHost(response.mx),
    code: response.code,
    attempt: response.attempt,
    order: order ?? response.order ?? 0,
    source: response.source ?? 'feed',
  };
}

export function byTime(a, b) {
  return a.at - b.at || a.order - b.order;
}

/**
 * 核对一条回证与它声称的事务。
 * 这里只核对事务编号、通知、MX、时间和信封收件人；传输是否合规另行报告。
 */
export function receiptMatches(receipt, attempt, transport) {
  if (!attempt) return { ok: false, reason: 'unknown_attempt' };
  if (attempt.mail !== receipt.mail) return { ok: false, reason: 'mail_mismatch' };
  if (!transport) return { ok: false, reason: 'unknown_transport' };
  if (normalizeHost(transport.mx) !== normalizeHost(receipt.mx)) {
    return { ok: false, reason: 'mx_mismatch' };
  }
  if (!Number.isFinite(receipt.at) || receipt.at < attempt.at) {
    return { ok: false, reason: 'before_attempt' };
  }
  if (!attempt.recipients.includes(receipt.recipient)) {
    return { ok: false, reason: 'recipient_not_in_envelope' };
  }
  return { ok: true, attempt, transport };
}

function explicitFailure(rows) {
  return rows.find(row => row.code === 'rejected' || row.code === 'permanent') ?? null;
}

/**
 * 汇总一封通知里某个收件人的投递状态。
 *
 * 返回 status：
 *   delivered   已确认送达（accepted 或对得上事务的回证，或人工确认）
 *   unresolved  回证与事务对不上，需要人工核对
 *   awaiting    最后一笔尝试没有最终应答，既不能算送达也不能算未投
 *   retryable   收件端明确未接受（temporary）或人工判定未投，可按当前约定重试
 *   rejected    收件端明确拒收
 *   queued      还没有尝试
 */
export function recipientState({
  mailId,
  recipient,
  attempts,
  responses,
  transports,
  review = null,
}) {
  const address = normalizeAddress(recipient)?.address ?? recipient;
  const related = attempts
    .filter(attempt => attempt.mail === mailId && attempt.recipients.includes(address))
    .sort(byTime);

  const perAttempt = new Map();
  for (const response of responses) {
    if (response.mail !== mailId) continue;
    if (response.recipient !== address) continue;
    if (!perAttempt.has(response.attempt)) perAttempt.set(response.attempt, []);
    perAttempt.get(response.attempt).push(response);
  }
  for (const rows of perAttempt.values()) rows.sort(byTime);

  const delivered = [];
  const anomalies = [];
  const relatedIds = new Set(related.map(attempt => attempt.id));

  for (const attempt of related) {
    const rows = perAttempt.get(attempt.id) ?? [];
    const transport = transports.get(attempt.transport);
    const accepted = rows.find(row => row.code === 'accepted');
    if (accepted) {
      delivered.push({ attempt, response: accepted, transport, how: 'accepted' });
      continue;
    }
    const failure = explicitFailure(rows);
    let confirmed = null;
    for (const receipt of rows.filter(row => row.code === 'confirmed')) {
      const match = receiptMatches(receipt, attempt, transport);
      if (!match.ok) {
        // 回证声称的事务和它实际对应的收件人/信封对不上，是声明冲突。
        anomalies.push({ attempt, receipt, reason: match.reason, kind: 'conflict' });
        continue;
      }
      if (failure && failure.at <= receipt.at) {
        anomalies.push({ attempt, receipt, reason: 'contradicts_explicit_reply', kind: 'conflict' });
        continue;
      }
      confirmed = receipt;
    }
    if (confirmed) {
      delivered.push({ attempt, response: confirmed, transport, how: 'confirmed' });
    }
  }

  // 回证声称的事务不属于这个收件人时，不能把回证挪到别的尝试上，
  // 但要在原信封下保留这条需要核对的声明。
  for (const [attemptId, rows] of perAttempt) {
    if (relatedIds.has(attemptId)) continue;
    const attempt = attempts.find(item => item.id === attemptId);
    for (const receipt of rows.filter(row => row.code === 'confirmed')) {
      const transport = attempt ? transports.get(attempt.transport) : null;
      const match = receiptMatches(receipt, attempt, transport);
      anomalies.push({
        attempt: attempt ?? { id: attemptId },
        receipt,
        reason: match.ok ? 'attempt_not_for_recipient' : match.reason,
        kind: 'unrelated',
      });
    }
  }

  const latestAttempt = related.at(-1) ?? null;
  const latestRows = latestAttempt ? (perAttempt.get(latestAttempt.id) ?? []) : [];
  const latestResponse = latestRows.at(-1) ?? null;

  const reviewApplies = review &&
    (review.attempt == null
      ? !latestAttempt
      : latestAttempt?.id === review.attempt);

  const duplicateRisk = delivered.length > 0 && related.some(attempt =>
    delivered.every(entry => entry.attempt.order < attempt.order));

  const base = {
    recipient: address,
    delivered,
    anomalies,
    attempts: related,
    details: related.map(attempt => ({ attempt, transport: transports.get(attempt.transport) })),
    lastAttempt: latestAttempt,
    lastResponse: latestResponse,
    review,
    duplicateRisk,
  };

  if (review?.decision === 'delivered') {
    return { ...base, status: 'delivered', source: 'review' };
  }
  if (delivered.length) {
    return { ...base, status: 'delivered', source: delivered.at(-1).how };
  }
  // 只有“针对最新一笔事务”且属于声明冲突的回证才算当前状态；更早尝试上的
  // 旧声明、或声称别的事务的声明，仍列在 anomalies 里供核对，但不能把
  // 最新事务的等待/失败改写成冲突。
  const latestConflicts = anomalies.filter(item =>
    item.kind === 'conflict' && latestAttempt && item.attempt.id === latestAttempt.id);

  if (reviewApplies && review.decision === 'undelivered') {
    return { ...base, status: 'retryable', source: 'review' };
  }
  if (!related.length) return { ...base, status: 'queued', source: 'queue' };
  if (latestConflicts.length) return { ...base, status: 'unresolved', source: 'receipt' };
  if (anomalies.length && !latestResponse) {
    // 没有任何最新应答、却有对不上的回证时，仍需要人工核对。
    return { ...base, status: 'unresolved', source: 'receipt' };
  }
  if (reviewApplies && review.decision === 'awaiting') {
    return { ...base, status: 'awaiting', source: 'review' };
  }
  // 人工确认未投后如果又产生了新事务，以新事务的应答为准，不再沿用旧处置。
  if (!latestResponse) return { ...base, status: 'awaiting', source: 'no_reply' };
  if (latestResponse.code === 'timeout') {
    return { ...base, status: 'awaiting', source: 'timeout' };
  }
  if (latestResponse.code === 'temporary') {
    return { ...base, status: 'retryable', source: 'temporary' };
  }
  if (latestResponse.code === 'rejected' || latestResponse.code === 'permanent') {
    return { ...base, status: 'rejected', source: 'reply' };
  }
  if (latestResponse.code === 'accepted' || latestResponse.code === 'confirmed') {
    // 有接受或回证却没有进入 delivered，说明连接或字段缺失，需要人工核对。
    return { ...base, status: 'unresolved', source: 'incomplete' };
  }
  return { ...base, status: 'unresolved', source: 'unknown_code' };
}
