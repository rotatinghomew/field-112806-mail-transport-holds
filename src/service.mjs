// 投递调度服务。
//
// 调度按“通知 × 收件人”独立进行：
// - 受保护类别的收件人必须走当前域约定允许的、且本次连接握手已验证的线路；
// - 常规通知可以走合作伙伴准许的身份；
// - 同一封信里有人等待，不阻塞其他已有安全路径的收件人；
// - 已经确认送达的收件人不再重投；
// - 正文已发出但没有最终应答的事务进入待核实，不自动换 MX 重投。

import { randomUUID } from 'node:crypto';
import {
  normalizeAddress,
  normalizeHost,
  planRoute,
  resolveRule,
  holdReason,
} from './policy.mjs';
import {
  recipientState,
  normalizeAttempt,
  normalizeResponse,
} from './transactions.mjs';
import { deliverOnce } from './smtp-client.mjs';
import { validateMail } from './data.mjs';

export class ServiceError extends Error {
  constructor(message, code = 'invalid_request') {
    super(message);
    this.name = 'ServiceError';
    this.code = code;
  }
}

const BLOCKING = new Set(['awaiting', 'unresolved']);
const DEFAULT_TIMEOUT_MS = 10000;

export class DeliveryService {
  /**
   * options:
   *   store       Store 实例
   *   data        loadDrillData() 结果
   *   pki         DrillPki
   *   endpoints   Map<mx, URL> 或函数 mx => {host, port}；默认 smtp://127.0.0.1
   *   timeoutMs   SMTP 命令超时
   */
  constructor({
    store,
    data,
    pki,
    endpoints = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    dataLoader = null,
    log = () => {},
  }) {
    this.store = store;
    this.data = data;
    this.pki = pki;
    this.endpoints = endpoints;
    this.timeoutMs = timeoutMs;
    // 每轮投递前重新装载资料，让等待期间更新的域约定和 DNS 观测生效。
    this.dataLoader = dataLoader;
    this.log = log;
    this.running = false;
    this.pinnedClock = null;
  }

  /**
   * 队列等待期间域约定和 DNS 可能更新。每次投递前重新读取资料，
   * 运行时事务与回证继续保留。
   */
  async refresh(loader) {
    if (!loader) return this;
    const next = await loader();
    this.data = next;
    return this;
  }

  // ---- 资料与运行时合并 ----------------------------------------------

  #handshakeById(id) {
    const feed = this.data.indexes.transport.get(id);
    if (feed) {
      return {
        id: feed.id,
        at: feed.at,
        mx: feed.mx,
        tls: feed.tls,
        peer: feed.peer,
        certValid: feed.certValid,
        source: 'feed',
      };
    }
    const row = this.store.rows('transport').find(item => item.id === id);
    if (!row) return null;
    return {
      id: row.id,
      at: row.at,
      mx: row.mx,
      tls: row.tls,
      peer: row.peer,
      certValid: row.certValid,
      source: 'runtime',
    };
  }

  handshakes() {
    const feed = this.data.transport.map(row => ({ ...row, source: 'feed' }));
    const runtime = this.store.rows('transport').map(row => ({ ...row, source: 'runtime' }));
    return [...feed, ...runtime];
  }

  attemptsView() {
    const feed = this.data.attempts.map((row, index) => normalizeAttempt(row,
      this.data.indexes.transport.get(row.transport), index));
    const runtime = this.store.rows('attempt').map((row, index) => normalizeAttempt(
      { ...row, source: 'runtime' },
      this.#handshakeById(row.transport),
      2000 + index,
    ));
    return [...feed, ...runtime];
  }

  responsesView() {
    const feed = this.data.responses.map((row, index) => normalizeResponse(row, index));
    const runtime = this.store.rows('response').map((row, index) =>
      normalizeResponse({ ...row, source: 'runtime' }, 2000 + index));
    return [...feed, ...runtime];
  }

  /**
   * 逻辑时间。投递事务带着资料时间戳，所以默认取所有资料与运行时记录的最大值；
   * 但测试或值班员可以显式把时钟拨到某个时间点，用来模拟“等待期间约定更新”。
   * 补登的回证必须晚于事务，因此不使用系统时钟。
   */
  logicalNow() {
    if (this.pinnedClock !== null) return this.pinnedClock;
    let at = this.store.now();
    for (const row of this.data.attempts) at = Math.max(at, row.at);
    for (const row of this.data.responses) at = Math.max(at, row.at);
    for (const row of this.store.rows('attempt')) at = Math.max(at, row.at);
    for (const row of this.store.rows('response')) at = Math.max(at, row.at);
    return at;
  }

  /** 把逻辑时钟固定在某一时刻，用于模拟队列等待期间的约定变化。 */
  pinClock(at) {
    if (!Number.isInteger(at) || at < 0) throw new ServiceError('时钟必须是非负整数', 'invalid_clock');
    this.pinnedClock = at;
    this.store.setClock(at);
  }

  unpinClock() {
    this.pinnedClock = null;
  }

  // ---- 信封 -----------------------------------------------------------

  envelopes() {
    const saved = this.store.state.envelopes;
    const feed = this.data.mail.map(mail => {
      const stored = saved[mail.id] ?? {};
      return {
        id: mail.id,
        class: mail.class,
        recipients: mail.recipients.map(value => normalizeAddress(value).address),
        origin: 'feed',
        state: stored.state ?? 'open',
        createdAt: 0,
      };
    });
    const feedIds = new Set(feed.map(item => item.id));
    const extra = Object.values(saved)
      .filter(item => !feedIds.has(item.id))
      .sort((a, b) => a.createdAt - b.createdAt)
      .map(item => ({
        id: item.id,
        class: item.class,
        recipients: item.recipients,
        origin: 'runtime',
        state: item.state,
        createdAt: item.createdAt,
      }));
    return [...feed, ...extra];
  }

  #envelope(mailId) {
    const envelope = this.envelopes().find(item => item.id === mailId);
    if (!envelope) throw new ServiceError('没有这封通知: ' + mailId, 'unknown_mail');
    return envelope;
  }

  #saveEnvelope(envelope) {
    this.store.state.envelopes[envelope.id] = {
      id: envelope.id,
      class: envelope.class,
      recipients: envelope.recipients,
      origin: envelope.origin,
      state: envelope.state,
      createdAt: envelope.createdAt,
    };
  }

  /** 录入新的交货通知。同一 id 不允许覆盖。 */
  async addMail({ id, class: mailClass, recipients }) {
    if (this.envelopes().some(item => item.id === id)) {
      throw new ServiceError('通知 id 已存在: ' + id, 'duplicate_mail');
    }
    let normalized;
    try {
      normalized = validateMail({ id, class: mailClass, recipients });
    } catch (error) {
      throw new ServiceError(error.message, 'invalid_mail');
    }
    const envelope = {
      id,
      class: mailClass,
      recipients: normalized,
      origin: 'runtime',
      state: 'open',
      createdAt: this.logicalNow() + 1,
    };
    this.#saveEnvelope(envelope);
    this.store.setClock(envelope.createdAt);
    await this.store.save();
    return this.envelopeView(id);
  }

  // ---- 状态 -----------------------------------------------------------

  #reviewFor(mailId, recipient) {
    return this.store.state.reviews[mailId + '|' + recipient] ?? null;
  }

  #holdFor(mailId, recipient) {
    return this.store.state.holds[mailId + '|' + recipient] ?? null;
  }

  /** 回证、人工处置之后让等待原因与最新状态保持一致。 */
  #syncHold(mailId, recipient, state) {
    if (state.status === 'delivered') {
      this.#setHold(mailId, recipient, null);
      return;
    }
    if (state.status === 'unresolved') {
      this.#setHold(mailId, recipient, {
        code: 'receipt_conflict',
        reason: '回证与事务对不上，需人工核对后才能处置',
        at: this.logicalNow(),
        mx: null,
      });
    }
  }

  #setHold(mailId, recipient, hold) {
    const key = mailId + '|' + recipient;
    if (hold) this.store.state.holds[key] = hold;
    else delete this.store.state.holds[key];
  }

  #stateFor(mailId, recipient, views = null) {
    const attempts = views?.attempts ?? this.attemptsView();
    const responses = views?.responses ?? this.responsesView();
    const transports = new Map();
    for (const row of this.handshakes()) transports.set(row.id, row);
    return recipientState({
      mailId,
      recipient,
      attempts,
      responses,
      transports,
      review: this.#reviewFor(mailId, recipient),
    });
  }

  recipientStates(mailId, views = null) {
    const envelope = this.#envelope(mailId);
    return envelope.recipients.map(recipient => ({
      ...this.#stateFor(mailId, recipient, views),
      recipient,
      hold: this.#holdFor(mailId, recipient),
    }));
  }

  #views() {
    return { attempts: this.attemptsView(), responses: this.responsesView() };
  }

  envelopeView(mailId) {
    const envelope = this.#envelope(mailId);
    const states = this.recipientStates(mailId);
    return {
      id: envelope.id,
      class: envelope.class,
      origin: envelope.origin,
      state: envelope.state,
      recipients: states.map(describeRecipient),
      summary: summarize(states),
    };
  }

  allEnvelopes() {
    return this.envelopes().map(envelope => this.envelopeView(envelope.id));
  }

  /**
   * 收件端逐人核对：列出该收件人在本信封下的每笔事务和它自己那条连接的证据，
   * 并依据当时生效的域约定判断是否合规。证据不跨 MX 借用。
   *
   * compliant 只说明“这次传输本身是否符合当时的约定”；一封通知是否真正
   * 送达、等待或待核实，看 status 与 hold。
   */
  audit(mailId) {
    const envelope = this.#envelope(mailId);
    const views = this.#views();
    const transports = new Map();
    for (const row of this.handshakes()) transports.set(row.id, row);
    const now = this.logicalNow();
    const recipients = envelope.recipients.map(recipient => {
      const state = this.#stateFor(mailId, recipient, views);
      const domain = normalizeAddress(recipient).domain;
      const attempts = views.attempts
        .filter(attempt => attempt.mail === mailId && attempt.recipients.includes(recipient))
        .map(attempt => {
          const transport = transports.get(attempt.transport) ?? null;
          const rule = resolveRule(this.data.rules, domain, attempt.at);
          const requiresProtection = Boolean(rule?.protects(envelope.class));
          const securePath = Boolean(transport) &&
            transport.tls === true &&
            transport.certValid === true &&
            normalizeHost(transport.peer) === normalizeHost(transport.mx);
          const allowed = Boolean(rule && transport) &&
            rule.allowed.has(normalizeHost(transport.mx));
          return {
            attempt: attempt.id,
            at: attempt.at,
            mx: attempt.mx,
            transport: attempt.transport,
            connection: transport
              ? {
                mx: transport.mx,
                tls: transport.tls,
                peer: transport.peer,
                certValid: transport.certValid,
                source: transport.source,
              }
              : null,
            rule: rule ? { id: rule.id, since: rule.since } : null,
            requiresProtection,
            securePath,
            allowedByPolicy: allowed,
            compliant: !requiresProtection || (securePath && allowed),
            receipts: views.responses
              .filter(response => response.attempt === attempt.id &&
                response.recipient === recipient && response.code === 'confirmed')
              .map(response => ({ id: response.id, mx: response.mx })),
            replies: views.responses
              .filter(response => response.attempt === attempt.id && response.recipient === recipient)
              .map(response => ({ id: response.id, code: response.code, mx: response.mx })),
          };
        });
      return { recipient, status: state.status, hold: state.hold ?? null, attempts };
    });
    return { mail: envelope.id, class: envelope.class, at: now, recipients };
  }

  // ---- 投递 -----------------------------------------------------------

  #resolveEndpoint(mx) {
    if (this.endpoints) {
      const value = typeof this.endpoints === 'function' ? this.endpoints(mx) : this.endpoints.get(mx);
      if (value) return value;
    }
    const host = process.env.DRILL_SMTP_HOST ?? '127.0.0.1';
    const port = Number(process.env.DRILL_SMTP_PORT ?? 0);
    return { host, port };
  }

  async run({ mailId = null, dryRun = false } = {}) {
    if (this.running) throw new ServiceError('已有投递在进行', 'busy');
    this.running = true;
    try {
      if (this.dataLoader) await this.refresh(this.dataLoader);
      const targets = this.envelopes()
        .filter(envelope => mailId === null || envelope.id === mailId)
        // 显式点名某封信时允许重新核对；未点名时只跑仍打开的信封。
        .filter(envelope => mailId !== null || envelope.state === 'open');
      if (mailId !== null && !targets.length && !this.envelopes().some(item => item.id === mailId)) {
        throw new ServiceError('没有这封通知: ' + mailId, 'unknown_mail');
      }
      const results = [];
      for (const envelope of targets) {
        results.push(await this.#deliverEnvelope(envelope, { dryRun }));
      }
      if (!dryRun) await this.store.save();
      return { at: this.logicalNow(), envelopes: results };
    } finally {
      this.running = false;
    }
  }

  async #deliverEnvelope(envelope, { dryRun }) {
    const at = this.logicalNow() + 1;
    const views = this.#views();
    const states = this.recipientStates(envelope.id, views);
    const decisions = states.map(state => this.#decide(envelope, state, at));
    if (dryRun) {
      return {
        mail: envelope.id,
        class: envelope.class,
        dryRun: true,
        decisions: decisions.map(describeDecision),
        summary: summarize(states),
      };
    }
    this.store.setClock(at);
    const outcomes = [];
    for (const decision of decisions) {
      if (decision.action !== 'deliver') {
        if (decision.action === 'hold') {
          this.#setHold(envelope.id, decision.recipient, {
            code: decision.code ?? 'hold',
            reason: decision.reason ?? null,
            at,
            mx: decision.mx ?? null,
          });
        }
        outcomes.push(describeDecision(decision));
        continue;
      }
      const outcome = await this.#deliverRecipient(envelope, decision);
      if (outcome.action === 'delivered') {
        this.#setHold(envelope.id, decision.recipient, null);
      } else if (outcome.action === 'hold') {
        this.#setHold(envelope.id, decision.recipient, {
          code: outcome.code ?? 'hold',
          reason: outcome.reason ?? null,
          at: this.logicalNow(),
          mx: outcome.mx ?? null,
        });
      }
      outcomes.push(outcome);
    }
    const after = this.recipientStates(envelope.id);
    for (const state of after) this.#syncHold(envelope.id, state.recipient, state);
    const closed = after.every(state => state.status === 'delivered');
    this.#saveEnvelope({ ...envelope, state: closed ? 'complete' : 'open' });
    // 无论是否收口都落盘：等待原因本身就是要留给值班员看的记录。
    await this.store.save();
    return {
      mail: envelope.id,
      class: envelope.class,
      at: this.logicalNow(),
      decisions: outcomes,
      summary: summarize(after),
    };
  }

  #decide(envelope, state, at) {
    const address = state.recipient;
    if (state.status === 'delivered') {
      return { recipient: address, action: 'skip', code: 'already_delivered' };
    }
    // 待核实与回证冲突都不能自动重投。人工处置为“未投”时状态会变成
    // retryable，才允许按当前约定继续；处置为“待核实”则维持在这里。
    if (BLOCKING.has(state.status)) {
      return {
        recipient: address,
        action: 'hold',
        code: state.status === 'unresolved' ? 'receipt_conflict' : 'awaiting_receipt',
        reason: state.status === 'unresolved'
          ? '回证与事务对不上，需人工核对后才能处置'
          : '最后一笔事务没有最终应答，收件方可能已经接收；需核实或补登回证',
      };
    }
    if (state.status === 'rejected') {
      return {
        recipient: address,
        action: 'hold',
        code: 'rejected',
        reason: '收件端明确拒收，需人工处置',
      };
    }
    const route = planRoute(this.data, envelope.class, address, at);
    if (!route.ok) {
      return {
        recipient: address,
        action: 'hold',
        code: route.hold.code,
        reason: route.hold.message,
      };
    }
    // 静态观察只用于排序；受保护类别一律用 STARTTLS 尝试，只有本次连接
    // 的证书身份通过核对才发送信封。没有安全线路的最终判断在握手之后。
    return {
      recipient: address,
      action: 'deliver',
      route,
      candidates: route.candidates.map(describeCandidate),
    };
  }

  async #deliverRecipient(envelope, decision) {
    const address = decision.recipient;
    const route = decision.route;
    const ca = await this.pki.trustedCaPem();
    const ordered = [...route.candidates].sort((a, b) => {
      // 受保护类别优先已证明安全的线路；其余按 DNS 偏好顺序。
      if (route.protectedClass && a.secure !== b.secure) return a.secure ? -1 : 1;
      return a.preference - b.preference;
    });

    let hold = null;
    for (const candidate of ordered) {
      const endpoint = this.#resolveEndpoint(candidate.mx);
      if (!endpoint || !endpoint.port) {
        hold = {
          recipient: address,
          action: 'hold',
          code: 'no_endpoint',
          reason: '演练环境没有为 ' + candidate.mx + ' 配置收件端',
        };
        continue;
      }
      const attemptId = 'rt-' + randomUUID();
      const handshakeId = 'hk-' + randomUUID();
      const secure = route.protectedClass;
      let intentRecorded = false;
      let result;
      try {
        result = await deliverOnce({
          host: endpoint.host,
          port: endpoint.port,
          identity: candidate.mx,
          ca,
          secure,
          recipients: [address],
          mailClass: envelope.class,
          mailId: envelope.id,
          attemptId,
          timeoutMs: this.timeoutMs,
          beforeData: async info => {
            // 正文写出前落盘事务与本次连接握手，保证应答丢失后还能对上。
            const at = this.logicalNow() + 1;
            this.#appendHandshake({
              id: handshakeId,
              at,
              mx: candidate.mx,
              tls: info.tls === true,
              peer: info.peer ?? null,
              certValid: info.certValid === true && info.secureOk === true,
            });
            this.#appendAttempt({
              id: attemptId,
              at,
              mail: envelope.id,
              transport: handshakeId,
              mx: candidate.mx,
              recipients: [address],
              handshake: {
                tls: info.tls === true,
                peer: info.peer ?? null,
                certValid: info.certValid === true,
                secureOk: info.secureOk === true,
              },
            });
            this.store.setClock(at);
            // 先把事务与握手落盘，再写正文：即使进程在收到最终应答前退出，
            // 重新启动后也能看到这笔未完成的事务，不会把它当成没投过而重发。
            await this.store.save();
            intentRecorded = true;
          },
        });
      } catch (error) {
        result = { outcome: 'unreachable', code: null, detail: error.message, info: null };
      }

      if (!intentRecorded) {
        // 握手或信封阶段失败，没有发送正文；记录这条连接观察供后续核对，
        // 但它不是一次投递事务，不会出现在收件人的事务历史里。
        const info = result.info ?? {};
        this.#appendHandshake({
          id: handshakeId,
          at: this.logicalNow() + 1,
          mx: candidate.mx,
          tls: info.tls === true,
          peer: info.peer ?? null,
          certValid: info.certValid === true && info.secureOk === true,
        });
        // 受保护类别只有“本次连接证书身份与 MX 一致且链有效”才允许发信；
        // 握手看到了证书但身份不符/链无效时，保留具体原因，失真观察不当成安全。
        const identityRejected = result.outcome === 'tls_unverified' ||
          (info.tls === true && info.secureOk !== true);
        const noSecure = route.protectedClass && info.tls !== true;
        const code = noSecure ? 'no_secure_transport'
          : identityRejected ? 'tls_unverified'
            : result.outcome === 'permanent' ? 'rejected'
              : result.outcome === 'temporary' ? 'temporary' : 'unreachable';
        hold = {
          recipient: address,
          action: 'hold',
          code,
          reason: noSecure
            ? holdReason('no_secure_transport', {
              mailClass: envelope.class,
              domain: route.domain,
              at: route.at ?? 0,
            }).message
            : '没有发出正文: ' + (result.detail || '线路不可用'),
          mx: candidate.mx,
          candidates: [describeCandidate(candidate)],
        };
        // 受保护类别不会降级到明文线路。
        continue;
      }

      const response = this.#responseFor(envelope, address, candidate, attemptId, result);
      this.#appendResponse(response);
      this.store.setClock(response.at);
      await this.store.save();

      if (result.outcome === 'accepted') {
        return {
          recipient: address,
          action: 'delivered',
          attempt: attemptId,
          mx: candidate.mx,
          code: result.code,
          secure: result.info?.tls === true && result.info?.certValid === true &&
            result.info?.secureOk === true,
        };
      }
      if (result.outcome === 'lost_reply') {
        return {
          recipient: address,
          action: 'hold',
          attempt: attemptId,
          mx: candidate.mx,
          code: 'awaiting_receipt',
          reason: '正文已发送但没有拿到最终应答，收件方可能已经接收；' +
            '保留待核实，不自动换 MX 重投',
        };
      }
      if (result.outcome === 'permanent') {
        return {
          recipient: address,
          action: 'hold',
          attempt: attemptId,
          mx: candidate.mx,
          code: 'rejected',
          reason: '收件端明确拒收: ' + (result.response?.at(-1) ?? result.code),
        };
      }
      hold = {
        recipient: address,
        action: 'hold',
        attempt: attemptId,
        mx: candidate.mx,
        code: result.outcome === 'tls_failed' ? 'tls_unverified' : 'temporary',
        reason: '线路未完成投递: ' + (result.detail || (result.response?.at(-1) ?? result.code)),
      };
    }

    return hold ?? {
      recipient: address,
      action: 'hold',
      code: 'no_route',
      reason: '没有可用的合规线路',
    };
  }

  #appendAttempt(row) {
    if (this.store.logIds.has(row.id)) return;
    this.store.append({ kind: 'attempt', ...row });
  }

  #appendResponse(row) {
    if (this.store.logIds.has(row.id)) return;
    this.store.append({ kind: 'response', ...row });
  }

  #appendHandshake(row) {
    if (this.store.logIds.has(row.id)) return;
    this.store.append({ kind: 'transport', ...row });
  }

  #responseFor(envelope, address, candidate, attemptId, result) {
    const code = result.outcome === 'accepted' ? 'accepted'
      : result.outcome === 'permanent' ? 'rejected'
        : result.outcome === 'lost_reply' ? 'timeout'
          : 'temporary';
    return {
      id: 'rr-' + attemptId,
      at: this.logicalNow() + 1,
      mail: envelope.id,
      recipient: address,
      mx: candidate.mx,
      code,
      attempt: attemptId,
      detail: result.detail || (result.response?.at(-1) ?? null),
    };
  }

  // ---- 补登与人工处置 -------------------------------------------------

  /**
   * 补登伙伴回证。回证只更新它声称的那笔事务；编号、MX 或信封收件人对不上时
   * 仍然保留这条声明并标为待核对，绝不挪用到别的尝试上。
   */
  async recordReceipt({ mail, recipient, attempt, mx, code = 'confirmed', at = null }) {
    const envelope = this.#envelope(mail);
    const parsed = normalizeAddress(recipient);
    if (!parsed) throw new ServiceError('收件人格式无效', 'invalid_address');
    if (!envelope.recipients.includes(parsed.address)) {
      throw new ServiceError('收件人不在该通知信封中', 'recipient_not_in_envelope');
    }
    if (typeof mx !== 'string' || !normalizeHost(mx)) {
      throw new ServiceError('补登回证需要回证声称的 MX', 'missing_mx');
    }
    if (!['confirmed', 'accepted'].includes(code)) {
      throw new ServiceError('补登只接受 confirmed 或 accepted', 'invalid_code');
    }
    const attemptRow = this.attemptsView().find(row => row.id === attempt);
    if (!attemptRow) throw new ServiceError('没有这笔投递事务: ' + attempt, 'unknown_attempt');
    const when = Number.isInteger(at) ? at : Math.max(this.logicalNow(), attemptRow.at) + 1;
    if (when < attemptRow.at) {
      throw new ServiceError('回证时间早于事务时间', 'invalid_time');
    }
    const id = 'in-' + randomUUID();
    this.#appendResponse({
      id,
      at: when,
      mail,
      recipient: parsed.address,
      mx: normalizeHost(mx),
      code,
      attempt,
    });
    this.store.setClock(when);
    await this.store.save();
    const state = this.recipientStates(mail).find(item => item.recipient === parsed.address);
    this.#syncHold(mail, parsed.address, state);
    this.#saveEnvelope({
      ...envelope,
      state: this.recipientStates(mail).every(item => item.status === 'delivered')
        ? 'complete' : 'open',
    });
    await this.store.save();
    return {
      recorded: id,
      at: when,
      status: state.status,
      anomaly: state.anomalies.find(item => item.receipt.id === id) ?? null,
      review: state.review,
    };
  }

  /**
   * 值班员人工处置：
   *   delivered    确认已投递
   *   undelivered  明确未投，允许按当前约定重试
   *   awaiting     维持待核实
   * attempt 为空表示对该收件人的最新一笔事务负责。
   */
  async review({ mail, recipient, attempt = null, decision, note = '', operator = 'duty' }) {
    const envelope = this.#envelope(mail);
    const parsed = normalizeAddress(recipient);
    if (!parsed) throw new ServiceError('收件人格式无效', 'invalid_address');
    if (!envelope.recipients.includes(parsed.address)) {
      throw new ServiceError('收件人不在该通知信封中', 'recipient_not_in_envelope');
    }
    if (!['delivered', 'undelivered', 'awaiting'].includes(decision)) {
      throw new ServiceError('未知的人工处置: ' + decision, 'invalid_decision');
    }
    if (attempt !== null) {
      const exists = this.attemptsView().some(row =>
        row.id === attempt && row.mail === mail &&
        row.recipients.includes(parsed.address));
      if (!exists) throw new ServiceError('没有这笔投递事务: ' + attempt, 'unknown_attempt');
    }
    const state = this.recipientStates(mail).find(item => item.recipient === parsed.address);
    const latest = state.lastAttempt?.id ?? null;
    if (attempt !== null && latest !== attempt &&
        !state.attempts.some(row => row.id === attempt)) {
      throw new ServiceError('事务不属于该收件人', 'unknown_attempt');
    }
    const key = mail + '|' + parsed.address;
    this.store.state.reviews[key] = {
      decision,
      attempt: attempt ?? latest,
      note,
      operator,
      at: this.logicalNow() + 1,
    };
    this.store.setClock(this.logicalNow() + 1);
    const after = this.recipientStates(mail).find(item => item.recipient === parsed.address);
    this.#syncHold(mail, parsed.address, after);
    this.#saveEnvelope({
      ...envelope,
      state: this.recipientStates(mail).every(item => item.status === 'delivered')
        ? 'complete' : 'open',
    });
    await this.store.save();
    return { recipient: parsed.address, status: after.status, review: after.review };
  }

  /**
   * 从演练收件端取最终回证。收件端承认接收过、且能对应到本服务某笔事务的
   * 才写成回证。客户端自己丢掉的应答不算回证。
   */
  async pullReceipts(receiver, { mailId }) {
    const envelope = this.#envelope(mailId);
    const recorded = [];
    for (const delivery of receiver.deliveries) {
      if (delivery.outcome !== 'accepted' && delivery.outcome !== 'accepted_reply_lost') continue;
      const recipients = delivery.recipients.filter(recipient =>
        envelope.recipients.includes(recipient));
      for (const recipient of recipients) {
        // 收件端的回证只按它记录的这次事务标识对应，绝不按 MX 或时间猜。
        const attempt = delivery.attemptId
          ? this.store.rows('attempt').find(row =>
            row.id === delivery.attemptId &&
            row.mail === mailId &&
            row.recipients.includes(recipient))
          : null;
        if (!attempt) continue;
        // 回证要能对上那次事务的连接：MX、收件人与本次握手观察都必须一致。
        const handshake = this.#handshakeById(attempt.transport);
        const evidenceMatches = handshake &&
          normalizeHost(handshake.mx) === normalizeHost(delivery.mx) &&
          handshake.tls === (delivery.tls === true) &&
          normalizeHost(handshake.peer) === normalizeHost(delivery.peer) &&
          handshake.certValid === (delivery.certValid === true);
        if (!evidenceMatches) continue;
        const seen = this.responsesView().filter(row =>
          row.attempt === attempt.id && row.recipient === recipient);
        if (seen.some(row => row.code === 'accepted' || row.code === 'confirmed')) continue;
        // 收件端说接收了，但服务当时记的是明确拒收或临时失败：这是回证冲突，
        // 照实记录，交由人工核对，不直接改写。
        if (seen.some(row => row.code === 'rejected')) continue;
        const id = 'rc-' + attempt.id + '-' + recipient;
        if (this.store.logIds.has(id)) continue;
        this.#appendResponse({
          id,
          at: Math.max(this.logicalNow(), attempt.at) + 1,
          mail: mailId,
          recipient,
          mx: normalizeHost(delivery.mx),
          code: 'confirmed',
          attempt: attempt.id,
          // 收件端只按连接给回证；连接编号留在记录里供人工核对。
          connectionRef: delivery.connection,
        });
        recorded.push(id);
      }
    }
    if (recorded.length) {
      const after = this.recipientStates(mailId);
      for (const state of after) this.#syncHold(mailId, state.recipient, state);
      this.#saveEnvelope({
        ...envelope,
        state: after.every(state => state.status === 'delivered') ? 'complete' : 'open',
      });
      await this.store.save();
    }
    return recorded;
  }
}

function describeCandidate(candidate) {
  return {
    mx: candidate.mx,
    preference: candidate.preference,
    secure: candidate.secure,
    evidence: candidate.evidence
      ? {
        transport: candidate.evidence.id,
        tls: candidate.evidence.tls,
        peer: candidate.evidence.peer,
        certValid: candidate.evidence.certValid,
      }
      : null,
  };
}

function describeRecipient(state) {
  const delivered = state.delivered.at(-1) ?? null;
  return {
    recipient: state.recipient,
    status: state.status,
    source: state.source ?? null,
    lastAttempt: state.lastAttempt
      ? { id: state.lastAttempt.id, mx: state.lastAttempt.mx, at: state.lastAttempt.at }
      : null,
    lastResponse: state.lastResponse
      ? {
        id: state.lastResponse.id,
        at: state.lastResponse.at,
        code: state.lastResponse.code,
        mx: state.lastResponse.mx,
        attempt: state.lastResponse.attempt,
      }
      : null,
    deliveredBy: delivered
      ? {
        attempt: delivered.attempt.id,
        mx: delivered.attempt.mx,
        how: delivered.how,
        response: delivered.response.id,
      }
      : null,
    anomalies: state.anomalies.map(anomaly => ({
      attempt: anomaly.attempt.id,
      receipt: anomaly.receipt.id,
      reason: anomaly.reason,
      kind: anomaly.kind ?? null,
    })),
    duplicateRisk: state.duplicateRisk === true,
    review: state.review ?? null,
    hold: state.hold ?? null,
  };
}

export const STATUSES = ['delivered', 'awaiting', 'unresolved', 'retryable', 'rejected', 'queued'];

function summarize(states) {
  const summary = { total: states.length };
  for (const status of STATUSES) summary[status] = 0;
  for (const state of states) {
    if (Object.hasOwn(summary, state.status)) summary[state.status] += 1;
  }
  return summary;
}

function describeDecision(decision) {
  const result = {
    recipient: decision.recipient,
    action: decision.action,
    code: decision.code ?? null,
    reason: decision.reason ?? null,
  };
  if (decision.candidates) result.candidates = decision.candidates;
  return result;
}
