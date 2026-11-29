// 最小 SMTP 客户端。每个事务一条连接；命令与应答按 SMTP 行协议处理。
// 客户端只汇报收件端当场说了什么、握手看到了什么身份，不替对方推断。

import { connect as netConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { identityOf } from './pki.mjs';

const MAX_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT = 10000;

class SmtpProtocolError extends Error {
  constructor(message, response) {
    super(message);
    this.name = 'SmtpProtocolError';
    this.response = response;
  }
}

class LineReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = '';
    this.pending = [];
    this.waiters = [];
    this.failure = null;
    socket.setEncoding('utf8');
    this.onData = chunk => this.#data(chunk);
    this.onError = error => this.fail(error);
    this.onClose = () => this.fail(new Error('SMTP 连接已关闭'));
    socket.on('data', this.onData);
    socket.on('error', this.onError);
    socket.on('close', this.onClose);
  }

  #data(chunk) {
    this.buffer += chunk;
    if (this.buffer.length > MAX_RESPONSE_BYTES) {
      this.fail(new Error('SMTP 应答过长'));
      return;
    }
    let index;
    while ((index = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, index).replace(/\r$/, '');
      this.buffer = this.buffer.slice(index + 1);
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(line);
      else this.pending.push(line);
    }
  }

  fail(error) {
    if (!this.failure) this.failure = error;
    while (this.waiters.length) this.waiters.shift().reject(error);
  }

  next(timeoutMs) {
    if (this.pending.length) return Promise.resolve(this.pending.shift());
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        this.waiters = this.waiters.filter(item => item !== waiter);
        this.fail(new Error('SMTP 应答超时'));
        reject(new Error('SMTP 应答超时'));
      }, timeoutMs);
      // 把计时器绑在 waiter 上，正常拿到行时清掉。
      const originalResolve = waiter.resolve;
      waiter.resolve = line => {
        clearTimeout(waiter.timer);
        originalResolve(line);
      };
      this.waiters.push(waiter);
    });
  }

  async reply(timeoutMs = DEFAULT_TIMEOUT) {
    const lines = [];
    for (;;) {
      const line = await this.next(timeoutMs);
      lines.push(line);
      const match = /^(\d{3})([ -])(.*)$/.exec(line);
      if (!match) throw new Error('无法解析 SMTP 应答: ' + JSON.stringify(line));
      if (match[2] === ' ') return { code: Number(match[1]), lines };
      if (lines.length > 100) throw new Error('SMTP 应答行数过多');
    }
  }

  detach() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('error', this.onError);
    this.socket.removeListener('close', this.onClose);
  }
}

function connectPlain({ host, port, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('连接超时'));
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once('error', error => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function upgradeTls({ socket, servername, ca, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const pending = tlsConnect({
      socket,
      servername,
      ca,
      rejectUnauthorized: false,
    });
    const timer = setTimeout(() => {
      pending.destroy();
      reject(new Error('TLS 握手超时'));
    }, timeoutMs);
    pending.once('secureConnect', () => {
      clearTimeout(timer);
      resolve(pending);
    });
    pending.once('error', error => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function inspectCertificate(certificate, caPem, expectedIdentity, now = new Date()) {
  if (!certificate) {
    return { peer: null, certValid: false };
  }
  const caCertificate = new X509Certificate(caPem);
  let chainValid = false;
  try {
    chainValid = certificate.checkIssued(caCertificate) &&
      certificate.verify(caCertificate.publicKey);
  } catch {
    chainValid = false;
  }
  const from = new Date(certificate.validFrom);
  const to = new Date(certificate.validTo);
  const withinValidity = from <= now && now <= to;
  const peer = identityOf(certificate);
  return {
    peer,
    certValid: chainValid && withinValidity,
    chainValid,
    withinValidity,
    identityMatches: peer === expectedIdentity,
  };
}

/**
 * 打开一条到某个 MX 的 SMTP 会话。secure=true 时在同一 TCP 连接上执行 STARTTLS，
 * 并把握手中的证书身份与实际 MX 核对；核对不过不会发送任何信封命令。
 *
 * 返回 { send, info, close }。send() 之前没有发出 MAIL/RCPT/DATA。
 */
export async function openSmtpSession({
  host,
  port,
  identity,
  ca,
  secure = false,
  timeoutMs = DEFAULT_TIMEOUT,
}) {
  const info = {
    connected: false,
    tls: false,
    peer: null,
    certValid: false,
    secureOk: !secure,
    detail: '',
  };
  let socket = await connectPlain({ host, port, timeoutMs });
  info.connected = true;
  let reader = new LineReader(socket);
  const close = () => {
    reader.detach();
    if (!socket.destroyed) socket.destroy();
  };
  const fail = (message, response = null, outcome = null) => {
    const error = new SmtpProtocolError(message, response);
    error.info = { ...info };
    if (outcome) error.outcome = outcome;
    close();
    throw error;
  };
  const ehlo = async () => {
    try {
      return await command(reader, socket, 'EHLO drill.coop.invalid', [250], timeoutMs);
    } catch (error) {
      if (error.response?.code === 500 || error.response?.code === 502) {
        return command(reader, socket, 'HELO drill.coop.invalid', [250], timeoutMs);
      }
      throw error;
    }
  };

  const greeting = await reader.reply(timeoutMs);
  if (greeting.code !== 220) {
    fail('收件端没有给出 220 问候', greeting);
  }
  await ehlo();

  if (secure) {
    let ready;
    try {
      ready = await command(reader, socket, 'STARTTLS', [220], timeoutMs);
    } catch (error) {
      fail(error.message, error.response);
    }
    if (ready.code !== 220) fail('收件端拒绝 STARTTLS', ready);
    reader.detach();
    let tlsSocket;
    try {
      tlsSocket = await upgradeTls({ socket, servername: identity, ca, timeoutMs });
    } catch (error) {
      info.detail = 'TLS 握手失败: ' + error.message;
      fail(info.detail);
    }
    socket = tlsSocket;
    const certificate = socket.getPeerX509Certificate();
    const inspection = inspectCertificate(certificate, ca, identity);
    info.tls = true;
    info.peer = inspection.peer;
    info.certValid = inspection.certValid;
    info.chainValid = inspection.chainValid;
    info.withinValidity = inspection.withinValidity;
    info.identityMatches = inspection.identityMatches;
    info.secureOk = inspection.certValid && inspection.identityMatches;
    if (!info.secureOk) {
      info.detail = '证书身份 ' + String(inspection.peer) + ' 与 MX ' + identity +
        ' 不一致或证书链无效';
      // 握手成功了，但证书身份不成立：这与“连不上”不同，单独标注。
      fail(info.detail, null, 'tls_unverified');
    }
    reader = new LineReader(socket);
    await ehlo();
  }

  /**
   * 发送信封与内容。错误区分阶段：
   *   phase='envelope'  还没有发送正文，换线路不会造成重复投递；
   *   phase='reply'     正文已经发送，应答丢失时收件方可能已经接收。
   */
  const send = async ({ mailFrom, recipients, mailId, mailClass, attemptId, beforeData }) => {
    let response;
    try {
      response = await command(reader, socket, 'MAIL FROM:<' + mailFrom + '>', [250], timeoutMs);
      for (const recipient of recipients) {
        await command(reader, socket, 'RCPT TO:<' + recipient + '>', [250, 251], timeoutMs);
      }
      await command(reader, socket, 'DATA', [354], timeoutMs);
    } catch (error) {
      // 信封阶段失败，正文没有写出，换线路不会造成重复投递。
      error.phase = 'envelope';
      throw error;
    }
    // 此时正文即将写出。先把事务意图交给上层落盘，再写正文，
    // 这样即使最后一条应答丢失，事后也能对上是哪一笔事务。
    if (beforeData) await beforeData();
    // 内容只用模拟标识，不放真实邮件正文。
    const headers = [
      'From: <' + mailFrom + '>',
      'To: <' + recipients.join('>, <') + '>',
      'Subject: [drill] ' + mailId,
      'Message-ID: <' + mailId + '@coop.drill.invalid>',
      'X-Drill-Mail: ' + mailId,
      'X-Drill-Class: ' + mailClass,
      'X-Drill-Attempt: ' + attemptId,
      '',
    ];
    try {
      socket.write(headers.join('\r\n') + '\r\n.\r\n');
      return await reader.reply(timeoutMs);
    } catch (error) {
      // 正文已经写出，收件方可能已经接收。
      error.phase = 'reply';
      throw error;
    }
  };

  return { info, send, close };
}

async function command(reader, socket, text, expect, timeoutMs) {
  socket.write(text + '\r\n');
  const response = await reader.reply(timeoutMs);
  if (!expect.includes(response.code)) {
    throw new SmtpProtocolError('SMTP ' + text.split(' ')[0] + ' 得到 ' + response.code, response);
  }
  return response;
}

function resultFromError(info, error) {
  if (error instanceof SmtpProtocolError && error.response) {
    return {
      outcome: error.response.code >= 500 ? 'permanent' : 'temporary',
      code: error.response.code,
      response: error.response.lines,
      detail: error.message,
      info,
    };
  }
  return {
    outcome: error.outcome ?? 'unreachable',
    code: null,
    response: null,
    detail: error.message,
    info,
  };
}

/**
 * 执行一次完整投递事务。beforeSend 在握手完成、信封命令之前调用，
 * 供上层先把事务意图落盘；beforeSend 抛错则不会发送任何内容。
 */
export async function deliverOnce(options) {
  const {
    host, port, identity, ca,
    mailFrom = 'postmaster@coop.drill.invalid',
    recipients, mailClass, mailId, attemptId,
    secure = false,
    timeoutMs = DEFAULT_TIMEOUT,
    beforeData,
  } = options;

  let session;
  try {
    session = await openSmtpSession({ host, port, identity, ca, secure, timeoutMs });
  } catch (error) {
    // 握手阶段的错误带握手观察到的那部分信息，避免把失败线路写成已加密。
    const info = error.info ?? {
      connected: true,
      tls: false,
      peer: null,
      certValid: false,
      secureOk: false,
    };
    return resultFromError(info, error);
  }

  const { info, send, close } = session;
  try {
    const response = await send({
      mailFrom, recipients, mailId, mailClass, attemptId,
      beforeData: beforeData ? () => beforeData(info) : null,
    });
    const code = response.code;
    return {
      outcome: code >= 200 && code < 300 ? 'accepted'
        : code >= 500 ? 'permanent' : 'temporary',
      code,
      response: response.lines,
      detail: '',
      info,
      sent: true,
    };
  } catch (error) {
    const base = resultFromError(info, error);
    if (error instanceof SmtpProtocolError && error.response) {
      const code = error.response.code;
      base.outcome = code >= 500 ? 'permanent' : 'temporary';
    }
    if (!(error instanceof SmtpProtocolError) && /超时|关闭|EPIPE|ECONNRESET/.test(error.message)) {
      // 只有正文已经写出后的应答丢失才可能是“已接收但没回话”。
      // 信封阶段的连接问题没有发送正文，收件方不可能已经收到。
      base.outcome = error.phase === 'reply' ? 'lost_reply' : 'temporary';
      base.phase = error.phase ?? 'handshake';
    }
    return base;
  } finally {
    close();
  }
}
