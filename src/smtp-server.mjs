// 模拟 SMTP 收件端。按 MX 身份与场景接收投递，逐个连接记录 TLS 握手、
// 信封收件人与最终应答，供投递班在收件端逐人核对。也是事后回证的来源。

import { createServer as createNetServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import { randomUUID } from 'node:crypto';

const DEFAULT_DATA_DELAY = 0;

class SmtpSession {
  constructor(receiver, socket, { secure }) {
    this.receiver = receiver;
    this.socket = socket;
    this.secure = secure;
    this.buffer = '';
    this.envelope = { from: null, recipients: [] };
    this.inData = false;
    this.dataLines = [];
    this.headers = {};
    this.conn = null;
    this.closed = false;
  }

  start({ greet = true } = {}) {
    this.socket.setEncoding('utf8');
    this.socket.on('data', chunk => this.onData(chunk));
    this.socket.on('error', () => {});
    this.socket.on('close', () => this.finish());
    // STARTTLS 之后继续同一条会话，不重新打招呼；客户端会直接发 EHLO。
    if (greet) this.write('220 ' + this.receiver.identity + ' drill ESMTP\r\n');
  }

  write(text) {
    if (!this.socket.destroyed) this.socket.write(text);
  }

  onData(chunk) {
    this.buffer += chunk;
    let index;
    while ((index = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, index).replace(/\r$/, '');
      this.buffer = this.buffer.slice(index + 1);
      this.onLine(line);
    }
  }

  onLine(line) {
    if (this.inData) {
      if (line === '.') {
        this.inData = false;
        this.headers = parseHeaders(this.dataLines);
        this.finishData();
      } else {
        this.dataLines.push(line);
      }
      return;
    }
    const parts = line.split(' ');
    const verb = String(parts[0] ?? '').toUpperCase();
    const rest = parts.slice(1).join(' ');
    const scenario = this.receiver.scenario;

    if (verb === 'EHLO') {
      const lines = ['250-' + this.receiver.identity + ' drill'];
      if (this.receiver.tlsAvailableNow() && !this.secure) lines.push('250-STARTTLS');
      lines.push('250-8BITMIME');
      lines.push('250 SIZE 1048576');
      this.write(lines.join('\r\n') + '\r\n');
      return;
    }
    if (verb === 'HELO') {
      this.write('250 ' + this.receiver.identity + '\r\n');
      return;
    }
    if (verb === 'STARTTLS') {
      if (!this.receiver.tlsAvailableNow() || this.secure) {
        this.write('503 5.5.1 STARTTLS 不可用\r\n');
        return;
      }
      this.write('220 2.0.0 可以开始 TLS\r\n');
      this.socket.removeAllListeners('data');
      this.socket.removeAllListeners('close');
      this.receiver.upgrade(this.socket);
      return;
    }
    if (verb === 'MAIL') {
      const match = /^FROM:\s*<([^>]*)>/i.exec(rest);
      this.envelope = { from: match ? match[1].toLowerCase() : '', recipients: [] };
      this.write('250 2.1.0 发件人已记录\r\n');
      return;
    }
    if (verb === 'RCPT') {
      const match = /^TO:\s*<([^>]*)>/i.exec(rest);
      const recipient = match ? match[1].toLowerCase() : '';
      if (scenario.rejectRecipients?.includes(recipient)) {
        this.write('550 5.1.1 收件人不存在\r\n');
        return;
      }
      this.envelope.recipients.push(recipient);
      const connection = this.ensureConnection();
      connection.envelopeRecipients.push(recipient);
      this.write('250 2.1.5 收件人已记录\r\n');
      return;
    }
    if (verb === 'DATA') {
      if (!this.envelope.recipients.length) {
        this.write('503 5.5.1 需要先登记收件人\r\n');
        return;
      }
      this.inData = true;
      this.write('354 结束数据以一个点行表示\r\n');
      return;
    }
    if (verb === 'RSET') {
      this.envelope = { from: null, recipients: [] };
      this.dataLines = [];
      this.headers = {};
      this.write('250 2.0.0 已重置\r\n');
      return;
    }
    if (verb === 'NOOP') {
      this.write('250 2.0.0 好的\r\n');
      return;
    }
    if (verb === 'QUIT') {
      this.write('221 2.0.0 再见\r\n');
      this.socket.end();
      return;
    }
    this.write('502 5.5.2 不支持的命令\r\n');
  }

  ensureConnection() {
    if (this.conn) return this.conn;
    const certificate = this.receiver.certificate;
    this.conn = {
      id: randomUUID(),
      mx: this.receiver.identity,
      secure: this.secure,
      peer: this.secure ? certificateIdentity(certificate) : null,
      certValid: this.secure ? this.receiver.certValid : false,
      openedAt: this.receiver.now(),
      envelopeRecipients: [],
      transactions: 0,
    };
    this.receiver.connections.push(this.conn);
    return this.conn;
  }

  finishData() {
    const scenario = this.receiver.nextScenario();
    const recipients = [...this.envelope.recipients];
    const connection = this.ensureConnection();
    connection.transactions += 1;
    const delivery = {
      connection: connection.id,
      // 客户端在正文头里写入的事务标识，是收件端回证对应事务的唯一依据。
      attemptId: this.headers['x-drill-attempt'] ?? null,
      mailId: this.headers['x-drill-mail'] ?? null,
      mx: this.receiver.identity,
      at: this.receiver.now(),
      recipients,
      tls: connection.secure,
      peer: connection.peer,
      certValid: connection.certValid,
      outcome: scenario.dropAfterAccept || scenario.silentAfterAccept
        ? 'accepted_reply_lost'
        : 'accepted',
    };
    this.receiver.deliveries.push(delivery);
    this.receiver.onDelivery?.(delivery);
    this.envelope = { from: null, recipients: [] };
    this.dataLines = [];
    this.headers = {};

    if (scenario.dropAfterAccept) {
      // 已经接收，但最后一条应答在链路上丢失。
      this.socket.destroy();
      return;
    }
    const delay = scenario.dataDelayMs ?? DEFAULT_DATA_DELAY;
    if (scenario.silentAfterAccept) {
      // 一直不回应，由客户端超时并自行断开。
      return;
    }
    const code = scenario.finalCode ?? 250;
    const send = () => {
      this.write(code + ' 2.0.0 已接收\r\n');
      this.socket.end();
    };
    if (delay > 0) setTimeout(send, delay).unref();
    else send();
  }

  finish() {
    if (this.closed) return;
    this.closed = true;
    this.receiver.sessionClosed?.(this.conn);
  }
}

function parseHeaders(lines) {
  const headers = {};
  for (const line of lines) {
    const index = line.indexOf(':');
    if (index <= 0) continue;
    const name = line.slice(0, index).trim().toLowerCase();
    const value = line.slice(index + 1).trim();
    if (!Object.hasOwn(headers, name)) headers[name] = value;
  }
  return headers;
}

function certificateIdentity(certificate) {
  const san = certificate.subjectAltName;
  if (san) {
    for (const part of san.split(',')) {
      const [kind, ...rest] = part.trim().split(':');
      if (kind === 'DNS' && rest.length) return rest.join(':').trim();
    }
  }
  const match = /(?:^|,)\s*CN=([^,]+)/.exec(certificate.subject ?? '');
  return match ? match[1].trim() : null;
}

/**
 * 启动一个模拟收件端。
 *
 * options.identity     收件端代表的 MX 身份
 * options.port         端口，0 表示随机
 * options.host         监听地址，默认 127.0.0.1
 * options.pki          演练 PKI（未给 credentials 时使用）
 * options.credentials  { key, cert } 固定凭据
 * options.starttls     是否在明文端口上提供 STARTTLS（默认 true）
 * options.scenario     收件行为：
 *   trusted           证书链有效（默认 true）
 *   expired           证书已过期
 *   certIdentity      证书上写别的身份
 *   starttls          false 时不提供 STARTTLS
 *   rejectRecipients  这些收件人返回 550
 *   finalCode         DATA 之后返回的最终代码（默认 250）
 *   dropAfterAccept   已接收但最后应答丢失
 *   silentAfterAccept 已接收但一直不回应
 *   dataDelayMs       接受后延迟多少毫秒再回应
 * options.now          逻辑时钟函数，用于记录观察时间
 */
export async function createReceiver(options) {
  const {
    identity,
    port = 0,
    host = '127.0.0.1',
    pki,
    credentials,
    starttls = true,
    scenario = {},
    now = () => 0,
  } = options;

  const cert = credentials ?? await pki.serverCredentials(
    scenario.certIdentity ?? identity,
    { trusted: scenario.trusted !== false, expired: scenario.expired === true },
  );
  const context = createSecureContext({ key: cert.key, cert: cert.cert });

  const receiver = {
    identity,
    scenario,
    deliveries: [],
    tlsAvailable: starttls && scenario.starttls !== false,
    /** 允许场景在等待期间更新 TLS 能力，例如备用线路重新提供 STARTTLS。 */
    setTlsAvailable(value) {
      receiver.tlsAvailable = value;
    },
    tlsAvailableNow() {
      return receiver.tlsAvailable;
    },
    certificate: cert.certificate,
    certValid: scenario.trusted !== false && scenario.expired !== true,
    connections: [],
    now,
    onDelivery: null,
    /**
     * 每次投递可以按 sequence 覆盖行为，用来模拟“第一次丢应答、第二次正常接收”。
     * sequence 只影响最终应答，RCPT 阶段的拒收仍然由 rejectRecipients 决定。
     */
    nextScenario() {
      if (!scenario.sequence?.length) return scenario;
      const index = receiver.deliveries.length;
      const override = scenario.sequence[Math.min(index, scenario.sequence.length - 1)];
      return { ...scenario, ...(override ?? {}) };
    },
    sessionClosed: null,
    upgrade(socket) {
      const secureSocket = new TLSSocket(socket, {
        isServer: true,
        secureContext: context,
      });
      secureSocket.on('error', () => {});
      secureSocket.on('secure', () => {
        const session = new SmtpSession(receiver, secureSocket, { secure: true });
        session.start({ greet: false });
      });
    },
    address() {
      return server.address();
    },
    get port() {
      return server.address().port;
    },
    close() {
      return new Promise(resolve => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };

  const server = createNetServer(socket => {
    const session = new SmtpSession(receiver, socket, { secure: false });
    session.start();
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  receiver.server = server;
  return receiver;
}
