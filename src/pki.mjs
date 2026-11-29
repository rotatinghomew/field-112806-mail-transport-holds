// 无外部依赖的演练 PKI：生成自签 CA 与由它签发的服务器证书。
// 证书身份用于模拟 SMTP 收件端在 TLS 握手中出示的 MX 身份。

import {
  X509Certificate,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign,
} from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const PRIME256V1 = '1.2.840.10045.3.1.7';
const COMMON_NAME = '2.5.4.3';
const BASIC_CONSTRAINTS = '2.5.29.19';
const KEY_USAGE = '2.5.29.15';
const SUBJECT_ALT_NAME = '2.5.29.17';
const EXTENDED_KEY_USAGE = '2.5.29.37';
const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';

function lengthOf(count) {
  if (count < 0x80) return Buffer.from([count]);
  const bytes = [];
  let value = count;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value = Math.floor(value / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), lengthOf(content.length), content]);
}

const sequence = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
const octetString = buffer => tlv(0x04, buffer);
const utf8String = text => tlv(0x0c, Buffer.from(text, 'utf8'));
const bitString = (buffer, unused = 0) =>
  tlv(0x03, Buffer.concat([Buffer.from([unused]), buffer]));
const booleanTrue = () => tlv(0x01, Buffer.from([0xff]));
const context = (number, content, constructed = false) =>
  tlv((constructed ? 0xa0 : 0x80) | number, content);

function integerFrom(value) {
  let buffer;
  if (Buffer.isBuffer(value)) {
    buffer = value;
  } else {
    const bytes = [];
    let current = value;
    if (current === 0) bytes.push(0);
    while (current > 0) {
      bytes.unshift(current & 0xff);
      current = Math.floor(current / 256);
    }
    buffer = Buffer.from(bytes);
  }
  // DER INTEGER 必须是最短编码：去掉高位多余的 0x00，但保留唯一一个 0。
  let start = 0;
  while (start < buffer.length - 1 && buffer[start] === 0) start += 1;
  buffer = buffer.subarray(start);
  // 最高位为 1 时必须补一个 0x00，避免被解释成负数。
  if (buffer[0] & 0x80) buffer = Buffer.concat([Buffer.from([0]), buffer]);
  return tlv(0x02, buffer);
}

function objectId(text) {
  const parts = text.split('.').map(BigInt);
  const first = Number(parts[0] * 40n + parts[1]);
  const bytes = [first];
  for (let index = 2; index < parts.length; index += 1) {
    let value = parts[index];
    const chunk = [Number(value & 0x7fn)];
    value >>= 7n;
    while (value > 0n) {
      chunk.unshift(Number(value & 0x7fn) | 0x80);
      value >>= 7n;
    }
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
}

function utcTime(date) {
  const pad = value => String(value).padStart(2, '0');
  const text = pad(date.getUTCFullYear() % 100) +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) + 'Z';
  return tlv(0x17, Buffer.from(text, 'ascii'));
}

function distinguishedName(commonName) {
  return sequence(set(sequence(objectId(COMMON_NAME), utf8String(commonName))));
}

function extension(id, critical, value) {
  const parts = [objectId(id)];
  if (critical) parts.push(booleanTrue());
  parts.push(octetString(value));
  return sequence(...parts);
}

function authorityKeyUsage() {
  // keyCertSign 与 cRLSign：位 5、6，末字节剩 1 个未用位。
  return bitString(Buffer.from([0x06]), 1);
}

function serverKeyUsage() {
  // digitalSignature 与 keyEncipherment：位 0、2，末字节剩 5 个未用位。
  return bitString(Buffer.from([0xa0]), 5);
}

function subjectAltName(host) {
  return sequence(tlv(0x82, Buffer.from(host, 'ascii')));
}

function certificateDer({
  subject,
  issuer,
  publicKeyDer,
  signerKey,
  notBefore,
  notAfter,
  extensions,
}) {
  const algorithm = sequence(objectId(ECDSA_WITH_SHA256));
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;
  if (serial.every(byte => byte === 0)) serial[0] = 1;

  const tbs = sequence(
    context(0, integerFrom(2), true),
    integerFrom(serial),
    algorithm,
    distinguishedName(issuer),
    sequence(utcTime(notBefore), utcTime(notAfter)),
    distinguishedName(subject),
    publicKeyDer,
    context(3, sequence(...extensions), true),
  );
  const signature = sign('sha256', tbs, signerKey);
  return sequence(tbs, algorithm, bitString(signature));
}

function toPem(der, label) {
  const body = der.toString('base64').match(/.{1,64}/g).join('\n');
  return '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----\n';
}

function newKeyPair() {
  const pair = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return {
    publicKeyDer: pair.publicKey,
    privateKey: pair.privateKey,
  };
}

function issuerExtensions() {
  return [
    extension(BASIC_CONSTRAINTS, true, sequence(booleanTrue(), integerFrom(0))),
    extension(KEY_USAGE, true, authorityKeyUsage()),
  ];
}

function leafExtensions(identity, { expired }) {
  const extensions = [
    extension(BASIC_CONSTRAINTS, true, sequence()),
    extension(KEY_USAGE, true, serverKeyUsage()),
    extension(SUBJECT_ALT_NAME, false, subjectAltName(identity)),
    extension(EXTENDED_KEY_USAGE, false, sequence(objectId(SERVER_AUTH))),
  ];
  if (expired) {
    // 过期证书仍带正确身份，用来模拟证书链或有效期不被接受。
  }
  return extensions;
}

async function writeAtomic(path, contents) {
  const temp = path + '.' + process.pid + '.tmp';
  await writeFile(temp, contents);
  await rename(temp, path);
}

async function readFileIfPresent(path) {
  try {
    return await readFile(path, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export class DrillPki {
  constructor(directory) {
    this.directory = directory;
    this.authorities = new Map();
    this.leaves = new Map();
    this.ready = null;
  }

  async init() {
    if (!this.ready) {
      this.ready = (async () => {
        await mkdir(this.directory, { recursive: true });
        for (const name of ['drill-ca', 'rogue-ca']) {
          this.authorities.set(name, await this.#loadAuthority(name));
        }
      })();
    }
    await this.ready;
    return this;
  }

  async #loadAuthority(name) {
    const directory = join(this.directory, name);
    await mkdir(directory, { recursive: true });
    const certPath = join(directory, 'cert.pem');
    const keyPath = join(directory, 'key.pem');
    // 两个进程可能同时初始化：只由先到者写盘，另一个等待并读取。
    // 同一进程内并发的 init 也共享同一个 promise，不会同时读半成品。
    return this.#exclusive(directory, async () => {
      for (let attempt = 0; attempt < 10; attempt += 1) {
        const certPem = await readFileIfPresent(certPath);
        const keyPem = await readFileIfPresent(keyPath);
        if (!certPem || !keyPem) break;
        try {
          const certificate = new X509Certificate(certPem);
          return {
            name,
            commonName: name + '.drill.invalid',
            certificate,
            pem: certPem,
            privateKey: createPrivateKey(keyPem),
          };
        } catch {
          // 读到了写到一半的文件；稍等再看，仍不行才重新生成。
          await new Promise(resolve => setTimeout(resolve, 10));
        }
      }
      const pair = newKeyPair();
      const key = createPrivateKey(pair.privateKey);
      const notBefore = new Date(Date.now() - 86400000);
      const notAfter = new Date(Date.UTC(2048, 11, 31, 23, 59, 59));
      const der = certificateDer({
        subject: name + '.drill.invalid',
        issuer: name + '.drill.invalid',
        publicKeyDer: pair.publicKeyDer,
        signerKey: key,
        notBefore,
        notAfter,
        extensions: issuerExtensions(),
      });
      const certPem = toPem(der, 'CERTIFICATE');
      await writeAtomic(keyPath, pair.privateKey);
      await writeAtomic(certPath, certPem);
      return {
        name,
        commonName: name + '.drill.invalid',
        certificate: new X509Certificate(certPem),
        pem: certPem,
        privateKey: key,
      };
    });
  }

  /** 目录级的简单互斥；用于同一状态目录被两个进程同时使用的场景。 */
  async #exclusive(directory, task) {
    const lockPath = join(directory, '.lock');
    for (let attempt = 0; attempt < 100; attempt += 1) {
      try {
        await writeFile(lockPath, String(process.pid), { flag: 'wx' });
        try {
          return await task();
        } finally {
          await rm(lockPath, { force: true });
        }
      } catch (error) {
        if (error.code === 'ENOENT') {
          // 目录可能被并行清理；重建后重试。
          await mkdir(directory, { recursive: true });
          continue;
        }
        if (error.code !== 'EEXIST') throw error;
        let stale = false;
        try {
          const pid = Number(await readFile(lockPath, 'utf8'));
          if (!Number.isInteger(pid) || pid <= 0) stale = true;
          else {
            try {
              process.kill(pid, 0);
            } catch {
              stale = true;
            }
          }
        } catch {
          stale = true;
        }
        if (stale) {
          await rm(lockPath, { force: true });
          continue;
        }
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    }
    throw new Error('无法获得 ' + directory + ' 的锁');
  }

  async trustedCaPem() {
    await this.init();
    return this.authorities.get('drill-ca').pem;
  }

  /**
   * 取某个身份的服务器凭据。trusted=false 时由演练外的 CA 签发，
   * expired=true 时有效期落在过去。
   */
  async serverCredentials(identity, { trusted = true, expired = false } = {}) {
    await this.init();
    const key = [identity, trusted ? 'trusted' : 'rogue', expired ? 'expired' : 'current']
      .join('|');
    if (this.leaves.has(key)) return this.leaves.get(key);
    const authority = this.authorities.get(trusted ? 'drill-ca' : 'rogue-ca');
    const pair = newKeyPair();
    const notBefore = expired
      ? new Date(Date.UTC(2020, 0, 1))
      : new Date(Date.now() - 86400000);
    const notAfter = expired
      ? new Date(Date.UTC(2021, 0, 1))
      : new Date(Date.UTC(2048, 11, 31, 23, 59, 59));
    const der = certificateDer({
      subject: identity,
      issuer: authority.commonName,
      publicKeyDer: pair.publicKeyDer,
      signerKey: authority.privateKey,
      notBefore,
      notAfter,
      extensions: leafExtensions(identity, { expired }),
    });
    const pem = toPem(der, 'CERTIFICATE');
    const credentials = {
      key: pair.privateKey,
      cert: pem,
      certificate: new X509Certificate(pem),
    };
    this.leaves.set(key, credentials);
    return credentials;
  }
}

export function identityOf(certificate) {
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
 * 校验服务器证书：是否由演练 CA 签发、是否在有效期内、身份是否等于目标 MX。
 * 只用于演练环境。
 */
export function evaluateCertificate(certificate, caCertificate, expectedIdentity, now = new Date()) {
  const peer = identityOf(certificate);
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
  return {
    peer,
    chainValid,
    withinValidity,
    certValid: chainValid && withinValidity,
    identityMatches: peer === expectedIdentity,
  };
}
