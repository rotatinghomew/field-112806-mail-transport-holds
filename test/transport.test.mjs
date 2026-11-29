import test from 'node:test';
import assert from 'node:assert/strict';
import { DrillPki, evaluateCertificate, identityOf } from '../src/pki.mjs';
import { deliverOnce } from '../src/smtp-client.mjs';
import { createReceiver } from '../src/smtp-server.mjs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';

async function pkiFor(t) {
  const directory = await mkdtemp(join(tmpdir(), 'drill-tls-'));
  t.after(async () => { await rm(directory, { recursive: true, force: true }); });
  const pki = new DrillPki(directory);
  await pki.init();
  return pki;
}

test('自签演练 CA 的证书身份与链校验可用', async t => {
  const pki = await pkiFor(t);
  const creds = await pki.serverCredentials('mx.example.test');
  const ca = new X509Certificate(await pki.trustedCaPem());
  assert.equal(identityOf(creds.certificate), 'mx.example.test');
  assert.equal(evaluateCertificate(creds.certificate, ca, 'mx.example.test').certValid, true);
  assert.equal(evaluateCertificate(creds.certificate, ca, 'mx.example.test').identityMatches, true);
  assert.equal(evaluateCertificate(creds.certificate, ca, 'other.test').identityMatches, false);

  const rogue = await pki.serverCredentials('mx.example.test', { trusted: false });
  assert.equal(evaluateCertificate(rogue.certificate, ca, 'mx.example.test').chainValid, false);
  const expired = await pki.serverCredentials('mx.example.test', { expired: true });
  assert.equal(evaluateCertificate(expired.certificate, ca, 'mx.example.test').certValid, false);
});

test('STARTTLS 在同一连接上升级，握手后才允许发信封', async t => {
  const pki = await pkiFor(t);
  const receiver = await createReceiver({ identity: 'mx1.hotel.test', pki });
  t.after(() => receiver.close());
  const ca = await pki.trustedCaPem();

  const result = await deliverOnce({
    host: '127.0.0.1',
    port: receiver.port,
    identity: 'mx1.hotel.test',
    ca,
    secure: true,
    recipients: ['first@hotel.test'],
    mailClass: 'private',
    mailId: 'dispatch',
    attemptId: 'probe-1',
    timeoutMs: 2000,
  });
  assert.equal(result.outcome, 'accepted');
  assert.equal(result.info.tls, true);
  assert.equal(result.info.peer, 'mx1.hotel.test');
  assert.equal(receiver.deliveries.length, 1);
  assert.equal(receiver.deliveries[0].tls, true);
  assert.equal(receiver.deliveries[0].attemptId, 'probe-1');
});

test('证书身份不符时握手后立即断开，不发送任何信封命令', async t => {
  const pki = await pkiFor(t);
  const receiver = await createReceiver({
    identity: 'mx2.hotel.test',
    pki,
    scenario: { certIdentity: 'mx.other.test' },
  });
  t.after(() => receiver.close());
  const ca = await pki.trustedCaPem();

  const result = await deliverOnce({
    host: '127.0.0.1',
    port: receiver.port,
    identity: 'mx2.hotel.test',
    ca,
    secure: true,
    recipients: ['first@hotel.test'],
    mailClass: 'private',
    mailId: 'dispatch',
    attemptId: 'probe-2',
    timeoutMs: 2000,
  });
  assert.equal(result.outcome, 'tls_unverified');
  assert.equal(result.info.tls, true);
  assert.equal(result.info.peer, 'mx.other.test');
  // 链本身有效，但身份不是本次要连的 MX；两者必须分开看。
  assert.equal(result.info.certValid, true);
  assert.equal(result.info.identityMatches, false);
  assert.equal(result.info.secureOk, false);
  assert.equal(receiver.deliveries.length, 0);
  assert.equal(receiver.connections.length, 0);
});

test('收件端拒绝 STARTTLS 时不降级为明文发送', async t => {
  const pki = await pkiFor(t);
  const receiver = await createReceiver({
    identity: 'mx2.hotel.test',
    pki,
    scenario: { starttls: false },
  });
  t.after(() => receiver.close());
  const ca = await pki.trustedCaPem();

  const result = await deliverOnce({
    host: '127.0.0.1',
    port: receiver.port,
    identity: 'mx2.hotel.test',
    ca,
    secure: true,
    recipients: ['first@hotel.test'],
    mailClass: 'private',
    mailId: 'dispatch',
    attemptId: 'probe-3',
    timeoutMs: 2000,
  });
  assert.notEqual(result.outcome, 'accepted');
  assert.equal(result.info.tls, false);
  assert.equal(receiver.deliveries.length, 0);
});

test('正文之后丢应答被识别为应答丢失，而不是未投或拒收', async t => {
  const pki = await pkiFor(t);
  const receiver = await createReceiver({
    identity: 'mx.college.test',
    pki,
    scenario: { dropAfterAccept: true },
  });
  t.after(() => receiver.close());
  const ca = await pki.trustedCaPem();

  const result = await deliverOnce({
    host: '127.0.0.1',
    port: receiver.port,
    identity: 'mx.college.test',
    ca,
    secure: true,
    recipients: ['second@college.test'],
    mailClass: 'private',
    mailId: 'dispatch',
    attemptId: 'probe-4',
    timeoutMs: 2000,
  });
  assert.equal(result.outcome, 'lost_reply');
  assert.equal(receiver.deliveries.length, 1);
  assert.equal(receiver.deliveries[0].outcome, 'accepted_reply_lost');
  assert.equal(receiver.deliveries[0].attemptId, 'probe-4');
});

test('RCPT 阶段的明确拒收不会写出正文', async t => {
  const pki = await pkiFor(t);
  const receiver = await createReceiver({
    identity: 'mx.school.test',
    pki,
    scenario: { rejectRecipients: ['lab@school.test'] },
  });
  t.after(() => receiver.close());
  const ca = await pki.trustedCaPem();

  const result = await deliverOnce({
    host: '127.0.0.1',
    port: receiver.port,
    identity: 'mx.school.test',
    ca,
    secure: false,
    recipients: ['lab@school.test'],
    mailClass: 'routine',
    mailId: 'stock',
    attemptId: 'probe-5',
    timeoutMs: 2000,
  });
  assert.equal(result.outcome, 'permanent');
  assert.equal(result.code, 550);
  assert.equal(receiver.deliveries.length, 0);
});
