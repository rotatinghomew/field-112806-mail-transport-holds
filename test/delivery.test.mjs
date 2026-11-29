import test from 'node:test';
import assert from 'node:assert/strict';
import { sandbox, endpointsFor, withoutResponse } from './helpers.mjs';

test('受保护通知只走当前约定允许且握手验证过的线路', async t => {
  const box = await sandbox(t);
  const mx2 = await box.open('mx2.hotel.test');
  const service = await box.service({ endpoints: endpointsFor([mx2]) });
  await service.addMail({ id: 'arrival', class: 'private', recipients: ['ops@hotel.test'] });

  const result = await service.run({ mailId: 'arrival' });
  const decision = result.envelopes[0].decisions[0];
  assert.equal(decision.action, 'delivered');
  assert.equal(decision.mx, 'mx2.hotel.test');
  assert.equal(decision.secure, true);

  assert.equal(mx2.deliveries.length, 1);
  assert.equal(mx2.deliveries[0].tls, true);
  assert.equal(mx2.deliveries[0].peer, 'mx2.hotel.test');
  assert.deepEqual(mx2.deliveries[0].recipients, ['ops@hotel.test']);
});

test('证书身份不匹配的 MX 不会收到受保护收件人的正文', async t => {
  const box = await sandbox(t);
  const mx2 = await box.open('mx2.hotel.test', { certIdentity: 'mx.other.test' });
  const service = await box.service({ endpoints: endpointsFor([mx2]) });
  await service.addMail({ id: 'arrival', class: 'private', recipients: ['ops@hotel.test'] });

  const result = await service.run({ mailId: 'arrival' });
  const decision = result.envelopes[0].decisions[0];
  assert.equal(decision.action, 'hold');
  assert.equal(decision.code, 'tls_unverified');
  // 收件端什么正文都没收到，信封收件人也没有登记。
  assert.equal(mx2.deliveries.length, 0);
  assert.equal(mx2.connections.length, 0);
  const audit = service.audit('arrival');
  assert.equal(audit.recipients[0].attempts.length, 0);
  // 握手观察仍然留在运行时记录里，值班员能看到它为什么不合格。
  const handshakes = service.store.rows('transport');
  assert.equal(handshakes.length, 1);
  assert.equal(handshakes[0].tls, true);
  assert.equal(handshakes[0].peer, 'mx.other.test');
  assert.equal(handshakes[0].certValid, false);
});

test('受保护收件人没有安全线路时留下等待原因，不影响同信其他收件人', async t => {
  const box = await sandbox(t);
  const hotel = await box.open('mx1.hotel.test');
  const college = await box.open('mx.college.test', { starttls: false });
  const service = await box.service({
    endpoints: endpointsFor([hotel, college]),
    timeoutMs: 1000,
  });
  // 固定在 10 时：hotel.test 两个 MX 都还没被撤下，mx1 有已验证 TLS。
  service.pinClock(10);
  await service.addMail({
    id: 'arrival-mixed',
    class: 'private',
    recipients: ['safe@hotel.test', 'unsafe@college.test'],
  });

  const result = await service.run({ mailId: 'arrival-mixed' });
  const byRecipient = new Map(
    result.envelopes[0].decisions.map(item => [item.recipient, item]),
  );
  const safe = byRecipient.get('safe@hotel.test');
  const unsafe = byRecipient.get('unsafe@college.test');
  // 同信里 hotel 有可用安全线路，college 没有；不能因为有人等待就拦住另一个人。
  assert.equal(safe.action, 'delivered');
  assert.equal(safe.mx, 'mx1.hotel.test');
  assert.equal(unsafe.action, 'hold');
  assert.equal(unsafe.code, 'no_secure_transport');
  assert.match(unsafe.reason, /没有可供/);
  assert.equal(hotel.deliveries.length, 1);
  assert.equal(college.deliveries.length, 0);
});

test('常规通知可以走约定允许的线路，不要求加密', async t => {
  const box = await sandbox(t);
  const school = await box.open('mx.school.test');
  const service = await box.service({
    endpoints: endpointsFor([school]),
  });
  await service.addMail({ id: 'routine-drop', class: 'routine', recipients: ['lab@school.test'] });

  const result = await service.run({ mailId: 'routine-drop' });
  const lab = result.envelopes[0].decisions[0];
  assert.equal(lab.action, 'delivered');
  assert.equal(school.deliveries.length, 1);
  assert.equal(school.deliveries[0].tls, false);
});

test('已经确认送达的收件人不会被重投', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test');
  const service = await box.service({ endpoints: endpointsFor([college]) });

  const first = await service.run({ mailId: 'dispatch' });
  const second = await service.run({ mailId: 'dispatch' });
  for (const run of [first, second]) {
    for (const decision of run.envelopes[0].decisions) {
      assert.notEqual(decision.action, 'delivered');
    }
  }
  assert.equal(college.deliveries.length, 0);
});

test('常规备用 MX 能收普通邮件不等于能收受保护通知', async t => {
  const box = await sandbox(t);
  // 同一台 MX，对常规邮件明文接收，对受保护通知不提供 TLS。
  const mx2 = await box.open('mx2.hotel.test', { starttls: false });
  const service = await box.service({
    // 轮换前 hotel.test 的约定只要求 private 加密，routine 可以明文。
    data: feed => ({ ...feed, rules: feed.rules.filter(row => row.id !== 'h2') }),
    endpoints: endpointsFor([mx2]),
  });
  await service.addMail({ id: 'routine-ok', class: 'routine', recipients: ['ops@hotel.test'] });
  await service.addMail({ id: 'private-no', class: 'private', recipients: ['ops@hotel.test'] });

  const routine = await service.run({ mailId: 'routine-ok' });
  assert.equal(routine.envelopes[0].decisions[0].action, 'delivered');

  const privateRun = await service.run({ mailId: 'private-no' });
  assert.equal(privateRun.envelopes[0].decisions[0].action, 'hold');
  assert.equal(privateRun.envelopes[0].decisions[0].code, 'no_secure_transport');
  assert.equal(mx2.deliveries.length, 1);
  assert.equal(mx2.deliveries[0].tls, false);
});
