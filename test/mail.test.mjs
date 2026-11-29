import test from 'node:test';
import assert from 'node:assert/strict';
import { loadDrillData, readFeed } from '../src/data.mjs';
import { sandbox } from './helpers.mjs';

test('交付资料仍符合发布字段并保留原有读取入口', async () => {
  const data = await loadDrillData();
  assert.equal(data.mail.length, 2);
  assert.equal(data.responses.length, 8);
  assert.equal((await readFeed('rules')).length, 4);
});

test('新录入的通知与原信封一起可查，id 不允许覆盖', async t => {
  const box = await sandbox(t);
  const service = await box.service();
  const created = await service.addMail({
    id: 'new-arrival',
    class: 'routine',
    recipients: ['Desk@Hotel.Test'],
  });
  assert.equal(created.id, 'new-arrival');
  assert.deepEqual(created.recipients.map(item => item.recipient), ['desk@hotel.test']);
  assert.equal(created.summary.queued, 1);
  assert.ok(service.allEnvelopes().some(item => item.id === 'new-arrival'));
  assert.ok(service.allEnvelopes().some(item => item.id === 'dispatch'));

  await assert.rejects(
    service.addMail({ id: 'new-arrival', class: 'routine', recipients: ['a@hotel.test'] }),
    /已存在/,
  );
  await assert.rejects(
    service.addMail({ id: 'bad', class: 'urgent', recipients: ['a@hotel.test'] }),
    /类别/,
  );
});

test('运行状态可重复装载，记录按 id 去重', async t => {
  const box = await sandbox(t);
  const service = await box.service();
  await service.addMail({ id: 'persisted', class: 'private', recipients: ['ops@hotel.test'] });
  await service.store.save();
  const reloaded = await box.service();
  assert.ok(reloaded.allEnvelopes().some(item => item.id === 'persisted'));
  assert.equal(reloaded.store.rows('attempt').length, service.store.rows('attempt').length);
});

test('收件端核对只使用该事务自己的连接证据', async t => {
  const box = await sandbox(t);
  const service = await box.service();
  const audit = service.audit('dispatch');
  const first = audit.recipients.find(item => item.recipient === 'first@hotel.test');
  assert.equal(first.attempts.length, 1);
  assert.equal(first.attempts[0].connection.mx, 'mx1.hotel.test');
  assert.equal(first.attempts[0].securePath, true);
  assert.equal(first.attempts[0].compliant, true);

  // second 在 tx3/tx4 用的连接 k6 属于 mx.college.test；不能拿 hotel 的加密当证据。
  const second = audit.recipients.find(item => item.recipient === 'second@college.test');
  assert.equal(second.attempts.every(item => item.connection.mx === 'mx.college.test'), true);
});

test('收件端逐人核对的传输证据会跟随补登的回证', async t => {
  const box = await sandbox(t);
  const service = await box.service({
    data: feed => ({
      ...feed,
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
  });
  const before = service.audit('dispatch');
  const second = before.recipients.find(item => item.recipient === 'second@college.test');
  const tx4 = second.attempts.find(item => item.attempt === 'tx4');
  assert.deepEqual(tx4.receipts, []);

  await service.recordReceipt({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    mx: 'mx.college.test',
  });
  const after = service.audit('dispatch');
  const again = after.recipients.find(item => item.recipient === 'second@college.test')
    .attempts.find(item => item.attempt === 'tx4');
  assert.equal(again.receipts.length, 1);
});
