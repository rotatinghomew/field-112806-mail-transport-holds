import test from 'node:test';
import assert from 'node:assert/strict';
import { sandbox, endpointsFor } from './helpers.mjs';

function second(view) {
  return view.recipients.find(item => item.recipient === 'second@college.test');
}

const withoutS8 = feed => ({
  ...feed,
  responses: feed.responses.filter(row => row.id !== 's8'),
});

test('人工确认未投后才允许按当前约定补投剩下的人', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test');
  const service = await box.service({ data: withoutS8, endpoints: endpointsFor([college]) });

  // 未经处置：tx4 超时，停在待核实。
  const first = await service.run({ mailId: 'dispatch' });
  assert.equal(first.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test').action, 'hold');

  // 明确未投后，tx4 与已送达的其他收件人都不再受影响。
  await service.review({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    decision: 'undelivered',
  });
  const second = await service.run({ mailId: 'dispatch' });
  const decisions = second.envelopes[0].decisions;
  assert.equal(decisions.find(item => item.recipient === 'second@college.test').action, 'delivered');
  assert.equal(decisions.filter(item => item.recipient !== 'second@college.test')
    .every(item => item.action === 'skip'), true);
  assert.equal(college.deliveries.length, 1);
});

test('人工确认已投递时不再发送，也不再重投', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test');
  const service = await box.service({ data: withoutS8, endpoints: endpointsFor([college]) });

  const outcome = await service.review({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    decision: 'delivered',
    note: '电话确认已收到',
  });
  assert.equal(outcome.status, 'delivered');
  const run = await service.run({ mailId: 'dispatch' });
  assert.equal(run.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test').action, 'skip');
  assert.equal(college.deliveries.length, 0);
  assert.equal(second(service.envelopeView('dispatch')).hold, null);
});

test('回证冲突在点击“待核实”后继续保留，不能静默重投', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test');
  const service = await box.service({ data: withoutS8, endpoints: endpointsFor([college]) });
  // tx4 的超时在 24；这条回证声称来自另一个 MX，不能采信，只能待核对。
  await service.recordReceipt({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    mx: 'mx2.hotel.test',
  });
  const before = second(service.envelopeView('dispatch'));
  assert.equal(before.status, 'unresolved');
  assert.equal(before.hold.code, 'receipt_conflict');

  await service.review({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    decision: 'awaiting',
  });
  const run = await service.run({ mailId: 'dispatch' });
  assert.equal(run.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test').action, 'hold');
  assert.equal(college.deliveries.length, 0);
  assert.equal(second(service.envelopeView('dispatch')).hold.code, 'receipt_conflict');
});

test('队列等待期间约定更新后，按新约定决定等待或投递', async t => {
  const box = await sandbox(t);
  const mx1 = await box.open('mx1.hotel.test');
  const mx2 = await box.open('mx2.hotel.test');
  const endpoints = endpointsFor([mx1, mx2]);

  const { loadDrillData } = await import('../src/data.mjs');
  const feed = await loadDrillData();
  let allowMx1 = true;
  const dataLoader = async () => {
    const base = await loadDrillData();
    if (allowMx1) return base;
    // 等待期间约定收紧：mx1 不再被准许，且 private 只允许 mx2。
    return {
      ...base,
      rules: base.rules.map(row => row.id === 'h1'
        ? { ...row, allowed: ['mx2.hotel.test'] }
        : row),
    };
  };
  const service = await box.service({ data: () => feed, endpoints });
  service.dataLoader = dataLoader;
  service.pinClock(10);
  await service.addMail({ id: 'queue-update', class: 'private', recipients: ['ops@hotel.test'] });

  const first = await service.run({ mailId: 'queue-update' });
  assert.equal(first.envelopes[0].decisions[0].mx, 'mx1.hotel.test');
  assert.equal(first.envelopes[0].decisions[0].action, 'delivered');
  assert.equal(mx1.deliveries.length, 1);

  // 新通知在约定收紧后运行：只会选 mx2。
  await service.addMail({ id: 'queue-update-2', class: 'private', recipients: ['desk@hotel.test'] });
  allowMx1 = false;
  service.pinClock(16);
  const second = await service.run({ mailId: 'queue-update-2' });
  assert.equal(second.envelopes[0].decisions[0].mx, 'mx2.hotel.test');
  assert.equal(mx2.deliveries.length, 1);
  assert.equal(mx1.deliveries.length, 1);
});
