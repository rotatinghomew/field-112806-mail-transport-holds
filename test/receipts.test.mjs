import test from 'node:test';
import assert from 'node:assert/strict';
import { sandbox, endpointsFor } from './helpers.mjs';

function second(view) {
  return view.recipients.find(item => item.recipient === 'second@college.test');
}

test('最后一条应答丢失时保留待核实，不换 MX 自动重投', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test', { sequence: [{ dropAfterAccept: true }, {}] });
  const service = await box.service({
    data: feed => ({
      ...feed,
      // 让 tx4 只剩超时，没有 s8 回证。
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
    endpoints: endpointsFor([college]),
  });

  // s7 声称对应 tx2（另一封通知、另一台 MX），不是她任何事务的证据：
  // 不能采信，也不能把她的 tx4 超时改写成别的状态，只作为待核对声明保留。
  const before = service.envelopeView('dispatch');
  assert.equal(second(before).status, 'awaiting');
  assert.equal(second(before).lastAttempt.id, 'tx4');
  assert.deepEqual(second(before).anomalies.map(item => item.receipt), ['s7']);

  // 人工确认未投后按当前约定重试一次；这次收件端接收但丢应答。
  await service.review({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    decision: 'undelivered',
    note: '回证对不上，确认未投',
  });
  const attempt = await service.run({ mailId: 'dispatch' });
  const decision = attempt.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test');
  assert.equal(decision.action, 'hold');
  assert.equal(decision.code, 'awaiting_receipt');
  assert.equal(college.deliveries.length, 1);
  assert.equal(college.deliveries[0].outcome, 'accepted_reply_lost');

  // 再跑一次：不能换 MX、也不能对同一个人重投。
  const again = await service.run({ mailId: 'dispatch' });
  const repeat = again.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test');
  assert.equal(repeat.action, 'hold');
  assert.equal(college.deliveries.length, 1);

  const view = service.envelopeView('dispatch');
  const state = second(view);
  assert.equal(state.status, 'awaiting');
  assert.equal(state.lastResponse.code, 'timeout');
  assert.equal(state.hold.code, 'awaiting_receipt');
});

test('收件端回证能核对到具体事务并结束待核实', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test', { sequence: [{ dropAfterAccept: true }, {}] });
  const service = await box.service({
    data: feed => ({
      ...feed,
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
    endpoints: endpointsFor([college]),
  });

  await service.review({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    decision: 'undelivered',
  });
  const run = await service.run({ mailId: 'dispatch' });
  const attemptId = run.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test').attempt;

  // 收件端只承认这条连接上的那次事务。
  const receipts = await service.pullReceipts(college, { mailId: 'dispatch' });
  assert.equal(receipts.length, 1);
  const state = second(service.envelopeView('dispatch'));
  assert.equal(state.status, 'delivered');
  assert.equal(state.deliveredBy.attempt, attemptId);
  assert.equal(state.deliveredBy.how, 'confirmed');
  assert.equal(state.hold, null);

  // 已经确认送达后不再重投。
  const next = await service.run({ mailId: 'dispatch' });
  assert.equal(next.envelopes[0].decisions.find(item =>
    item.recipient === 'second@college.test').action, 'skip');
  assert.equal(college.deliveries.length, 1);
});

test('旧事务的回证不能更新同一收件人较新的尝试', async t => {
  const box = await sandbox(t);
  const college = await box.open('mx.college.test');
  const service = await box.service({
    data: feed => ({
      ...feed,
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
    endpoints: endpointsFor([college]),
  });

  // tx3 是旧尝试（temporary），tx4 是较新的尝试（timeout）。
  const outcome = await service.recordReceipt({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx3',
    mx: 'mx.college.test',
  });
  assert.equal(outcome.status, 'delivered');
  const state = second(service.envelopeView('dispatch'));
  // 回证只更新 tx3，绝不能把 tx4 写成已投；最新事务仍是 tx4 的超时，
  // 同时因为更早的 tx3 已被确认，存在重复投递风险，需要人工注意。
  assert.equal(state.deliveredBy.attempt, 'tx3');
  assert.equal(state.deliveredBy.response, outcome.recorded);
  assert.equal(state.lastAttempt.id, 'tx4');
  assert.equal(state.lastResponse.code, 'timeout');
  assert.equal(state.duplicateRisk, true);

  // 新事务自己的回证同样只更新 tx4。
  const good = await service.recordReceipt({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    mx: 'mx.college.test',
  });
  assert.equal(good.status, 'delivered');
  const delivered = second(service.envelopeView('dispatch'));
  assert.equal(delivered.deliveredBy.attempt, 'tx4');
  assert.equal(delivered.deliveredBy.response, good.recorded);
});

test('回证里的 MX 与事务连接不符时不采信', async t => {
  const box = await sandbox(t);
  const service = await box.service({
    data: feed => ({
      ...feed,
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
  });

  const outcome = await service.recordReceipt({
    mail: 'dispatch',
    recipient: 'second@college.test',
    attempt: 'tx4',
    mx: 'mx2.hotel.test',
  });
  assert.equal(outcome.anomaly.reason, 'mx_mismatch');
  assert.equal(second(service.envelopeView('dispatch')).status, 'unresolved');
});

test('等待或待核实的收件人保留在原信封下可查', async t => {
  const box = await sandbox(t);
  const service = await box.service({
    data: feed => ({
      ...feed,
      responses: feed.responses.filter(row => row.id !== 's8'),
    }),
  });
  service.pinClock(20);
  await service.addMail({
    id: 'waiting',
    class: 'private',
    recipients: ['second@college.test'],
  });
  // tx4 的 timeout 属于 dispatch，不会自动挪到新信封上。
  const list = service.allEnvelopes();
  const dispatch = list.find(item => item.id === 'dispatch');
  const waiting = list.find(item => item.id === 'waiting');
  // tx4 的超时只属于 dispatch，新信封里的同一个人是 queued，互不串用。
  assert.equal(dispatch.recipients.find(item =>
    item.recipient === 'second@college.test').status, 'awaiting');
  assert.equal(waiting.recipients[0].status, 'queued');
  assert.equal(waiting.recipients[0].lastAttempt, null);
});
