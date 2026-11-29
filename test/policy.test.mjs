import test from 'node:test';
import assert from 'node:assert/strict';
import { loadDrillData } from '../src/data.mjs';
import {
  resolveRule,
  dnsSnapshotAt,
  latestTransportAt,
  isSecureTransport,
  planRoute,
  normalizeAddress,
} from '../src/policy.mjs';

const data = await loadDrillData();

test('域约定按逻辑时间取生效版本', () => {
  const early = resolveRule(data.rules, 'hotel.test', 13);
  assert.equal(early.id, 'h1');
  assert.equal(early.protects('private'), true);
  assert.equal(early.protects('routine'), false);
  assert.deepEqual([...early.allowed].sort(), ['mx1.hotel.test', 'mx2.hotel.test']);

  const late = resolveRule(data.rules, 'hotel.test', 14);
  assert.equal(late.id, 'h2');
  assert.equal(late.protects('routine'), true);
  assert.deepEqual([...late.allowed], ['mx2.hotel.test']);

  assert.equal(resolveRule(data.rules, 'unknown.test', 14), null);
});

test('DNS 观测整体替换，撤掉的 MX 不再出现', () => {
  const before = dnsSnapshotAt(data.dns, 'hotel.test', 14);
  assert.deepEqual(before.mx.map(item => item.mx), ['mx1.hotel.test', 'mx2.hotel.test']);
  assert.equal(before.at, 0);

  const after = dnsSnapshotAt(data.dns, 'hotel.test', 15);
  assert.deepEqual(after.mx.map(item => item.mx), ['mx2.hotel.test']);
  assert.deepEqual(after.mx.map(item => item.preference), [5]);
  assert.equal(after.at, 15);

  assert.equal(dnsSnapshotAt(data.dns, 'hotel.test', -1), null);
});

test('连接证据是 MX 级的，不能跨 MX 借用加密', () => {
  const college = latestTransportAt(data.transport, 'mx.college.test', 7);
  assert.equal(college.id, 'k3');
  assert.equal(college.tls, true);
  assert.equal(college.peer, 'mx.other.test');
  // 证书身份不是本 MX，不能算已验证安全线路。
  assert.equal(isSecureTransport(college, 'mx.college.test'), false);
  // 核对时以“本次实际连接的 MX”为准；这条连接自称 mx.other.test，
  // 所以它不能证明 mx.college.test 的线路安全。

  const plaintext = latestTransportAt(data.transport, 'mx2.hotel.test', 5);
  assert.equal(plaintext.id, 'k2');
  assert.equal(isSecureTransport(plaintext, 'mx2.hotel.test'), false);
});

test('路由计划区分受保护类别与常规类别', () => {
  const at14 = 14;
  const privateRoute = planRoute(data, 'private', 'second@college.test', at14);
  assert.equal(privateRoute.ok, true);
  assert.equal(privateRoute.protectedClass, true);
  assert.equal(privateRoute.secureCandidate, false);
  assert.deepEqual(privateRoute.candidates.map(item => item.mx), ['mx.college.test']);

  const routine = planRoute(data, 'routine', 'lab@school.test', at14);
  assert.equal(routine.ok, true);
  assert.equal(routine.protectedClass, false);
  assert.deepEqual(routine.candidates.map(item => item.mx), ['mx.school.test']);

  const noPolicy = planRoute(data, 'private', 'ops@nowhere.test', at14);
  assert.equal(noPolicy.ok, false);
  assert.equal(noPolicy.hold.code, 'no_policy');
});

test('轮换后备用 MX 是否可用取决于当前约定而不是旧观测', () => {
  // 15 之后 hotel.test 只剩 mx2；mx2 在 18 才有已验证 TLS 观测。
  const before = planRoute(data, 'private', 'news@hotel.test', 15);
  assert.equal(before.ok, true);
  assert.equal(before.candidates.length, 1);
  assert.equal(before.candidates[0].mx, 'mx2.hotel.test');
  assert.equal(before.candidates[0].secure, false);
  assert.equal(before.secureCandidate, false);

  const after = planRoute(data, 'private', 'news@hotel.test', 18);
  assert.equal(after.candidates[0].secure, true);
  assert.equal(after.secureCandidate, true);
});

test('模拟邮箱解析要求可用的域名', () => {
  assert.equal(normalizeAddress('First@Hotel.Test').address, 'first@hotel.test');
  assert.equal(normalizeAddress('first@hotel.test').domain, 'hotel.test');
  assert.equal(normalizeAddress('nobody'), null);
  assert.equal(normalizeAddress('a@'), null);
  assert.equal(normalizeAddress('a@b'), null);
  assert.equal(normalizeAddress('a b@c.test'), null);
});
