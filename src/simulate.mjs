// 可重复的本地演练。在进程内启动每个 MX 的模拟收件端，按当前域约定和实际
// 握手执行投递，再把结果打印出来。状态目录可以反复使用；同一个状态目录
// 第二次运行不会重复投给已经确认送达的人。

import { resolve } from 'node:path';
import { mkdir } from 'node:fs/promises';
import { loadDrillData } from './data.mjs';
import { Store } from './store.mjs';
import { DrillPki } from './pki.mjs';
import { createReceiver } from './smtp-server.mjs';
import { DeliveryService } from './service.mjs';

export const SCENARIOS = {
  baseline: {
    description: '按资料现有应答执行；只投递尚未确认送达的收件人',
    receivers: {},
  },
  'reply-lost': {
    description: '收件端已接收但最后一条应答丢失，事务留在待核实；回证补登后确认送达',
    receivers: {
      'mx.college.test': { sequence: [{ dropAfterAccept: true }, {}] },
    },
    before: async ({ service }) => {
      // 可反复运行：通知已录入时不再重复录入。
      if (!service.envelopes().some(item => item.id === 'drill-reply-lost')) {
        await service.addMail({
          id: 'drill-reply-lost',
          class: 'private',
          recipients: ['second@college.test'],
        });
      }
    },
    after: async ({ service, receivers }) => {
      const recorded = await service.pullReceipts(receivers.get('mx.college.test'), {
        mailId: 'drill-reply-lost',
      });
      return { receipts: recorded, view: service.envelopeView('drill-reply-lost') };
    },
  },
  'mx-rotation': {
    description: 'hotel.test 轮换到 mx2 且备用线路不再被准许；只按当前约定与实际握手线路投递',
    receivers: {
      // 轮换后的 mx2 仍能接收常规邮件，但证书身份不符，受保护通知不能走。
      'mx2.hotel.test': { certIdentity: 'mx.other.test' },
    },
    before: async ({ service }) => {
      service.pinClock(20);
      if (!service.envelopes().some(item => item.id === 'drill-rotation')) {
        await service.addMail({
          id: 'drill-rotation',
          class: 'private',
          recipients: ['ops@hotel.test'],
        });
      }
    },
  },
  'wait-then-clear': {
    description: '受保护信件先因没有安全线路等待；线路恢复后只投仍在等待的收件人',
    receivers: {
      'mx2.hotel.test': { starttls: false },
    },
    before: async ({ service, receivers }) => {
      service.pinClock(20);
      if (!service.envelopes().some(item => item.id === 'drill-wait')) {
        await service.addMail({
          id: 'drill-wait',
          class: 'private',
          recipients: ['ops@hotel.test', 'desk@hotel.test'],
        });
      }
      // 第一轮线路不通，两个人都只能等待。
      receivers.get('mx2.hotel.test').setTlsAvailable(false);
      const first = await service.run({ mailId: 'drill-wait' });
      // 线路恢复；再跑一次只补投还没送达的人，等待原因保留在信封下。
      receivers.get('mx2.hotel.test').setTlsAvailable(true);
      service.pinClock(21);
      const second = await service.run({ mailId: 'drill-wait' });
      return { first, second };
    },
    followup: async ({ service }) => service.envelopeView('drill-wait'),
  },
};

export async function runDrill({ scenario = 'baseline', state = 'var/state' } = {}) {
  const definition = SCENARIOS[scenario];
  if (!definition) throw new Error('未知演练场景: ' + scenario);
  const directory = resolve(state);
  await mkdir(directory, { recursive: true });
  const pki = new DrillPki(resolve(directory, 'pki'));
  await pki.init();
  const data = await loadDrillData();
  const store = await new Store(resolve(directory, 'state-' + scenario)).load();
  const receivers = new Map();
  const endpoints = new Map();
  try {
    for (const identity of new Set(data.dns.map(row => row.mx))) {
      const receiver = await createReceiver({
        identity,
        pki,
        scenario: definition.receivers[identity] ?? {},
        now: () => store.now(),
      });
      receivers.set(identity, receiver);
      endpoints.set(identity, { host: '127.0.0.1', port: receiver.port });
    }
    const service = new DeliveryService({
      store,
      data,
      pki,
      endpoints,
      dataLoader: loadDrillData,
    });
    const preparation = definition.before
      ? await definition.before({ service, receivers, data, store })
      : null;
    const result = await service.run();
    const followup = definition.followup
      ? await definition.followup({ service, receivers, data, store })
      : null;
    const extra = definition.after
      ? await definition.after({ service, receivers, data, store })
      : null;
    return {
      scenario,
      description: definition.description,
      preparation,
      result,
      followup,
      envelopes: service.allEnvelopes(),
      extra,
    };
  } finally {
    for (const receiver of receivers.values()) await receiver.close();
  }
}
