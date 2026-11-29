// 本地邮件投递演练的命令行入口。
//
//   node src/cli.mjs run [--mail ID] [--dry-run]
//   node src/cli.mjs envelopes [ID]
//   node src/cli.mjs audit MAIL
//   node src/cli.mjs add-mail --id ID --class private|routine --to a@b,c@d
//   node src/cli.mjs receipt --mail ID --attempt ATTEMPT --recipient ADDR --mx MX
//   node src/cli.mjs review --mail ID --recipient ADDR --decision delivered|undelivered|awaiting
//   node src/cli.mjs simulate [--scenario NAME]
//
// 默认状态目录 var/state，可用 --state DIR 覆盖。

import { resolve } from 'node:path';
import { mkdir } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { loadDrillData } from './data.mjs';
import { Store } from './store.mjs';
import { DrillPki } from './pki.mjs';
import { createReceiver } from './smtp-server.mjs';
import { DeliveryService, ServiceError } from './service.mjs';
import { runDrill } from './simulate.mjs';

function print(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

function usage() {
  process.stderr.write(
    '用法:\n' +
    '  node src/cli.mjs run [--mail ID] [--dry-run] [--state DIR]\n' +
    '  node src/cli.mjs envelopes [ID] [--state DIR]\n' +
    '  node src/cli.mjs audit MAIL [--state DIR]\n' +
    '  node src/cli.mjs add-mail --id ID --class private|routine --to a@b,c@d [--state DIR]\n' +
    '  node src/cli.mjs receipt --mail ID --attempt ID --recipient ADDR --mx MX [--state DIR]\n' +
    '  node src/cli.mjs review --mail ID --recipient ADDR --decision delivered|undelivered|awaiting\n' +
    '  node src/cli.mjs simulate [--scenario NAME] [--state DIR]\n\n' +
    '默认会自动启动本地模拟收件端；DRILL_NO_RECEIVERS=1 时只做规划不投递。\n',
  );
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    mail: { type: 'string' },
    recipient: { type: 'string' },
    attempt: { type: 'string' },
    mx: { type: 'string' },
    to: { type: 'string' },
    id: { type: 'string' },
    class: { type: 'string' },
    decision: { type: 'string' },
    operator: { type: 'string', default: 'duty' },
    note: { type: 'string', default: '' },
    scenario: { type: 'string' },
    state: { type: 'string', default: 'var/state' },
    'dry-run': { type: 'boolean', default: false },
    json: { type: 'boolean', default: false },
  },
});

const [command, ...rest] = positionals;
if (!command) {
  usage();
  process.exitCode = 2;
} else {
  try {
    await main(command, rest);
  } catch (error) {
    if (error instanceof ServiceError) {
      process.stderr.write('无法完成: ' + error.message + '\n');
      process.exitCode = error.code === 'unknown_mail' ? 3 : 2;
    } else {
      throw error;
    }
  }
}

async function main(command) {
  if (command === 'simulate') {
    print(await runDrill({ scenario: values.scenario ?? 'baseline', state: values.state }));
    return;
  }
  const stateDirectory = resolve(values.state);
  await mkdir(stateDirectory, { recursive: true });
  const data = await loadDrillData();
  const store = await new Store(stateDirectory).load();
  const pki = new DrillPki(resolve(stateDirectory, 'pki'));
  await pki.init();
  const service = new DeliveryService({
    store,
    data,
    pki,
    // 每次 run 前重新装载，因此队列等待期间更新过的约定、DNS 会立即生效。
    dataLoader: loadDrillData,
  });

  if (command === 'run') {
    // 真实的本地演练需要收件端；没有配置端点时只报告握手的规划结果。
    const endpoints = await maybeLocalReceivers(pki, data);
    if (endpoints) service.endpoints = endpoints;
    print(await service.run({ mailId: values.mail ?? null, dryRun: values['dry-run'] }));
    if (endpoints) await closeAll(endpoints);
    return;
  }
  if (command === 'envelopes') {
    const target = rest[0] ?? values.mail;
    print(target ? service.envelopeView(target) : service.allEnvelopes());
    return;
  }
  if (command === 'audit') {
    const mail = rest[0] ?? values.mail;
    if (!mail) throw new ServiceError('需要通知 id', 'missing_argument');
    print(service.audit(mail));
    return;
  }
  if (command === 'add-mail') {
    if (!values.id || !values.class || !values.to) {
      throw new ServiceError('需要 --id --class --to', 'missing_argument');
    }
    print(await service.addMail({
      id: values.id,
      class: values.class,
      recipients: values.to.split(',').map(value => value.trim()).filter(Boolean),
    }));
    return;
  }
  if (command === 'receipt') {
    if (!values.mail || !values.attempt || !values.recipient || !values.mx) {
      throw new ServiceError('需要 --mail --attempt --recipient --mx', 'missing_argument');
    }
    print(await service.recordReceipt({
      mail: values.mail,
      recipient: values.recipient,
      attempt: values.attempt,
      mx: values.mx,
    }));
    return;
  }
  if (command === 'review') {
    if (!values.mail || !values.recipient || !values.decision) {
      throw new ServiceError('需要 --mail --recipient --decision', 'missing_argument');
    }
    print(await service.review({
      mail: values.mail,
      recipient: values.recipient,
      attempt: values.attempt ?? null,
      decision: values.decision,
      note: values.note,
      operator: values.operator,
    }));
    return;
  }
  usage();
  process.exitCode = 2;
}

async function maybeLocalReceivers(pki, data) {
  if (process.env.DRILL_NO_RECEIVERS === '1') return null;
  const mx = new Set();
  for (const row of data.dns) mx.add(row.mx);
  const endpoints = new Map();
  const opened = [];
  for (const identity of mx) {
    const receiver = await createReceiver({ identity, pki });
    opened.push(receiver);
    endpoints.set(identity, { host: '127.0.0.1', port: receiver.port });
  }
  endpoints.opened = opened;
  return endpoints;
}

async function closeAll(endpoints) {
  for (const receiver of endpoints.opened ?? []) await receiver.close();
}
