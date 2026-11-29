// 测试用夹具：每个测试独立的状态目录、独立 PKI、按需启动的收件端。

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DrillPki } from '../src/pki.mjs';
import { loadDrillData } from '../src/data.mjs';
import { Store } from '../src/store.mjs';
import { DeliveryService } from '../src/service.mjs';
import { createReceiver } from '../src/smtp-server.mjs';

export async function sandbox(t) {
  const directory = await mkdtemp(join(tmpdir(), 'drill-test-'));
  t.after(async () => { await rm(directory, { recursive: true, force: true }); });
  const pki = new DrillPki(join(directory, 'pki'));
  await pki.init();
  const receivers = [];
  const closeAll = async () => {
    for (const receiver of receivers) await receiver.close();
  };
  t.after(closeAll);
  const open = async (identity, scenario = {}) => {
    const receiver = await createReceiver({ identity, pki, scenario });
    receivers.push(receiver);
    return receiver;
  };
  const service = async ({ data, endpoints, timeoutMs = 1500 } = {}) => {
    const feed = await loadDrillData();
    const loaded = data ? data(feed) : feed;
    const store = await new Store(join(directory, 'state')).load();
    return new DeliveryService({
      store,
      data: loaded,
      pki,
      endpoints,
      timeoutMs,
    });
  };
  return { directory, pki, open, service, closeAll };
}

export function endpointsFor(receivers) {
  const map = new Map();
  for (const receiver of receivers) {
    map.set(receiver.identity, { host: '127.0.0.1', port: receiver.port });
  }
  return map;
}

export function withoutResponse(data, id) {
  return {
    ...data,
    responses: data.responses.filter(row => row.id !== id),
  };
}
