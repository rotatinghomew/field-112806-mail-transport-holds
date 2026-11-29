// 可重复运行的状态存储。业务状态放在 queue.json；连接观察和投递事务追加到
// runtime.ndjson，重新装载时按 id 去重，即使上次在追加中途退出也不会重复。
// 写入先落临时文件再替换，保证 queue.json 不会只写一半。

import { mkdir, open, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

function emptyState() {
  return {
    version: 1,
    clock: 0,
    envelopes: {},
    reviews: {},
    holds: {},
  };
}

async function readJson(path, fallback) {
  try {
    return JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return fallback;
    throw error;
  }
}

async function writeJson(path, value) {
  const temp = path + '.' + process.pid + '.tmp';
  await writeFile(temp, JSON.stringify(value, null, 2) + '\n');
  await rename(temp, path);
}

export class Store {
  constructor(directory) {
    this.directory = directory;
    this.statePath = join(directory, 'queue.json');
    this.logPath = join(directory, 'runtime.ndjson');
    this.state = emptyState();
    this.logRows = [];
    this.logIds = new Set();
    this.flushed = new Set();
  }

  async load() {
    await mkdir(this.directory, { recursive: true });
    const saved = await readJson(this.statePath, null);
    if (saved) {
      if (saved.version !== 1) throw new Error('未知的状态版本: ' + saved.version);
      this.state = { ...emptyState(), ...saved };
    }
    this.logRows = [];
    this.logIds = new Set();
    this.flushed = new Set();
    let text = '';
    try {
      text = await readFile(this.logPath, 'utf8');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    // 最后一行可能因上次退出而未写完整，无法解析时停在它之前。
    const lines = text.split('\n');
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      if (!line.trim()) continue;
      let row;
      try {
        row = JSON.parse(line);
      } catch {
        if (lines.slice(index + 1).every(rest => !rest.trim())) break;
        throw new Error(this.logPath + ' 第 ' + (index + 1) + ' 行无法解析');
      }
      if (this.logIds.has(row.id)) continue;
      this.logIds.add(row.id);
      this.flushed.add(row.id);
      this.logRows.push(row);
    }
    return this;
  }

  now() {
    return this.state.clock;
  }

  setClock(at) {
    if (Number.isInteger(at) && at > this.state.clock) this.state.clock = at;
  }

  append(row) {
    if (this.logIds.has(row.id)) return false;
    this.logIds.add(row.id);
    this.logRows.push(row);
    return true;
  }

  rows(kind) {
    return this.logRows.filter(row => row.kind === kind);
  }

  async save() {
    await mkdir(this.directory, { recursive: true });
    const pending = this.logRows.filter(row => !this.flushed.has(row.id));
    if (pending.length) {
      const handle = await open(this.logPath, 'a');
      try {
        await handle.write(pending.map(row => JSON.stringify(row) + '\n').join(''));
        await handle.sync();
      } finally {
        await handle.close();
      }
      for (const row of pending) this.flushed.add(row.id);
    }
    await writeJson(this.statePath, this.state);
  }
}
