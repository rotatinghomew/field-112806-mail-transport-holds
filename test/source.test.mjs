import test from 'node:test';
import assert from 'node:assert/strict';
import { listFeeds, readFeed } from '../src/data.mjs';
import contract from '../data/format.json' with { type: 'json' };

test('每组演练资料与发布者导出字段相符', async () => {
  assert.deepEqual(await listFeeds(), Object.keys(contract).sort());
  for (const [name, format] of Object.entries(contract)) {
    const source = await readFeed(name);
    assert.ok(source.length);
    for (const row of source) {
      assert.deepEqual(Object.keys(row), format.fields);
      assert.ok(typeof row.id === 'string' && row.id.length > 0);
    }
  }
});

test('演练资料中的外部标识可以解析', async () => {
  const contents = Object.fromEntries(
    await Promise.all((await listFeeds()).map(async name => [name, await readFeed(name)]))
  );
  for (const [name, format] of Object.entries(contract)) {
    for (const [key, reference, multiple] of format.references) {
      const ids = new Set(contents[reference].map(row => row.id));
      for (const row of contents[name]) {
        const values = multiple ? row[key] : [row[key]];
        assert.ok(Array.isArray(values));
        for (const value of values) {
          assert.ok(ids.has(value), name + '/' + row.id + ' 引用了未知记录 ' + value);
        }
      }
    }
  }
});

test('读取入口拒绝无效资料路径', async () => {
  await assert.rejects(readFeed('../README'), TypeError);
});
