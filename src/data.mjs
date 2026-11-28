import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const directory = new URL('../data/', import.meta.url);

export async function readFeed(name) {
  if (!/^[a-z][a-zA-Z0-9]*$/.test(name)) {
    throw new TypeError('资料名含无效字符');
  }
  const path = new URL(name + '.ndjson', directory);
  const lines = (await readFile(path, 'utf8')).trimEnd().split('\n');
  return lines.filter(Boolean).map((line, index) => {
    try {
      return JSON.parse(line);
    } catch (error) {
      throw new Error(name + ' 第 ' + String(index + 1) + ' 行无法解析', { cause: error });
    }
  });
}

export async function listFeeds() {
  return (await readdir(directory))
    .filter(name => name.endsWith('.ndjson'))
    .map(name => name.slice(0, -7))
    .sort();
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const name = process.argv[2];
  const report = name ? await readFeed(name) : await Promise.all(
    (await listFeeds()).map(async feed => ({ feed, records: (await readFeed(feed)).length }))
  );
  console.log(JSON.stringify(report, null, 2));
}
