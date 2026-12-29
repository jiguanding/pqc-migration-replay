import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = fileURLToPath(new URL('../', import.meta.url));
export const input = resolve(process.env.VECTOR_DIR || join(root, '.inputs'));
export const output = resolve(process.env.RESULT_DIR || join(root, 'output'));
export const read = (file) => JSON.parse(readFileSync(join(root, file), 'utf8'));
export const sha = (data) => createHash('sha256').update(data).digest('hex');
export const hex = (bytes) => Buffer.from(bytes).toString('hex');
export function bytes(s) {
  assert.equal(typeof s, 'string');
  assert.match(s, /^(?:[A-Fa-f0-9]{2})*$/);
  return Buffer.from(s, 'hex');
}
export function save(name, data) {
  mkdirSync(output, { recursive: true });
  writeFileSync(
    join(output, name),
    typeof data === 'string' ? data : JSON.stringify(data, null, 2) + '\n',
  );
}
export function tsv(name, rows) {
  assert(rows.length, name);
  const fields = Object.keys(rows[0]);
  const lines = [fields.join('\t')];
  for (const row of rows) {
    assert.deepEqual(Object.keys(row), fields);
    lines.push(
      fields
        .map((k) => {
          assert(['string', 'number', 'boolean'].includes(typeof row[k]), k);
          assert(!/[\t\n\r]/.test(String(row[k])), k);
          return String(row[k]);
        })
        .join('\t'),
    );
  }
  save(name, lines.join('\n') + '\n');
}
export function indexed(items, key) {
  const m = new Map();
  for (const item of items) {
    assert(Object.hasOwn(item, key) && !m.has(item[key]), 'missing or duplicate ' + key);
    m.set(item[key], item);
  }
  return m;
}
export function checkBytes(name, b, entry) {
  assert.equal(b.length, entry.bytes, name + ' byte count');
  assert.equal(sha(b), entry.sha256, name + ' sha256');
}
export async function corpora(download = false) {
  const out = {};
  for (const [name, meta] of Object.entries(read('data/sources.json'))) {
    assert.match(name, /^[a-zA-Z0-9]+$/);
    const file = join(input, name + '.json');
    if (!existsSync(file)) {
      assert(
        download,
        'missing ' + file + ' — run node run.mjs --fetch to acquire the pinned files',
      );
      assert.equal(new URL(meta.url).origin, 'https://raw.githubusercontent.com');
      const res = await fetch(meta.url, { redirect: 'error', signal: AbortSignal.timeout(45000) });
      assert.equal(res.status, 200, meta.url);
      const b = Buffer.from(await res.arrayBuffer());
      checkBytes(name, b, meta);
      mkdirSync(input, { recursive: true });
      const tmp = file + '.' + process.pid + '.tmp';
      try {
        writeFileSync(tmp, b, { flag: 'wx' });
        renameSync(tmp, file);
      } finally {
        rmSync(tmp, { force: true });
      }
    }
    const b = readFileSync(file);
    checkBytes(name, b, meta);
    out[name] = JSON.parse(b);
  }
  return out;
}
