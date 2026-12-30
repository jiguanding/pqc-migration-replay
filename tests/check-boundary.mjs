// Run at the repository root. stdout is a stable TSV, stderr records the environment.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { corpora, read, sha } from '../src/io.mjs';
import { takeCall } from './observe-verify.mjs';

const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 1 && args[0] === '--fetch'));
// Match the unmodified adapter and vector reader at 8d1a3fc, even outside Git.
const pins = {
  'src/engines.mjs': '3dd57238b30adce57b40e7e35b09a04c0814e0b7491e28b44b8e8b83bdc1bdce',
  'src/io.mjs': '87504504d70a452d18d607d1eccb742c5b56c3f3848e6ccc923a9bf926354c8d',
  'src/coverage.mjs': 'b7779b2ab38766fbbdc7972f66d46b35d4c292886c84b3beca897d71ccaee2a3',
  'data/sources.json': 'ab536c1f4c91279af317d6154e161f95301223b7952d5a5dcc4122dec4133eff',
  'package-lock.json': '3e780d852eb27047361a9769e8890753bec9b88edef9a3f66ca032f7b9c1672d',
};
for (const [file, digest] of Object.entries(pins)) {
  assert.equal(sha(readFileSync(file)), digest, file);
}
const version = read('node_modules/@noble/post-quantum/package.json').version;
assert.equal(version, '0.8.1');
console.error('Node', process.version, 'OpenSSL', process.versions.openssl, 'noble', version);

// Redirect only the two imports from the pinned adapter. The observer itself
// imports the real implementations. No rewriting or changes to installed modules.
const adapter = new URL('../src/engines.mjs', import.meta.url).href;
const observer = new URL('./observe-verify.mjs', import.meta.url).href;
const watched = new Set(['node:crypto', '@noble/post-quantum/ml-dsa.js']);
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL === adapter && watched.has(specifier)) {
      return { url: observer, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { native, nobleEngine } = await import(adapter);
const providers = { node: native, noble: await nobleEngine() };
hooks.deregister();

const { loadCases, fingerprint } = await import('../src/coverage.mjs');
const { cases } = loadCases(await corpora(args.includes('--fetch')));
const sources = cases.filter((r) => /^wy(44|65|87)\.[12]$/.test(r.id));
assert.equal(sources.length, 6);
const rows = [];
for (const r of sources) {
  const omitted = r.id.endsWith('.1');
  assert.equal(r.ctx, omitted ? null : '');
  assert.equal(r.expected, true);
  for (const [api, run] of Object.entries(providers)) {
    for (const mode of ['preserve', 'fill']) {
      const derived = mode === 'fill' && omitted;
      const test = derived ? { ...r, id: r.id + '-filled', ctx: '' } : r;
      const inputId = fingerprint(test);
      assert.equal(inputId, fingerprint(r));
      const ok = run(test);
      const observed = takeCall();
      assert.equal(observed.api, api);
      assert.equal(observed.passed, test.ctx === null ? 'omitted' : 'empty');
      assert.equal(observed.argc, api === 'noble' && test.ctx === null ? 3 : 4);
      assert.equal(ok, true);
      rows.push({
        sourceId: r.id, sourceForm: omitted ? 'omitted' : 'empty', api, mode,
        caseId: test.id, derivedFrom: derived ? r.id : '-', passed: observed.passed,
        argc: observed.argc, result: 'accept', inputId,
      });
    }
  }
}
assert.equal(new Set(rows.map((r) => [r.sourceId, r.api, r.mode].join('/'))).size, 24);
assert.equal(new Set(rows.map((r) => r.inputId)).size, 3);
const project = (mode) => rows.filter((r) => r.mode === mode)
  .map(({ sourceId, sourceForm, api, result, inputId }) => [sourceId, sourceForm, api, result, inputId]);
assert.deepEqual(project('preserve'), project('fill'));
assert.equal(rows.filter((r) => r.passed === 'omitted').length, 6);
assert.equal(rows.filter((r) => r.derivedFrom !== '-').length, 6);
console.log(Object.keys(rows[0]).join('\t'));
for (const row of rows) console.log(Object.values(row).join('\t'));
