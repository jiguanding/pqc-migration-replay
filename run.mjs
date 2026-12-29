import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { read, save, root, input, output, tsv, corpora, indexed, sha, bytes } from './src/io.mjs';
import { native, nobleEngine } from './src/engines.mjs';
import { fingerprint, loadCases, profiles, report, measure } from './src/coverage.mjs';
import { grid, selection } from './src/selection.mjs';
import { trace, stateHash } from './src/replay.mjs';
import { runMatrix, runSchedules } from './src/matrix.mjs';

const args = new Set(process.argv.slice(2));
const has = (k) => args.has('--' + k);
for (const a of args)
  assert(['--noble', '--go', '--fetch', '--all', '--migration'].includes(a), 'unknown option ' + a);
const useGo = has('all') || has('go');
assert(
  !has('migration') || (!useGo && !has('fetch')),
  'migration-only runs without Go or downloads',
);
const engines = { openssl: native };
const info = {
  node: process.version,
  openssl: process.versions.openssl,
  os: process.platform,
  arch: process.arch,
};
if (has('all') || has('noble')) {
  engines.noble = await nobleEngine();
  for (const dep of ['post-quantum', 'curves', 'hashes']) {
    const name = 'node_modules/@noble/' + dep;
    const got = read(name + '/package.json').version;
    assert.equal(got, read('package-lock.json').packages[name].version);
    info[dep] = got;
  }
}
const file = read('fixtures/replay.json'),
  scenarios = read('fixtures/scenarios.json');
const proofs = file.checks.map((c) => ({
  ...c,
  pk: file.keys[c.signer][c.alg],
  msg: file.messages[c.msg],
}));
const { cases, omitted } = has('migration')
  ? { cases: [], omitted: [] }
  : loadCases(await corpora(has('fetch')));
const supplement = read('fixtures/adjacent.json');
const adjacent = cases.length
  ? supplement.checks.map((c) => ({
      ...c,
      source: 'Local',
      pk: supplement.keys[c.signer][c.alg],
      msg: supplement.messages[c.msg],
    }))
  : [];
const all = [...cases, ...adjacent, ...proofs];
indexed(all, 'id');
if (useGo) {
  const go = (...cmd) =>
    execFileSync('go', cmd, { cwd: join(root, 'go'), encoding: 'utf8', timeout: 150000 });
  info.go = go('version').trim();
  info.circl = go('list', '-mod=readonly', '-m', 'github.com/cloudflare/circl').trim();
  const rows = JSON.parse(
    go(
      'run',
      '-mod=readonly',
      '.',
      input,
      join(root, 'data/sources.json'),
      join(root, 'fixtures/replay.json'),
      join(root, 'fixtures/adjacent.json'),
    ),
  );
  const map = indexed(rows, 'ID');
  assert.equal(map.size, all.length);
  engines.circl = (r) => {
    const row = map.get(r.id);
    assert(row, 'Go case absent ' + r.id);
    assert.equal(row.InputID, fingerprint(r), 'input disagreement ' + r.id);
    return row.Valid;
  };
}
const observations = all.map((r) => {
  const out = { id: r.id, alg: r.alg, inputId: fingerprint(r), expected: r.expected };
  for (const [name, verify] of Object.entries(engines)) {
    const actual = verify(r);
    assert.equal(actual, r.expected, name + ' mismatch ' + r.id);
    out[name] = actual;
  }
  return out;
});
const analyses = [];
if (cases.length) {
  for (const profile of Object.keys(profiles)) {
    const profileRows = measure(cases, native, profile);
    for (const row of profileRows)
      assert(row.inScope ? row.match === 'yes' : row.result === 'out_of_scope', row.id);
    if (profile === 'full') {
      const { sensitivity, cells, drop, selected } = selection(profileRows);
      tsv('cells.tsv', cells);
      const edgeCases = measure(adjacent, native);
      assert.equal(edgeCases.length, 12);
      assert(edgeCases.every((r) => r.match === 'yes'));
      const finer = grid([...selected, ...edgeCases], 'paired63', true);
      assert.equal(finer.filter((r) => r.witnessed).length, 15);
      tsv('adjacent.tsv', edgeCases);
      tsv('sensitivity.tsv', [...sensitivity, ...finer]);
      tsv('leave-one-out.tsv', drop);
      tsv('selected51.tsv', selected);
    }
    analyses.push(...report(profileRows));
    tsv('scope-' + profile + '.tsv', profileRows);
  }
  // Deliberate capability restriction in a separate experiment. A caller
  // cannot silently turn "unsupported" into an observed rejection.
  const limited = measure(cases, native, 'full', (r) => (r.ctx ?? '') === '');
  tsv('restricted-runner.tsv', limited);
  tsv('coverage.tsv', analyses);
  save('selection.json', {
    excludedACVPGroups: omitted,
    wycheproofIds: [1, 2, 3, 4],
    restriction: 'full scope, empty context capability only',
    restricted: report(limited),
  });
}
let reference;
for (const name of Object.keys(engines)) {
  const results = new Map(observations.map((o) => [o.id, o[name]]));
  const { rows, ends } = trace(file, results, scenarios);
  const matrix = runMatrix(file, results);
  const schedules = runSchedules(file, results, ends.T02);
  const run = { rows, ends, ...{ matrix, schedules } };
  if (!reference) reference = run;
  else assert.deepEqual(run, reference, 'replay disagreement ' + name);
}
const { rows, ends, matrix, schedules } = reference;
for (const group of [
  ['T02', 'T01', 'T03', 'T06', 'T13', 'R19', 'T15', 'T16'],
  ['R01', 'R02', 'R03', 'R04', 'R05', 'R08', 'R14', 'R15', 'R17', 'R21', 'R22', 'R24'],
  ['R06', 'R23'],
  ['R07', 'R16'],
  ['T11', 'T04', 'T05', 'T07', 'T08', 'R10', 'R18'],
  ['T10', 'T12', 'R11', 'R12'],
]) {
  for (const id of group) assert.deepEqual(ends[id], ends[group[0]], id + ' state');
}
assert.deepEqual(ends.T14.witness, 'w2');
assert.equal(ends.T14.route, 'https://w2.example.invalid/');
assert.deepEqual(ends.R07.receipts, ['request']);
assert.deepEqual(ends.R06.receipts, ['renewed']);
assert.deepEqual(ends.R01.receipts, []);
const rawSizes = {};
for (const name of ['H', 'R', 'J', 'U']) {
  const signers = { H: ['old'], R: ['C', 'A'], J: ['C', 'A'], U: ['F', 'E'] }[name];
  const selected = proofs.filter(
    (c) => c.id.startsWith('m.' + name + '.') && c.expected && signers.includes(c.signer),
  );
  const body = bytes(file.messages[name]).length;
  const sig = (alg) =>
    selected.filter((c) => c.alg === alg).reduce((v, c) => v + bytes(c.sig).length, 0);
  const ed = sig('Ed25519'),
    ml = sig('ML-DSA-65');
  assert.equal(ed, 64 * signers.length);
  assert.equal(ml, name === 'H' ? 0 : 3309 * signers.length);
  rawSizes[name] = { body, ed, ml, bodyPlusSignatures: body + ed + ml };
}
const summary = {
  cryptographicChecksPerEngine: {
    public: cases.length,
    adjacent: adjacent.length,
    migration: proofs.length,
  },
  scenarios: scenarios.length,
  steps: rows.length,
  byDisposition: Object.fromEntries(
    Object.entries(Object.groupBy(rows, (r) => r.status)).map(([k, v]) => [k, v.length]),
  ),
  matrix: {
    rotationAccepted: matrix.rows.filter((r) => r.event === 'R' && r.status === 'accept').length,
    recordAccepted: matrix.rows.filter((r) => r.event === 'J' && r.status === 'accept').length,
    masksPerEvent: matrix.rows.length / 2,
    weightedCombinations: matrix.clauses.length,
  },
  schedules: schedules.length,
  stateAtJ: stateHash(ends.T02),
  stateAtU: stateHash(ends.R01),
  rawSizes,
  fixtures: Object.fromEntries(
    [
      'fixtures/replay.json',
      'fixtures/scenarios.json',
      'fixtures/adjacent.json',
      'data/sources.json',
    ].map((name) => [name, sha(readFileSync(join(root, name)))]),
  ),
};
tsv('observations.tsv', observations);
tsv('masks.tsv', matrix.rows);
tsv('weights.tsv', matrix.clauses);
tsv('schedules.tsv', schedules);
save('trace.json', rows);
save('states.json', ends);
save('summary.json', summary);
save('environment.json', info);
console.log(
  'Verified with ' + Object.keys(engines).join(', ') + '. Checks per engine: ' + all.length,
);
console.log(
  'Replay:',
  summary.scenarios,
  'scenarios,',
  summary.steps,
  'steps,',
  schedules.length,
  'schedules',
);
for (const r of analyses.filter((r) => r.alg === 'all' && ['full', 'empty'].includes(r.profile)))
  console.log(
    r.suite,
    r.profile,
    r.matched + '/' + r.executed,
    'matched,',
    r.positive,
    'positive,',
    r.negative,
    'negative,',
    r.distinct,
    'unique',
  );
console.log('Report directory:', output);
