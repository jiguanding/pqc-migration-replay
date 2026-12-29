import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, corpora, bytes, checkBytes, sha } from '../src/io.mjs';
import { native } from '../src/engines.mjs';
import { loadCases, measure, report, summarize } from '../src/coverage.mjs';
import { selection } from '../src/selection.mjs';
import { build, trace } from '../src/replay.mjs';

const fromDisk = () => read('fixtures/replay.json');
const raw = await corpora();
const loaded = loadCases(raw);
const checks = fromDisk().checks;
const status = new Map(checks.map((c) => [c.id, c.expected]));
const scenarios = read('fixtures/scenarios.json');
const get = (id) => scenarios.find((r) => r.id === id);

test('hex decoding is exact, including empty and binary zero', () => {
  assert.equal(bytes('').length, 0);
  assert.equal(bytes('00').length, 1);
  for (const v of ['f', '0x', 'ff00zz', '00 ']) assert.throws(() => bytes(v));
});
test('source length and digest are checked independently', () => {
  const ref = { bytes: 2, sha256: sha('ab') };
  checkBytes('test', Buffer.from('ab'), ref);
  assert.throws(() => checkBytes('test', Buffer.from('a'), ref), /byte count/);
  assert.throws(() => checkBytes('test', Buffer.from('aa'), ref), /sha256/);
});
test('results are joined by group and case IDs, irrespective of order', () => {
  const x = structuredClone(raw);
  x.expectedResults.testGroups.reverse().forEach((g) => g.tests.reverse());
  assert.deepEqual(loadCases(x), loaded);
});
test('a missing expected verdict cannot become a negative example', () => {
  const x = structuredClone(raw);
  x.expectedResults.testGroups[0].tests.pop();
  assert.throws(() => loadCases(x));
});
test('a duplicate upstream ID is a harness error', () => {
  const x = structuredClone(raw);
  x.prompt.testGroups[0].tests.push(x.prompt.testGroups[0].tests[0]);
  assert.throws(() => loadCases(x), /duplicate/);
});
test('a changed field in the source pair is caught', () => {
  const x = structuredClone(raw);
  x.wy65.testGroups[0].tests[1].msg = '00';
  assert.throws(() => loadCases(x));
});
test('no exception, skip or absent return is evidence of rejection', () => {
  const one = loaded.cases.filter((r) => r.id === 'a3.40');
  for (const fn of [
    () => {
      throw Error('fixture error');
    },
    () => undefined,
    () => 0,
  ]) {
    const x = summarize(measure(one, fn));
    assert.equal(x.error, 1);
    assert.equal(x.executed, 0);
    assert.equal(x.matched, 0);
  }
  let calls = 0;
  const idle = measure(
    one,
    () => {
      calls++;
    },
    'full',
    () => false,
  );
  assert.equal(calls, 0);
  assert.equal(summarize(idle).unsupported, 1);
  assert.equal(summarize(idle).negative, 0);
});
test('coverage and capability filters differ without changing executed rows', () => {
  const scoped = measure(loaded.cases, native, 'empty');
  const limited = measure(loaded.cases, native, 'full', (r) => !r.ctx);
  assert.equal(summarize(scoped).excluded, 59);
  assert.equal(summarize(limited).unsupported, 59);
  assert.equal(summarize(limited).disposition, 'investigate');
  assert.deepEqual(
    scoped.filter((r) => r.inScope).map((r) => r.id),
    limited.filter((r) => r.match === 'yes').map((r) => r.id),
  );
});
test('defaulted context and explicit empty are different calls with equal bytes', () => {
  const full = measure(loaded.cases, native);
  for (const set of ['44', '65', '87']) {
    const [a, b] = [1, 2].map((n) => full.find((r) => r.id === 'wy' + set + '.' + n));
    assert.equal(a.inputId, b.inputId);
    assert.notEqual(a.form, b.form);
  }
});
test('the pooled maximum hides three one-sided parameter slices', () => {
  const x = report(measure(loaded.cases, native, 'max')).filter((r) => r.suite === 'ACVP');
  assert.equal(x[0].disposition, 'both_observed');
  assert.deepEqual(
    x.slice(1).map((r) => r.disposition),
    ['no_negative', 'no_positive', 'no_positive'],
  );
});
test('unsupported additional cases cannot fill an outcome cell', () => {
  const x = measure(loaded.cases, native, 'full', (r) => r.id !== 'wy44.2');
  assert.throws(() => selection(x));
});
test('a skipped verification is a missing observation, not a verdict', () => {
  const x = new Map(status);
  x.delete('m.R.A.ml');
  assert.throws(() => trace(fromDisk(), x, [get('T11')]), /missing verification/);
});
test('a replay check must belong to the event being processed', () => {
  const v = fromDisk();
  v.checks.find((c) => c.id === 'm.R.A.ml').msg = 'J';
  const vm = build(v, status),
    s = vm.empty();
  vm.apply(s, { event: 'H' });
  const before = structuredClone(s);
  const result = vm.apply(s, { event: 'R' });
  assert.equal(result.status, 'reject');
  assert.equal(result.reason, 'foreign_proof');
  assert.deepEqual(s, before);
});
test('no duplicate current or prior credit for a repeated attachment', () => {
  const rows = trace(fromDisk(), status, [get('T08')]).rows;
  assert.equal(rows.at(-1).before, rows.at(-1).after);
  assert.equal(rows.at(-1).reason, 'duplicate');
});
test('missing approval, stale authority, revoked role and altered intent are distinct', () => {
  const v = fromDisk(),
    vm = build(v, status),
    s = vm.empty();
  for (const event of ['H', 'R', 'J']) vm.apply(s, { event });
  const copy = structuredClone(s);
  const live = get('R07').steps.find((st) => st.release).release;
  for (const [edits, reason] of [
    [{ approval: false }, 'missing_consent'],
    [{ roleHead: 'role8' }, 'stale_snapshot'],
    [{ role: 'role8', roleHead: 'role8' }, 'revoked'],
    [{ change: { amount: 20001 } }, 'changed_intent'],
  ]) {
    assert.equal(vm.apply(s, { release: { ...live, ...edits } }).reason, reason);
    assert.deepEqual(s, copy);
  }
});
test('restore separates a previous remote receipt from a fresh mandate', () => {
  const end = trace(fromDisk(), status, [get('R22'), get('R23')]).ends;
  assert.deepEqual(end.R22.receipts, []);
  assert.deepEqual(end.R23.receipts, ['renewed']);
});
