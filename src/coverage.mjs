import assert from 'node:assert/strict';
import { indexed, sha, bytes } from './io.mjs';
import { decode } from './engines.mjs';

export const sets = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const key = (n) => 'wy' + n.slice(-2);
const asHex = (x) => bytes(x).toString('hex');
export function fingerprint(r) {
  // Collapse the documented default only at the mathematical-input layer.
  // Algorithm and interface are fixed. Positional JSON holds lowercase hex.
  return sha(JSON.stringify([r.alg, asHex(r.pk), asHex(r.msg), asHex(r.sig), asHex(r.ctx ?? '')]));
}
export function loadCases({ prompt: p, expectedResults: e, ...wy }) {
  for (const doc of [p, e]) {
    assert.deepEqual(
      [doc.vsId, doc.algorithm, doc.mode, doc.revision, doc.isSample],
      [42, 'ML-DSA', 'sigVer', 'FIPS204', false],
    );
  }
  const prompts = indexed(p.testGroups, 'tgId'),
    answers = indexed(e.testGroups, 'tgId');
  assert.deepEqual(new Set(prompts.keys()), new Set(answers.keys()));
  const cases = [],
    omitted = [];
  for (const [tg, g] of prompts) {
    if (g.signatureInterface !== 'external' || g.preHash !== 'pure') {
      omitted.push({
        tg,
        mode: g.signatureInterface === 'internal' ? 'internal' : 'preHash',
        rows: g.tests.length,
      });
      continue;
    }
    assert.equal(g.testType, 'AFT');
    assert(sets.includes(g.parameterSet));
    const tests = indexed(g.tests, 'tcId'),
      results = indexed(answers.get(tg).tests, 'tcId');
    assert.deepEqual(new Set(tests.keys()), new Set(results.keys()));
    for (const [tc, t] of tests) {
      assert(Object.hasOwn(t, 'context'));
      cases.push({
        id: 'a' + tg + '.' + tc,
        source: 'ACVP',
        alg: g.parameterSet,
        pk: t.pk,
        msg: t.message,
        sig: t.signature,
        ctx: asHex(t.context),
        expected: results.get(tc).testPassed,
      });
    }
  }
  assert.deepEqual([...new Set(cases.map((r) => r.id.split('.')[0]))].sort(), ['a1', 'a3', 'a5']);
  assert.equal(cases.length, 45);
  assert.equal(
    omitted.reduce((n, o) => n + o.rows, 0),
    135,
  );
  for (const alg of sets) {
    const doc = wy[key(alg)];
    assert.equal(doc.algorithm, alg);
    const all = doc.testGroups.flatMap((g) => g.tests.map((t) => ({ ...t, pk: g.publicKey })));
    assert.equal(all.length, doc.numberOfTests);
    const lookup = indexed(all, 'tcId');
    const first = [1, 2, 3, 4].map((i) => lookup.get(i));
    const base = first[0];
    assert(!Object.hasOwn(base, 'ctx'));
    assert.equal(first[1].sig, base.sig);
    assert.deepEqual(
      first.map((t) => (t.ctx === undefined ? null : bytes(t.ctx).length)),
      [null, 0, 7, 255],
    );
    assert.equal(new Set(first.map((t) => t.sig)).size, 3);
    for (const t of first) {
      assert.equal(t.result, 'valid');
      assert.equal(t.pk, base.pk);
      assert.equal(t.msg, base.msg);
      cases.push({
        id: key(alg) + '.' + t.tcId,
        source: 'Wycheproof',
        alg,
        pk: t.pk,
        msg: t.msg,
        sig: t.sig,
        ctx: t.ctx ?? null,
        expected: true,
      });
    }
    // Only context changes relative to the source row. Derived expectations
    // belong to this experiment, never to the upstream project.
    for (const from of first.slice(1))
      for (const to of first.slice(1)) {
        if (from.tcId === to.tcId) continue;
        cases.push({
          id: 'x' + alg.slice(-2) + '.' + from.tcId + '-' + to.tcId,
          source: 'Derived',
          alg,
          pk: from.pk,
          msg: from.msg,
          sig: from.sig,
          ctx: to.ctx,
          expected: false,
        });
      }
  }
  assert.equal(indexed(cases, 'id').size, 75);
  for (const r of cases) {
    decode(r);
    assert.equal(typeof r.expected, 'boolean');
  }
  return {
    cases: cases.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    omitted: omitted.sort((a, b) => a.tg - b.tg),
  };
}
export const profiles = {
  full: () => true,
  empty: (r) => (r.ctx ?? '') === '',
  explicitEmpty: (r) => r.ctx === '',
  nonempty: (r) => (r.ctx ?? '') !== '',
  max: (r) => r.ctx?.length === 510,
};
export function measure(cases, plugin, profile = 'full', available = () => true) {
  assert(Object.hasOwn(profiles, profile));
  return cases.map((r) => {
    const inScope = profiles[profile](r);
    const reason = !inScope ? 'out_of_scope' : !available(r) ? 'unsupported' : null;
    let result = reason;
    if (result === null) {
      // Exceptions are harness/provider errors. Never coerce an exception to false.
      try {
        const v = plugin(r);
        assert.equal(typeof v, 'boolean');
        result = v ? 'accept' : 'reject';
      } catch {
        result = 'error';
      }
    }
    const expected = r.expected ? 'accept' : 'reject';
    return {
      id: r.id,
      source: r.source,
      alg: r.alg,
      form: r.ctx === null ? 'omitted' : 'explicit',
      ctxBytes: (r.ctx ?? '').length / 2,
      inputId: fingerprint(r),
      profile,
      inScope,
      expected,
      result,
      match:
        result === 'accept' || result === 'reject' ? (result === expected ? 'yes' : 'no') : 'n/a',
    };
  });
}
export function summarize(rows) {
  const scope = rows.filter((r) => r.inScope);
  const run = scope.filter((r) => r.match !== 'n/a');
  const ok = run.filter((r) => r.match === 'yes');
  const pos = run.filter((r) => r.expected === 'accept');
  const neg = run.filter((r) => r.expected === 'reject');
  const n = (reason) => rows.filter((r) => r.result === reason).length;
  const npos = pos.filter((r) => r.match === 'yes').length,
    nneg = neg.filter((r) => r.match === 'yes').length;
  return {
    listed: rows.length,
    inScope: scope.length,
    excluded: n('out_of_scope'),
    unsupported: n('unsupported'),
    error: n('error'),
    executed: run.length,
    matched: ok.length,
    mismatch: run.length - ok.length,
    positive: pos.length,
    negative: neg.length,
    distinct: new Set(run.map((r) => r.inputId)).size,
    distinctPositive: new Set(pos.map((r) => r.inputId)).size,
    disposition:
      scope.length === 0
        ? 'empty'
        : ok.length !== scope.length
          ? 'investigate'
          : npos === 0
            ? 'no_positive'
            : nneg === 0
              ? 'no_negative'
              : 'both_observed',
  };
}
export function report(rows) {
  const summaries = [];
  const suites = {
    ACVP: ['ACVP'],
    Wycheproof: ['Wycheproof'],
    extended: ['ACVP', 'Wycheproof', 'Derived'],
  };
  for (const [suite, sources] of Object.entries(suites)) {
    for (const alg of ['all', ...sets]) {
      const filter = rows.filter(
        (r) => sources.includes(r.source) && (alg === 'all' || r.alg === alg),
      );
      summaries.push({ profile: rows[0].profile, suite, alg, ...summarize(filter) });
    }
  }
  return summaries;
}
