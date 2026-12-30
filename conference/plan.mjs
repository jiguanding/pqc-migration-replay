// SPDX-License-Identifier: Apache-2.0
// This is the only producer. No expected decision is sent to a verifier.
import { mkdirSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { corpora, bytes } from '../src/io.mjs';
import { loadCases, fingerprint, sets } from '../src/coverage.mjs';
import { extraIds } from '../src/selection.mjs';
import { decode } from '../src/engines.mjs';

const out = process.argv[2];
mkdirSync(out, { recursive: true });
const source = await corpora(process.argv.includes('--fetch'));
const replay = loadCases(source).cases;
const positives = [];
for (const alg of sets) {
  const pre = 'wy' + alg.slice(-2);
  const doc = source[pre];
  for (const g of doc.testGroups) {
    assert.equal(g.type, 'MlDsaVerify');
    for (const t of g.tests) {
      if (t.result !== 'valid') continue;
      positives.push({
        id: pre + '.' + t.tcId,
        alg,
        pk: g.publicKey,
        msg: t.msg,
        sig: t.sig,
        ctx: t.ctx ?? null,
        expected: true,
        labels: [...new Set(t.flags)].sort(),
      });
    }
  }
}
positives.sort(
  (a, b) => a.alg.localeCompare(b.alg) || Number(a.id.split('.')[1]) - Number(b.id.split('.')[1]),
);
// Schedule one call per row, one per first or last representative,
// one per (input, source form), and one per row after default filling.
// W additionally has a schedule that preserves the source flag set.
const head =
  'dataset\tmode\tid\talgorithm\tinputId\toriginal\tshape\tbytes\tselected\texpected\trepresentative';
const plan = [head],
  calls = [];
const hex = (s) => bytes(s).toString('hex');
for (const [dataset, rows] of [
  ['R', replay],
  ['W', positives],
]) {
  assert.equal(new Set(rows.map((r) => r.id)).size, rows.length);
  const modes = ['each', 'first', 'last', 'forms', 'fill'];
  if (dataset === 'W') modes.push('labels');
  for (const mode of modes) {
    const picks = new Map();
    const group = (r) => {
      const shapeKey = mode === 'forms' || mode === 'labels';
      return JSON.stringify([
        fingerprint(r),
        shapeKey && r.ctx === null,
        mode === 'labels' ? r.labels : [],
      ]);
    };
    for (const r of mode === 'last' ? [...rows].reverse() : rows) {
      const key = group(r);
      if (!picks.has(key)) picks.set(key, r.id);
    }
    for (const r of rows) {
      const { head } = decode(r);
      const sourceForm = r.ctx === null ? 'omitted' : r.ctx === '' ? 'empty' : 'nonempty';
      const shape = mode === 'fill' && sourceForm === 'omitted' ? 'empty' : sourceForm;
      const input = fingerprint(r);
      const rep = mode === 'each' || mode === 'fill' ? r.id : picks.get(group(r));
      const select = dataset === 'W' || r.source === 'ACVP' || extraIds.includes(r.id);
      plan.push(
        [
          dataset,
          mode,
          r.id,
          r.alg,
          input,
          sourceForm,
          shape,
          (r.ctx ?? '').length / 2,
          Number(select),
          r.expected ? 'accept' : 'reject',
          rep,
        ].join('\t'),
      );
      if (rep !== r.id) continue;
      calls.push(
        [
          dataset,
          mode,
          r.id,
          r.alg,
          input,
          shape,
          hex(r.pk),
          hex(r.msg),
          hex(r.sig),
          hex(r.ctx ?? ''),
          head,
        ].join('\t'),
      );
    }
  }
}
writeFileSync(out + '/plan.tsv', plan.join('\n') + '\n');
writeFileSync(out + '/input.tsv', calls.join('\n') + '\n');
