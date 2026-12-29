import assert from 'node:assert/strict';
import { build, stateHash } from './replay.mjs';

function combinations(names, values) {
  if (!names.length) return [{}];
  const [head, ...tail] = names;
  return values.flatMap((v) => combinations(tail, values).map((r) => ({ [head]: v, ...r })));
}

export function runMatrix(file, results) {
  const vm = build(file, results),
    rows = [];
  const h = vm.empty();
  assert.equal(vm.apply(h, { event: 'H' }).status, 'accept');
  const r = structuredClone(h);
  assert.equal(vm.apply(r, { event: 'R' }).status, 'accept');
  for (const proofs of combinations(['C', 'A', 'D'], ['none', 'ed', 'ml', 'both'])) {
    const pair = (actor) => proofs[actor] === 'both';
    const majority =
      (pair('C') && pair('A')) || (pair('C') && pair('D')) || (pair('A') && pair('D'));
    for (const [event, start] of [
      ['R', h],
      ['J', r],
    ]) {
      const s = structuredClone(start);
      const d = vm.apply(s, { event, proofs });
      const wanted = event === 'R' ? pair('C') && pair('A') : majority;
      assert.equal(d.status === 'accept', wanted);
      if (!wanted) assert.deepEqual(s, start);
      rows.push({
        event,
        C: proofs.C,
        A: proofs.A,
        D: proofs.D,
        status: d.status,
        reason: d.reason,
        after: stateHash(s),
      });
    }
  }
  const clauses = [];
  for (const clause of combinations(['A', 'B', 'C', 'D'], ['none', 'both'])) {
    const d = vm.apply(vm.empty(), { clause });
    assert.equal(
      d.reason === 'met',
      Object.values(clause).every((v) => v === 'both'),
    );
    clauses.push({ ...clause, result: d.reason });
  }
  assert.equal(rows.filter((x) => x.event === 'J' && x.status === 'accept').length, 10);
  assert.equal(rows.filter((x) => x.event === 'R' && x.status === 'accept').length, 4);
  return { rows, clauses };
}

export function runSchedules(file, results, target) {
  const vm = build(file, results),
    rows = [];
  // Independently schedule arrival of the boundary record (B), delegation
  // (D) and local capability (M). Bits select reloads after withheld steps.
  for (const order of ['BDM', 'BMD', 'DBM', 'DMB', 'MBD', 'MDB']) {
    for (let mask = 0; mask < 8; mask++) {
      let s = vm.empty();
      assert.equal(vm.apply(s, { event: 'H' }).status, 'accept');
      const prefix = stateHash(s),
        seen = new Set(),
        reasons = [];
      for (const [i, token] of [...order].entries()) {
        const d = vm.apply(s, {
          event: 'R',
          marker: seen.has('B') ? 'B' : null,
          delegation: seen.has('D') ? 'D' : null,
          noML: !seen.has('M'),
        });
        assert.equal(d.status, 'hold');
        assert.equal(stateHash(s), prefix);
        reasons.push(d.reason);
        if (mask & (1 << i)) s = JSON.parse(JSON.stringify(s));
        seen.add(token);
      }
      for (const event of ['R', 'J']) {
        assert.equal(vm.apply(s, { event }).status, 'accept');
        assert.equal(vm.apply(s, { event }).status, 'noop');
      }
      assert.deepEqual(s, target);
      rows.push({ order, mask, held: reasons.join('|'), after: stateHash(s) });
    }
  }
  return rows;
}
