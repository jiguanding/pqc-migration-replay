import assert from 'node:assert/strict';

// The nine slices are analysis choices. They are not ACVP capability groups.
// A row belongs to exactly one slice and supplies at most one expected value.
export const extraIds = ['wy44.2', 'wy65.2', 'wy87.2', 'wy65.4', 'wy87.4', 'x44.2-4'];
const parameters = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const lengths = { 0: (n) => n === 0, '1..254': (n) => n >= 1 && n <= 254, 255: (n) => n === 255 };

const adjacent = {
  0: (n) => n === 0,
  1: (n) => n === 1,
  '2..253': (n) => n >= 2 && n <= 253,
  254: (n) => n === 254,
  255: (n) => n === 255,
};
export function grid(rows, phase, detailed = false) {
  const filter = detailed ? adjacent : lengths;
  const buckets = detailed ? ['0', '1', '2..253', '254', '255'] : ['0', '1..254', '255'];
  const table = [];
  for (const alg of parameters)
    for (const bucket of buckets) {
      const local = rows.filter((r) => r.alg === alg && filter[bucket](r.ctxBytes));
      const selected = local.filter((r) => r.inScope);
      const executed = selected.filter((r) => r.match !== 'n/a');
      const ok = executed.filter((r) => r.match === 'yes');
      const positive = ok.filter((r) => r.expected === 'accept').length;
      const negative = ok.length - positive;
      table.push({
        phase,
        alg,
        bucket,
        listed: local.length,
        eligible: selected.length,
        executed: executed.length,
        matched: ok.length,
        positive,
        negative,
        distinct: new Set(ok.map((r) => r.inputId)).size,
        added: local
          .filter((r) => r.source !== 'ACVP')
          .map((r) => r.id)
          .sort()
          .join('|'),
        witnessed: positive > 0 && negative > 0,
      });
    }
  return table;
}
export function selection(fullRows) {
  const base = fullRows.filter((r) => r.source === 'ACVP');
  const selected = fullRows.filter((r) => r.source === 'ACVP' || extraIds.includes(r.id));
  assert.equal(selected.length, 51);
  const count = (g) => g.filter((r) => r.witnessed).length;
  const initial = grid(base, 'base45'),
    final = grid(selected, 'plus6');
  assert.equal(count(initial), 3);
  assert.equal(count(final), 9);
  assert.equal(
    initial.reduce((n, r) => n + Number(!r.positive) + Number(!r.negative), 0),
    6,
  );
  const drop = extraIds.map((id) => {
    const ablated = grid(
      selected.filter((r) => r.id !== id),
      'omit-one',
    );
    const open = ablated.filter((r) => !r.witnessed);
    assert.equal(open.length, 1, id);
    const { alg, bucket, positive } = open[0];
    return {
      omitted: id,
      remaining: 50,
      complete: count(ablated),
      alg,
      bucket,
      missing: positive ? 'reject' : 'accept',
    };
  });
  const sensitivity = [
    ...grid(base, 'base45', true),
    ...grid(selected, 'plus6', true),
    ...grid(fullRows, 'extended75', true),
  ];
  assert.equal(count(sensitivity.filter((r) => r.phase === 'plus6')), 9);
  assert.equal(count(sensitivity.filter((r) => r.phase === 'extended75')), 9);
  return { sensitivity, cells: [...initial, ...final], drop, selected };
}
