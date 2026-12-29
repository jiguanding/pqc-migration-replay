/* One-shot generation into a NEW file. No key material is written except
   public keys. The checked-in file is the reproducible verification input. */
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { bytes, hex } from './src/io.mjs';
import { keys as types, native } from './src/engines.mjs';
import { suite, domain, commitment, digest, proofId } from './src/state.mjs';

const path = process.argv[2];
assert(path, 'supply a new output path');
const keys = {},
  messages = {},
  checks = [],
  priv = {};
const file = { format: 'migration-replay/1', keys, messages, checks };
for (const actor of [
  'old',
  'boundary',
  'delegate',
  'directory',
  'registry',
  'mandate',
  'approver',
  'journal',
  'A',
  'B',
  'C',
  'D',
  'E',
  'F',
  'G',
  'X',
  'I',
  'K',
  'L',
  'holder',
]) {
  priv[actor] = {};
  keys[actor] = {};
  const supported = actor.length === 1 || actor === 'holder' ? suite : ['Ed25519'];
  for (const alg of supported) {
    const [kind, size, , prefix] = types[alg];
    const pair = generateKeyPairSync(kind);
    priv[actor][alg] = pair.privateKey;
    const spki = pair.publicKey.export({ type: 'spki', format: 'der' });
    assert.equal(hex(spki.subarray(0, -size)), prefix);
    keys[actor][alg] = hex(spki.subarray(-size));
  }
}
function add(name, payload, actors) {
  assert(!messages[name]);
  const m = Buffer.from(JSON.stringify({ lab: 'migration-1', ...payload }), 'utf8');
  messages[name] = hex(m);
  for (const signer of actors)
    for (const alg of Object.keys(keys[signer])) {
      const ctx = alg === 'Ed25519' ? null : domain;
      const k = priv[signer][alg];
      const sig = hex(sign(null, m, ctx === null ? k : { key: k, context: bytes(ctx) }));
      checks.push({
        id: proofId(name, signer, alg),
        msg: name,
        signer,
        alg,
        ctx,
        sig,
        expected: true,
      });
    }
  return digest(messages[name]);
}
const commit = (actors) => actors.map((a) => commitment(keys, a));
const H = add(
  'H',
  {
    kind: 'history',
    issuer: 'issuer-7',
    seq: 0,
    prev: null,
    profile: 'legacy',
    actors: ['old'],
    threshold: 1,
    next: commit(['A', 'B', 'C']),
    nextThreshold: 2,
  },
  ['old'],
);
function establish(name, kind, seq, prev, actors, index, next, proofs) {
  return add(
    name,
    {
      kind,
      issuer: 'issuer-7',
      seq,
      prev,
      profile: 'dual',
      actors,
      publicKeys: actors.map((a) => keys[a]),
      priorIndex: index,
      threshold: 2,
      next: commit(next),
      nextThreshold: 2,
    },
    proofs,
  );
}
const R = establish(
  'R',
  'rotate',
  1,
  H,
  ['C', 'A', 'D'],
  [2, 0, null],
  ['E', 'F', 'G'],
  ['C', 'A', 'D'],
);
const X = establish(
  'X',
  'rotate',
  1,
  H,
  ['C', 'X', 'D'],
  [2, 0, null],
  ['E', 'F', 'G'],
  ['C', 'X'],
);
for (const [name, activation] of [
  ['B', R],
  ['BX', X],
]) {
  add(
    name,
    {
      kind: 'cutover',
      issuer: 'issuer-7',
      prev: H,
      sequence: 1,
      activation,
      profile: 'dual',
      required: suite,
      context: domain,
    },
    ['boundary'],
  );
}
const J = add(
  'J',
  { kind: 'record', issuer: 'issuer-7', seq: 2, prev: R, profile: 'dual', value: 'renewal-36' },
  ['C', 'A', 'D'],
);
add('D', { kind: 'delegation', issuer: 'issuer-7', target: R, active: true }, ['delegate']);
add('DX', { kind: 'delegation', issuer: 'issuer-7', target: X, active: true }, ['delegate']);
const U = establish(
  'U',
  'recovery',
  3,
  J,
  ['F', 'G', 'E'],
  [1, 2, 0],
  ['I', 'K', 'L'],
  ['F', 'E', 'G'],
);
add('DU', { kind: 'delegation', issuer: 'issuer-7', target: U, active: true }, ['delegate']);
add('recoveryOK', { kind: 'recovery-approval', issuer: 'issuer-7', target: U, after: J }, [
  'boundary',
]);
add(
  'directory2',
  {
    kind: 'directory',
    revision: 2,
    before: 'w1',
    after: 'w2',
    route: 'https://w2.example.invalid/',
  },
  ['directory'],
);
add(
  'weighted',
  {
    kind: 'weight-example',
    halfUnitClauses: [
      ['A', 'B'],
      ['C', 'D'],
    ],
  },
  ['A', 'B', 'C', 'D'],
);
for (const [rev, active] of [
  [7, true],
  [8, false],
  [9, true],
]) {
  add(
    'role' + rev,
    { kind: 'role', subject: 'holder', role: 'operator', revision: rev, active, validThrough: 160 },
    ['registry'],
  );
}
for (const [rev, ceiling] of [
  [5, 25000],
  [6, 5000],
]) {
  add(
    'limit' + rev,
    {
      kind: 'mandate',
      revision: rev,
      role: 'operator',
      ceiling,
      network: 'L1-test',
      asset: 'units',
      payee: 'p1',
      validThrough: 155,
    },
    ['mandate'],
  );
}
for (const [name, revision, amount] of [
  ['request', 7, 20000],
  ['renewed', 9, 20000],
  ['large', 7, 40000],
]) {
  add(
    name,
    {
      kind: 'transfer',
      ref: name,
      subject: 'holder',
      roleRevision: revision,
      mandateRevision: 5,
      network: 'L1-test',
      asset: 'units',
      payee: 'p1',
      amount,
      validThrough: 140,
    },
    ['holder', 'approver'],
  );
}
for (const [revision, spent] of [
  [0, []],
  [1, ['request']],
]) {
  add(
    'journal' + revision,
    { kind: 'receipt-snapshot', account: 'holder', revision, spent, validThrough: 155 },
    ['journal'],
  );
}
// A well-formed signature on a different lab message, evaluated on J.
const original = checks.find((t) => t.id === proofId('R', 'A', suite[1]));
checks.push({ ...original, id: 'm.J.A.other', msg: 'J', expected: false });
for (const c of checks) {
  assert.equal(native({ ...c, pk: keys[c.signer][c.alg], msg: messages[c.msg] }), c.expected, c.id);
}
writeFileSync(path, JSON.stringify(file, null, 2) + '\n', { flag: 'wx' });
console.log('Created', Object.keys(messages).length, 'messages and', checks.length, 'observations');
