// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
import assert from 'node:assert/strict';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { fingerprint } from '../src/coverage.mjs';
const engines = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const hex = (x) => Buffer.from(x, 'hex');
const shape = (ctx) => (ctx === undefined ? 'omitted' : ctx.length === 0 ? 'empty' : 'nonempty');

for (const row of readFileSync(0, 'utf8').trimEnd().split('\n')) {
  const [data, mode, id, alg, input, want, pk, msg, sig, c, head] = row.split('\t');
  const ctx = want === 'omitted' ? undefined : hex(c);
  const key = createPublicKey({ key: hex(head + pk), format: 'der', type: 'spki' });
  const args = [null, hex(msg), ctx === undefined ? key : { key, context: ctx }, hex(sig)];
  const noble = [hex(sig), hex(msg), hex(pk)];
  if (ctx !== undefined) noble.push({ context: ctx });
  for (const engine of ['node', 'noble']) {
    const js = engine === 'node';
    const holder = js ? args[2] : noble[3];
    const actual = holder && Object.hasOwn(holder, 'context') ? holder.context : undefined;
    const call = shape(actual);
    assert.equal(call, want);
    const rawKey = js ? (holder.key ?? holder).export({ type: 'spki', format: 'der' }) : noble[2];
    if (js) assert.deepEqual(rawKey.subarray(0, head.length / 2), hex(head));
    const fp = fingerprint({
      alg,
      pk: (js ? rawKey.subarray(head.length / 2) : rawKey).toString('hex'),
      msg: (js ? args : noble)[1].toString('hex'),
      sig: (js ? args[3] : noble[0]).toString('hex'),
      ctx: actual?.toString('hex') ?? null,
    });
    assert.equal(fp, input);
    let result = 'error';
    try {
      const v = js ? verify(...args) : engines[alg].verify(...noble);
      if (typeof v === 'boolean') result = v ? 'accept' : 'reject';
    } catch (e) {
      console.error(data, mode, id, engine, e.name);
    }
    console.log([data, mode, id, engine, fp, call, result].join('\t'));
  }
}
