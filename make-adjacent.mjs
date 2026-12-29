// A reproducible recipe for the secondary controls. Only the frozen public
// fixture is byte-stable. Re-running this generator creates fresh keys.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { generateKeyPairSync, sign } from 'node:crypto';
import { keys as types, native } from './src/engines.mjs';
import { sets } from './src/coverage.mjs';
import { hex } from './src/io.mjs';

const file = process.argv[2];
assert(file, 'supply a new output path');
const msg = Buffer.from('ML-DSA context length control v1', 'ascii');
const contexts = [Buffer.from([0]), Buffer.from(Array.from({ length: 254 }, (_, i) => i))];
const keys = {},
  checks = [];
for (const alg of sets) {
  const [name, size, , prefix] = types[alg];
  const { publicKey, privateKey } = generateKeyPairSync(name);
  const der = publicKey.export({ type: 'spki', format: 'der' });
  assert.equal(hex(der.subarray(0, -size)), prefix);
  const signer = 'test' + alg.slice(-2);
  const pk = hex(der.subarray(-size));
  keys[signer] = { [alg]: pk };
  for (const origin of contexts) {
    const sig = hex(sign(null, msg, { key: privateKey, context: origin }));
    for (const ctx of contexts) {
      const id = ['adj', alg.slice(-2), origin.length, ctx.length].join('.');
      const expected = ctx.equals(origin);
      assert.equal(native({ pk, msg: hex(msg), sig, alg, ctx: hex(ctx) }), expected);
      checks.push({ id, signer, alg, msg: 'control', ctx: hex(ctx), sig, expected });
    }
  }
}
writeFileSync(
  file,
  JSON.stringify({ format: 'adjacent/1', keys, messages: { control: hex(msg) }, checks }, null, 2) +
    '\n',
  { flag: 'wx' },
);
