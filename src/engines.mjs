import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { bytes } from './io.mjs';

// Standard SPKI headers for fixed-length raw public keys. No algorithm parameters.
// Labels, public-key sizes, signature sizes and DER prefixes are explicit.
export const keys = {
  Ed25519: ['ed25519', 32, 64, '302a300506032b6570032100'],
  'ML-DSA-44': ['ml-dsa-44', 1312, 2420, '30820532300b06096086480165030403110382052100'],
  'ML-DSA-65': ['ml-dsa-65', 1952, 3309, '308207b2300b0609608648016503040312038207a100'],
  'ML-DSA-87': ['ml-dsa-87', 2592, 4627, '30820a32300b060960864801650304031303820a2100'],
};
export function decode(r) {
  assert(Object.hasOwn(keys, r.alg));
  const [kind, p, s, head] = keys[r.alg];
  const pk = bytes(r.pk),
    msg = bytes(r.msg),
    sig = bytes(r.sig);
  const ctx = r.ctx === null ? undefined : bytes(r.ctx);
  assert.equal(pk.length, p);
  assert.equal(sig.length, s);
  assert(ctx === undefined || (r.alg !== 'Ed25519' && ctx.length <= 255));
  return { kind, pk, msg, sig, ctx, head };
}
export function native(r) {
  const { kind, pk, msg, sig, ctx, head } = decode(r);
  const key = createPublicKey({
    key: Buffer.concat([bytes(head), pk]),
    format: 'der',
    type: 'spki',
  });
  assert.equal(key.asymmetricKeyType, kind);
  return verify(null, msg, ctx === undefined ? key : { key, context: ctx }, sig);
}
export async function nobleEngine() {
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import('@noble/post-quantum/ml-dsa.js');
  const ml = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
  return (r) => {
    const { pk, msg, sig, ctx } = decode(r);
    if (r.alg === 'Ed25519') return ed25519.verify(sig, msg, pk, { zip215: false });
    return ctx === undefined
      ? ml[r.alg].verify(sig, msg, pk)
      : ml[r.alg].verify(sig, msg, pk, { context: ctx });
  };
}
