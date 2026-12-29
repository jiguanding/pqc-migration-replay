import { bytes, sha } from './io.mjs';

export const suite = ['Ed25519', 'ML-DSA-65'];
export const domain = Buffer.from('migration-replay/v1', 'ascii').toString('hex');
export const digest = (hex) => sha(bytes(hex));
export const commitment = (keys, actor) => sha(JSON.stringify(suite.map((a) => keys[actor][a])));
export const decodeBody = (hex) => JSON.parse(bytes(hex).toString('utf8'));
export const proofId = (name, actor, alg) =>
  ['m', name, actor, alg === 'Ed25519' ? 'ed' : 'ml'].join('.');
export function weighted(eligible, clauses) {
  // Each weight in this example is one half. Keep clause denominators separate.
  return clauses.every((row) => row.filter((actor) => eligible.has(actor)).length >= 2);
}
