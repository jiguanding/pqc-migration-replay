// Pass arguments through unchanged. Inspect only the public JS call boundary.
import assert from 'node:assert/strict';
import { KeyObject, verify as nodeVerify } from 'node:crypto';
import * as noble from '@noble/post-quantum/ml-dsa.js';
export { createPublicKey } from 'node:crypto';

const calls = [];
export function takeCall() {
  assert.equal(calls.length, 1, 'expected exactly one observed call');
  return calls.pop();
}

function record(api, args, options) {
  const present = options !== undefined;
  if (present) {
    assert(Object.hasOwn(options, 'context'));
    assert(options.context instanceof Uint8Array);
    assert.equal(options.context.byteLength, 0);
  }
  calls.push({ api, argc: args.length, passed: present ? 'empty' : 'omitted' });
}

export function verify(...args) {
  assert.equal(args.length, 4);
  const key = args[2];
  if (key instanceof KeyObject) {
    assert(!('context' in key));
    record('node', args, undefined);
  } else {
    assert(key.key instanceof KeyObject);
    record('node', args, key);
  }
  return nodeVerify(...args);
}

function observe(impl) {
  return {
    verify(...args) {
      assert(args.length === 3 || (args.length === 4 && args[3] !== undefined));
      record('noble', args, args[3]);
      return impl.verify(...args);
    },
  };
}

export const ml_dsa44 = observe(noble.ml_dsa44);
export const ml_dsa65 = observe(noble.ml_dsa65);
export const ml_dsa87 = observe(noble.ml_dsa87);
