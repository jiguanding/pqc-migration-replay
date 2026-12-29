import assert from 'node:assert/strict';
import { isDeepStrictEqual as eq } from 'node:util';
import { bytes, sha, indexed } from './io.mjs';
import { suite, domain, digest, proofId, decodeBody, commitment, weighted } from './state.mjs';

const decision = (status, reason, current = [], prior = []) => ({ status, reason, current, prior });
const hold = (why, ...args) => decision('hold', why, ...args);
const reject = (why, ...args) => decision('reject', why, ...args);
const deny = (why) => decision('deny', why);
const empty = () => ({
  history: [],
  actors: [],
  threshold: 0,
  next: [],
  nextThreshold: 0,
  profile: 'none',
  witness: 'w1',
  route: null,
  receipts: [],
});
const head = (s) => s.history.at(-1) ?? null;
export const stateHash = (s) => sha(JSON.stringify(s));

export function build(file, results) {
  assert.equal(file.format, 'migration-replay/1');
  const checks = indexed(file.checks, 'id');
  const body = (name) => decodeBody(file.messages[name]);
  const hash = (name) => digest(file.messages[name]);
  function observe(name, actor, alg = suite[0], id = proofId(name, actor, alg)) {
    const c = checks.get(id);
    assert(c && c.msg === name && c.signer === actor && c.alg === alg, 'misbound check ' + id);
    assert.equal(c.ctx, alg === suite[0] ? null : domain);
    const value = results.get(c.id);
    assert.equal(typeof value, 'boolean', 'missing verification ' + id);
    return value;
  }
  function attested(name, actor, kind) {
    const b = body(name);
    return observe(name, actor) && b.lab === 'migration-1' && b.kind === kind;
  }
  function linked(name, actor, kind, target) {
    return (
      attested(name, actor, kind) &&
      body(name).issuer === 'issuer-7' &&
      body(name).target === target
    );
  }
  function positions(name, actors, submitted, options = {}) {
    const given = new Set(),
      evidence = new Map();
    for (const id of submitted) {
      const c = checks.get(id);
      if (!c || c.msg !== name || !actors.includes(c.signer) || !suite.includes(c.alg))
        return reject('foreign_proof');
      const label = c.signer + '/' + c.alg;
      if (given.has(label)) return reject('duplicate');
      given.add(label);
      // Capability is a simulated policy input. The reference engines
      // separately verify all raw controls, including this hidden proof.
      if (options.noML && c.alg === suite[1]) return hold('unsupported');
      if (!observe(name, c.signer, c.alg, id)) return reject('invalid_component');
      if (!evidence.has(c.signer)) evidence.set(c.signer, new Set());
      evidence.get(c.signer).add(c.alg);
    }
    return actors.filter((a) => evidence.get(a)?.size === suite.length);
  }
  function advance(state, b, name, current, prior) {
    state.history.push(hash(name));
    if (b.kind !== 'record') {
      Object.assign(state, {
        actors: b.actors,
        threshold: b.threshold,
        next: b.next,
        nextThreshold: b.nextThreshold,
        profile: b.profile,
      });
    }
    return decision('accept', name, current, prior);
  }
  function identifiers(name, groups) {
    const result = [];
    for (const [actor, form] of Object.entries(groups)) {
      assert(['both', 'ed', 'ml', 'none', 'other'].includes(form));
      if (['both', 'ed', 'other'].includes(form)) result.push(proofId(name, actor, suite[0]));
      if (['both', 'ml'].includes(form)) result.push(proofId(name, actor, suite[1]));
      if (form === 'other') result.push('m.J.A.other');
    }
    return result;
  }
  function event(s, o) {
    const name = o.event,
      b = body(name),
      id = hash(name);
    if (b.lab !== 'migration-1' || b.issuer !== 'issuer-7') return reject('wrong_domain');
    if (s.history[b.seq] === id) return decision('noop', 'already_applied');
    if (b.seq !== s.history.length || b.prev !== head(s)) return reject('not_successor');
    if (name === 'H') {
      if (
        !attested('H', 'old', 'history') ||
        b.profile !== 'legacy' ||
        b.seq !== 0 ||
        !eq(b.actors, ['old']) ||
        b.threshold !== 1 ||
        b.nextThreshold !== 2 ||
        b.next.length !== 3
      )
        return reject('bad_history');
      return advance(s, b, name, ['old'], []);
    }
    const rotating = name === 'R' || name === 'X',
      recovery = name === 'U',
      established = rotating || recovery;
    if (rotating) {
      const marker = o.marker === undefined ? (name === 'X' ? 'BX' : 'B') : o.marker;
      if (!marker) return hold('no_boundary');
      const m = body(marker);
      if (
        !attested(marker, 'boundary', 'cutover') ||
        m.activation !== id ||
        m.prev !== head(s) ||
        m.issuer !== b.issuer ||
        m.sequence !== b.seq ||
        !eq(m.required, suite) ||
        m.context !== domain ||
        m.profile !== b.profile ||
        s.profile !== 'legacy'
      )
        return reject('boundary_binding');
    }
    if (
      b.profile !== 'dual' ||
      (!rotating && s.profile !== 'dual') ||
      b.kind !== (rotating ? 'rotate' : recovery ? 'recovery' : 'record')
    )
      return reject('profile');
    const actors = established ? b.actors : s.actors;
    if (established) {
      const del = o.delegation === undefined ? { R: 'D', X: 'DX', U: 'DU' }[name] : o.delegation;
      if (!del) return hold('no_delegation');
      if (!linked(del, 'delegate', 'delegation', id) || !body(del).active)
        return reject('delegation_binding');
      if (recovery) {
        if (!o.approved) return hold('no_recovery_approval');
        if (
          !linked('recoveryOK', 'boundary', 'recovery-approval', id) ||
          body('recoveryOK').after !== head(s)
        )
          return reject('recovery_binding');
      }
      if (
        new Set(actors).size !== 3 ||
        actors.length !== 3 ||
        !eq(
          actors.map((a) => file.keys[a]),
          b.publicKeys,
        ) ||
        b.threshold !== 2 ||
        b.nextThreshold !== 2 ||
        b.next.length !== 3 ||
        new Set(b.next).size !== 3 ||
        b.priorIndex.length !== actors.length
      )
        return reject('key_list');
    }
    const chosen =
      o.proofs ??
      (recovery
        ? { F: 'both', E: 'both' }
        : name === 'X'
          ? { C: 'both', X: 'both' }
          : { C: 'both', A: 'both' });
    const supplied = identifiers(name, chosen);
    if (o.duplicate) supplied.push(supplied[0]);
    const current = positions(name, actors, supplied, o);
    if (!Array.isArray(current)) return current;
    const prior = [];
    if (established) {
      const used = new Set();
      for (let i = 0; i < actors.length; i++) {
        const p = b.priorIndex[i],
          actor = actors[i];
        if (p === null) continue;
        if (!Number.isInteger(p) || used.has(p) || s.next[p] !== commitment(file.keys, actor))
          return reject('prior_key', current, prior);
        used.add(p);
        if (current.includes(actor)) prior.push(p);
      }
    }
    if (current.length < (established ? b.threshold : s.threshold))
      return reject('current_threshold', current, prior);
    if (established && prior.length < s.nextThreshold)
      return reject('prior_threshold', current, prior);
    return advance(s, b, name, current, prior);
  }
  function release(s, o) {
    // Separate freshness facts supplied at release time by the test driver.
    // A restored local log cannot choose these heads in the model.
    const request = o.request ?? 'request',
      t = body(request),
      now = o.now ?? 120;
    if (s.history.length < 3 || s.history[2] !== hash('J')) return hold('incomplete_history');
    if (!o.roleHead || !o.limitHead || !o.role || !o.limit) return hold('no_live_head');
    if (hash(o.role) !== hash(o.roleHead) || hash(o.limit) !== hash(o.limitHead))
      return hold('stale_snapshot');
    if (!attested(o.role, 'registry', 'role') || !attested(o.limit, 'mandate', 'mandate'))
      return deny('bad_evidence');
    const r = body(o.role),
      m = body(o.limit);
    if (Math.min(r.validThrough, m.validThrough) < now) return hold('expired_evidence');
    if (!r.active || r.subject !== t.subject || r.role !== m.role) return deny('revoked');
    if (!eq({ ...t, ...(o.change ?? {}) }, t)) return deny('changed_intent');
    if (
      t.network !== m.network ||
      t.asset !== m.asset ||
      t.payee !== m.payee ||
      !Number.isSafeInteger(t.amount) ||
      t.amount < 1 ||
      t.amount > m.ceiling
    )
      return deny('mandate');
    if (t.roleRevision !== r.revision || t.mandateRevision !== m.revision)
      return deny('new_approval');
    if (t.validThrough < now) return deny('expired_intent');
    if (!o.approval || !attested(request, 'approver', 'transfer')) return deny('missing_consent');
    if (!o.accountPair || !suite.every((alg) => observe(request, t.subject, alg)))
      return deny('account_pair');
    if (s.receipts.includes(t.ref)) return decision('noop', 'used_reference');
    if (!o.journalHead || !o.journal) return hold('journal_offline');
    if (hash(o.journal) !== hash(o.journalHead)) return hold('journal_stale');
    const j = body(o.journal);
    if (!attested(o.journal, 'journal', 'receipt-snapshot') || j.account !== t.subject)
      return deny('journal_binding');
    if (j.validThrough < now) return hold('journal_expired');
    if (j.spent.includes(t.ref)) return decision('noop', 'remote_receipt');
    s.receipts.push(t.ref);
    return decision('release', 'approved');
  }
  function apply(s, op) {
    if (op.event) return event(s, op);
    if (op.release) return release(s, op.release);
    if (op.directory) {
      const w = body('directory2');
      if (
        !attested('directory2', 'directory', 'directory') ||
        s.witness !== w.before ||
        w.revision !== 2
      )
        return reject('directory_binding');
      s.witness = w.after;
      s.route = w.route;
      return decision('accept', 'directory_updated');
    }
    if (op.clause) {
      const b = body('weighted');
      const actors = b.halfUnitClauses.flat();
      const pos = positions('weighted', actors, identifiers('weighted', op.clause));
      if (!Array.isArray(pos)) return pos;
      return weighted(new Set(pos), b.halfUnitClauses)
        ? decision('observe', 'met', pos)
        : reject('clause', pos);
    }
    if (op.restart) return decision('observe', 'reloaded');
    throw Error('unrecognized operation');
  }
  return { apply, empty };
}

export function trace(file, results, scenarios) {
  const vm = build(file, results);
  const rows = [],
    ends = {};
  indexed(scenarios, 'id');
  for (const item of scenarios) {
    let state = vm.empty();
    for (const [i, op] of item.steps.entries()) {
      if (op.restart) state = JSON.parse(JSON.stringify(state));
      const before = stateHash(state);
      const trial = structuredClone(state);
      const verdict = vm.apply(trial, op);
      if (['accept', 'release'].includes(verdict.status)) state = trial;
      else assert.equal(stateHash(trial), before, item.id + ' changed a withheld state');
      assert.equal(verdict.status + '/' + verdict.reason, op.expect, item.id + ' step ' + (i + 1));
      rows.push({ case: item.id, step: i + 1, before, ...verdict, after: stateHash(state) });
    }
    ends[item.id] = state;
  }
  return { rows, ends };
}
