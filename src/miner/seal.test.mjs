// node --test engine/l3/miner/seal.test.mjs — what seal() hands the log, and when.
//
//   · ONE ENCODER. The sequencer used to stringify every batch twice: once without the log's bigint replacer, only to
//     count bytes, and then the log encoded it again. The bytes on the wire must be exactly what they were, record
//     for record — and a stray bigint in an op, which used to throw in that first stringify AFTER the chain had
//     advanced (so the batch never reached the log and every later batch dissented on prevRoot), now seals.
//   · ADAPTIVE SEALING (L3_SEAL=adaptive). When a batch closes is not a consensus input, so it may follow the log
//     instead of a clock: an idle shard seals at the end of the event-loop turn, a busy one when its append is
//     acknowledged or after lingerMs. The snapshot rules — a batch's seqTo and its epoch commitment describe the book
//     as its own ops left it — must hold however the boundaries fall, so the 25 ms-append reproduction of
//     sequencer.test.mjs is run again in this mode, with a miner that would dissent.
//   · the default is the timer, and the timer is untouched.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { privateKeyToAccount } from 'viem/accounts';
import { createFileLog, ordersTopic, votesTopic, encodeRecord } from './log.js';
import { createSequencer, createSequencerRig, sealConfig } from './sequencer.js';
import { createMiner, createShardState } from './miner.js';
import { createQuorum } from './quorum.js';
import { orderHash } from './verify.js';
import { accountFromKey } from './sign.js';
import { ordersRootOf, ZERO32 } from './merkle.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order } from '../desk.js';

const SECP = createRequire(import.meta.url)('secp256k1');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3seal-${tag}-`));
const E = 10n ** 18n, DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20)), TOKEN = '0x' + 'c0'.repeat(20);
const keyOf = (n) => '0x' + Buffer.alloc(32, n).toString('hex');
const USERS = [1, 2, 3, 4].map((n) => { const key = keyOf(n); return { kb: Buffer.from(key.slice(2), 'hex'), address: privateKeyToAccount(key).address }; });
const SEQ_KEY = keyOf(0x51), MINER_KEY = keyOf(0x4d);
/// the encoder log.js had: a bigint replacer on every record. What the wire must still carry.
const encWas = (v) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x));
/// really signed crossing/resting orders on one market, deterministic from `seed`
function signedOps(n, market, seed = 5) {
  const out = []; let s = seed >>> 0; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  for (let i = 0; i < n; i++) {
    const u = USERS[i % 4], buy = rnd() < 0.5, cross = rnd() < 0.4, off = Math.floor(rnd() * 10), cents = buy ? (cross ? 50 + off : 49 - off) : (cross ? 50 - off : 51 + off);
    const order = l3OrderFor({ user: u.address, marketId: market, outcome: 0, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(1 + Math.floor(rnd() * 30)) * E });
    order.nonce = BigInt(1700000000000 + i); order.salt = BigInt(i) + 1n;
    const ser = serializeL3Order(order), hash = orderHash(DOMAIN, ser), { signature, recid } = SECP.ecdsaSign(Buffer.from(hash.slice(2), 'hex'), u.kb);
    out.push({ t: 'add', hash, market, outcome: 0, order: ser, sig: '0x' + Buffer.from(signature).toString('hex') + (recid ? '1c' : '1b'), signer: u.address.toLowerCase(), at: 1700000000000 + i });
  }
  return out;
}
const stubLog = (onAppend, ms = 0) => { let n = 0; const one = async (v, e) => { if (ms) await sleep(ms); onAppend && onAppend(v, e); return n++; };
  return { kind: 'stub', append: async (_t, v, o) => one(v, o && o.encoded), appendMany: async (_t, vs, o) => { if (ms) await sleep(ms); const first = n; vs.forEach((v, i) => { onAppend && onAppend(v, o && o.encoded && o.encoded[i]); n++; }); return first; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] }; };
const newSeq = (o) => createSequencer({ account: accountFromKey(SEQ_KEY), logger: () => { }, ...o });

// ------------------------------------------------------------------------------------------------ one encoder
test('encodeRecord is the encoder the log always had: the same string for every value, bigints included', () => {
  const zoo = [null, 0, -0, 1.5, 'x', '', true, [], {}, [1, 'a', null, [2, [3]]], { a: 1, b: { c: [1n, 2n, { d: 3n }] } }, 10n ** 30n, -5n, [1n], { n: 0n },
    { u: undefined, f() { }, s: Symbol('s'), d: new Date(0), nan: NaN, inf: Infinity, nested: { u: undefined } }, [undefined, () => 1],
    { toJSON() { return { via: 'toJSON', big: 7n }; } }, { text: 'quote " backslash \\ newline \n tab \t unicode € 😀 lone \ud800 nul \u0000' },
    { shard: '42', epoch: 3, index: 99, ops: [{ t: 'add', order: { price: 520000000000000000n, size: '25000000000000000000' } }], batchRoot: ZERO32 }];
  for (const v of zoo) assert.equal(encodeRecord(v), encWas(v), util_inspect(v));
  assert.equal(encodeRecord(undefined), undefined); assert.equal(encodeRecord(() => 1), undefined);
  const loop = {}; loop.self = loop;
  assert.throws(() => encodeRecord(loop), TypeError); assert.throws(() => encWas(loop), TypeError);
  assert.throws(() => encodeRecord({ toJSON() { throw new RangeError('mine'); } }), /mine/);
});
const util_inspect = (v) => { try { return JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x)) || String(v); } catch { return 'value'; } };

test('300 sealed batches: the bytes in the log are today\'s bytes, the batch is encoded once, and the pipeline groups by the same sizes', async () => {
  const dir = tmp('enc'), log = createFileLog({ dir, logger: () => { } }), SHARD = '61';
  const handed = [], sealed = [];
  const spy = { ...log, append: async (t, v, o) => { handed.push([v, o && o.encoded]); return log.append(t, v, o); }, appendMany: async (t, vs, o) => { vs.forEach((v, i) => handed.push([v, o && o.encoded && o.encoded[i]])); return log.appendMany(t, vs, o); } };
  const state = createShardState({ env: {} });
  const seq = newSeq({ shard: SHARD, log: spy, state, batchMs: 1e6, batchMax: 16, epochBatches: 4, onSealed: (b) => sealed.push(b) });
  await seq.resume();
  const ops = signedOps(1900, 61); let s = 3; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  for (let i = 0; i < ops.length;) { const k = rnd() < 0.05 ? 50 : 1 + Math.floor(rnd() * 7); for (let j = 0; j < k && i < ops.length; j++, i++) seq.submit(ops[i]); await seq.flush(); }
  await seq.stop(); await log.close?.();
  assert.ok(sealed.length >= 300, `${sealed.length} batches`);
  const lines = fs.readFileSync(path.join(dir, `${ordersTopic(SHARD)}.jsonl`), 'utf8').split('\n').filter(Boolean);
  assert.equal(lines.length, sealed.length); assert.equal(handed.length, sealed.length);
  for (let i = 0; i < sealed.length; i++) {
    assert.equal(lines[i], encWas(sealed[i]), `batch ${i}: the record in the log is not what the old encoder writes`);
    assert.equal(handed[i][0], sealed[i], 'the log is still handed the batch object');
    assert.equal(handed[i][1], lines[i], 'and with it the one encoding the sequencer made');
  }
  state.close?.();
});

test('the log trusts an encoding only when it is given one: a wrapper that drops the option still writes the same bytes', async () => {
  const dir = tmp('opt'), log = createFileLog({ dir, logger: () => { } });
  const a = { shard: 'x', index: 0, n: 5n, ops: [{ k: 'v' }] }, b = { shard: 'x', index: 1, ops: [] }, c = { shard: 'x', index: 2 };
  await log.append('t', a); await log.append('t', b, {}); await log.append('t', c, { encoded: encodeRecord(c) });
  await log.appendMany('t', [a, b, c], { encoded: [encodeRecord(a), null, undefined] }); await log.appendMany('t', [a, b]); await log.appendMany('t', [c], { encoded: 'not-an-array-is-for-append' });
  const lines = fs.readFileSync(path.join(dir, 't.jsonl'), 'utf8').split('\n').filter(Boolean);
  assert.deepEqual(lines, [a, b, c, a, b, c, a, b].map(encWas).concat(['not-an-array-is-for-append']));
  assert.equal((await log.read('t', 0, 8)).length, 8);
  await log.close?.();
});

test('a stray bigint in an op no longer costs the shard its chain: the batch seals, reaches the log as decimal strings, and a miner agrees', async () => {
  const dir = tmp('big'), log = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2, logger: () => { } }), SHARD = '62';
  const state = createShardState({ env: {} }), sealed = [];
  const seq = newSeq({ shard: SHARD, log, state, batchMs: 1e6, batchMax: 50, onSealed: (b) => sealed.push(b) });
  await seq.resume();
  const ops = signedOps(30, 62);
  ops[7] = { ...ops[7], order: { ...ops[7].order, price: BigInt(ops[7].order.price), size: BigInt(ops[7].order.size) } };       // what serializeL3Order exists to prevent
  for (const op of ops.slice(0, 15)) seq.submit(op); await seq.flush();
  for (const op of ops.slice(15)) seq.submit(op); await seq.flush();
  const st = seq.status();
  // before: JSON.stringify(batch) threw "Do not know how to serialize a BigInt" after index and prevRoot had advanced —
  // failed 1, sealed 1 of 2, and batch 1's prevRoot named a batch the log never held
  assert.equal(st.failed, 0); assert.equal(st.sealed, 2); assert.equal(sealed.length, 2);
  assert.equal(sealed[1].prevRoot, sealed[0].batchRoot);
  const rows = await log.read(ordersTopic(SHARD), 0, 10);
  assert.equal(rows.length, 2); assert.equal(typeof rows[0].value.ops[7].order.price, 'string'); assert.equal(rows[0].value.ops[7].order.price, String(ops[7].order.price));
  assert.equal(ordersRootOf(rows[0].value.ops), sealed[0].ordersRoot, 'the root over the strings a miner reads is the root sealed over the bigints');
  const votes = [];
  const miner = createMiner({ shard: SHARD, log, account: accountFromKey(MINER_KEY), domain: DOMAIN, dir: path.join(dir, 'm'), workers: 0, sequencers: [seq.state ? privateKeyToAccount(SEQ_KEY).address : ''], threshold: 1, watchVotes: false, env: {}, logger: () => { }, onVote: (v) => votes.push(v) });
  await miner.start();
  const deadline = Date.now() + 20000; while (votes.length < 2 && Date.now() < deadline) await sleep(5);
  assert.deepEqual(votes.map((v) => [v.index, v.ok, v.why]), [[0, true, null], [1, true, null]]);
  await miner.stop(); await seq.stop(); state.close?.(); await log.close?.();
});

// ------------------------------------------------------------------------------------------------ the schedule
test('the default is the timer, and an unknown L3_SEAL or a linger that is not a time is refused by name', async () => {
  assert.deepEqual(sealConfig(), { adaptive: false, lingerMs: 5 }); assert.deepEqual(sealConfig('adaptive', '2'), { adaptive: true, lingerMs: 2 }); assert.deepEqual(sealConfig('timer', 0), { adaptive: false, lingerMs: 0 });
  for (const m of ['adaptiv', 'Adaptive', '', 'auto', null, 1]) assert.throws(() => sealConfig(m), /L3_SEAL must be 'timer' or 'adaptive' — not/);
  for (const l of [-1, 'soon', NaN, Infinity]) assert.throws(() => sealConfig('adaptive', l), /L3_SEAL_LINGER_MS must be a number of milliseconds ≥ 0 — not/);
  assert.throws(() => newSeq({ shard: 's', log: stubLog(), state: createShardState({ env: {} }), sealMode: 'fast' }), /L3_SEAL must be/);
  assert.equal(newSeq({ shard: 's', log: stubLog(), state: createShardState({ env: {} }) }).status().seal, 'timer');
  const a = newSeq({ shard: 's', log: stubLog(), state: createShardState({ env: {} }), sealMode: 'adaptive', lingerMs: 3 }).status(); assert.equal(a.seal, 'adaptive'); assert.equal(a.lingerMs, 3);
  // the rig reads the environment, and refuses a typo before it touches a log
  const dir = tmp('rig'), env = { OPERATOR_KEY: SEQ_KEY, L3_LOG: 'file', L3_RETIRE: '0' };
  assert.throws(() => createSequencerRig({ env: { ...env, L3_SEAL: 'adaptve' }, dir, logger: () => { } }), /L3_SEAL must be 'timer' or 'adaptive' — not 'adaptve'/);
  assert.throws(() => createSequencerRig({ env: { ...env, L3_SEAL: 'adaptive', L3_SEAL_LINGER_MS: 'x' }, dir, logger: () => { } }), /L3_SEAL_LINGER_MS must be/);
  for (const e of [{ ...env }, { ...env, L3_SEAL: 'adaptive', L3_SEAL_LINGER_MS: '2' }]) { const rig = createSequencerRig({ env: e, dir, logger: () => { } }); await rig.stop(); }
});

test('timer: one op waits out batchMs. adaptive: an idle shard seals it at the end of the turn — and ops of one turn share a batch', async () => {
  for (const mode of ['timer', 'adaptive']) {
    const logged = [], state = createShardState({ env: {} });
    const seq = newSeq({ shard: `idle-${mode}`, log: stubLog((b) => logged.push({ n: b.ops.length, at: Date.now() })), state, batchMs: 400, batchMax: 500, sealMode: mode });
    await seq.resume();
    const ops = signedOps(40, 70), t0 = Date.now();
    seq.submit(ops[0]);
    await sleep(150);
    if (mode === 'timer') assert.equal(logged.length, 0, 'the timer sealed before batchMs'); else { assert.equal(logged.length, 1, 'adaptive: the op was not sealed while the shard sat idle'); assert.equal(logged[0].n, 1); }
    const deadline = Date.now() + 5000; while (!logged.length && Date.now() < deadline) await sleep(5);
    assert.equal(logged.length, 1);
    if (mode === 'timer') assert.ok(logged[0].at - t0 >= 390, `the timer sealed after ${logged[0].at - t0} ms`);
    // a burst inside one turn of the loop: one batch, not one each
    for (const op of ops.slice(1, 31)) seq.submit(op);
    await seq.flush();
    assert.deepEqual(logged.map((b) => b.n), [1, 30], mode);
    assert.equal(seq.status().index, 2);
    await seq.stop(); state.close?.();
  }
});

test('adaptive, under load: batches form while an append is in flight and close on its acknowledgement; lingerMs caps the wait; batchMax caps the batch', async () => {
  const ops = signedOps(900, 71);
  const run = async ({ appendMs, lingerMs, batchMax, n, gapMs }) => {
    const logged = [], state = createShardState({ env: {} }); let inFlight = 0, maxInFlight = 0;
    const log = stubLog((b) => logged.push(b), 0);
    const slow = { ...log, append: async (t, v, o) => { inFlight++; maxInFlight = Math.max(maxInFlight, inFlight); await sleep(appendMs); inFlight--; return log.append(t, v, o); }, appendMany: async (t, vs, o) => { inFlight++; maxInFlight = Math.max(maxInFlight, inFlight); await sleep(appendMs); inFlight--; return log.appendMany(t, vs, o); } };
    const seq = newSeq({ shard: `load-${appendMs}-${lingerMs}`, log: slow, state, batchMs: 5000, batchMax, sealMode: 'adaptive', lingerMs });
    await seq.resume();
    const t0 = Date.now();
    for (let i = 0; i < n; i++) { seq.submit(ops[i]); if (gapMs) await sleep(gapMs); }   // gapMs 0: every op in ONE turn (a sleep(0) every 50 let a busy machine's setImmediate cut the burst at 50)
    const fed = Date.now() - t0;
    await seq.flush(); const st = seq.status(); await seq.stop(); state.close?.();
    assert.equal(logged.reduce((a, b) => a + b.ops.length, 0), n, 'every op is in exactly one batch');
    for (let i = 0; i < logged.length; i++) { assert.equal(logged[i].index, i, 'the log is in index order'); assert.ok(logged[i].ops.length <= batchMax && logged[i].ops.length > 0); if (i) assert.equal(logged[i].seqFrom, logged[i - 1].seqTo + 1); }
    assert.equal(maxInFlight, 1, 'one append request at a time');
    return { batches: logged.length, sizes: logged.map((b) => b.ops.length), fed, st };
  };
  // the linger is far away: only acknowledgements close batches — about one batch per append round trip, several ops each
  const ack = await run({ appendMs: 20, lingerMs: 2000, batchMax: 500, n: 300, gapMs: 1 });
  assert.ok(ack.batches >= 4 && ack.batches <= ack.fed / 20 + 3, `${ack.batches} batches in ${ack.fed} ms of 20 ms appends: ${ack.sizes}`);
  assert.ok(Math.max(...ack.sizes) >= 5, `batches did not form behind the append: ${ack.sizes}`);
  // the linger is shorter than the round trip: batches close on it, so there are several per round trip
  const lin = await run({ appendMs: 60, lingerMs: 4, batchMax: 500, n: 300, gapMs: 1 });
  assert.ok(lin.batches > lin.fed / 60 + 3, `the linger did not cap the wait: ${lin.batches} batches in ${lin.fed} ms of 60 ms appends`);
  // a burst larger than batchMax, in one turn: full batches, then the rest
  const cap = await run({ appendMs: 5, lingerMs: 5, batchMax: 64, n: 200, gapMs: 0 });
  assert.ok(cap.sizes.filter((s) => s === 64).length >= 2 && Math.max(...cap.sizes) === 64, `batchMax: ${cap.sizes}`);
});

test('adaptive, against a log that refuses: seals fall back to batchMs, nothing is lost, and the log comes back in index order', async () => {
  const state = createShardState({ env: {} }), logged = []; let down = false, refusals = 0;
  const log = stubLog((b) => logged.push(b));
  const flaky = { ...log, append: async (t, v, o) => { await sleep(2); if (down) { refusals++; throw new Error('broker away'); } return log.append(t, v, o); }, appendMany: async (t, vs, o) => { await sleep(2); if (down) { refusals++; throw new Error('broker away'); } return log.appendMany(t, vs, o); } };
  const seq = newSeq({ shard: 'flaky', log: flaky, state, batchMs: 80, batchMax: 500, sealMode: 'adaptive', lingerMs: 2 });
  await seq.resume();
  const ops = signedOps(420, 72);
  for (let i = 0; i < 60; i++) { seq.submit(ops[i]); await sleep(1); }
  await seq.flush(); const before = seq.status().index;
  down = true; const t0 = Date.now();
  for (let i = 60; i < 360; i++) { seq.submit(ops[i]); await sleep(1); }
  const outage = Date.now() - t0, during = seq.status().index - before;
  // at lingerMs (2 ms) this outage would have made ~outage/2 batches; at batchMs it makes ~outage/80
  assert.ok(during <= outage / 80 + 4, `${during} batches sealed during a ${outage} ms outage — the linger kept pacing a log that was refusing`);
  assert.ok(seq.status().retry > 0 && refusals > 0);
  down = false;
  for (let i = 360; i < 420; i++) { seq.submit(ops[i]); await sleep(1); }
  await seq.flush(); for (let k = 0; k < 50 && seq.status().retry; k++) { await sleep(20); await seq.flush(); }
  const st = seq.status(); await seq.stop(); state.close?.();
  assert.equal(st.retry, 0); assert.equal(logged.reduce((a, b) => a + b.ops.length, 0), 420);
  assert.deepEqual(logged.map((b) => b.index), logged.map((_b, i) => i), 'index order after the outage');
  for (let i = 1; i < logged.length; i++) assert.equal(logged[i].prevRoot, logged[i - 1].batchRoot);
});

test('adaptive keeps the snapshot rules: queued batches against a 25 ms append, epoch commitments of their own ops, one miner, no dissent', async () => {
  const dir = tmp('snap'), SHARD = '77';
  const slow = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2, logger: () => { } });
  const log = { ...slow, append: async (t, v, o) => { await sleep(25); return slow.append(t, v, o); }, appendMany: async (t, vs, o) => { await sleep(25); return slow.appendMany(t, vs, o); } };
  const ops = signedOps(1200, 77);
  const seqAcct = accountFromKey(SEQ_KEY), state = createShardState({ env: {} }), sealed = [];
  const seq = createSequencer({ shard: SHARD, log, account: seqAcct, state, batchMs: 30, batchMax: 50, epochBatches: 3, sealMode: 'adaptive', lingerMs: 5, onSealed: (b) => sealed.push(b), logger: () => { } });
  await seq.resume();
  const votes = []; const miner = createMiner({ shard: SHARD, log: slow, account: accountFromKey(MINER_KEY), domain: DOMAIN, dir: path.join(dir, 'm'), workers: 0, sequencers: [seqAcct.address], threshold: 1, watchVotes: false, env: {}, logger: () => { }, onVote: (v) => votes.push(v) });
  await miner.start();
  const quorum = createQuorum({ threshold: 1, logger: () => { } });
  await slow.subscribe(ordersTopic(SHARD), 0, async ({ value }) => { quorum.announce(value); });
  await slow.subscribe(votesTopic(SHARD), 0, async ({ value }) => { await quorum.vote(value); });
  let queuedSeen = 0;
  for (let i = 0; i < ops.length; i++) { seq.submit(ops[i]); if (i % 10 === 0) { queuedSeen = Math.max(queuedSeen, seq.status().queued + seq.status().pending); await sleep(1); } if (i % 400 === 399) for (let j = 0; j < 120 && i + 1 < ops.length; j++) seq.submit(ops[++i]); }   // and bursts past batchMax: full batches queue behind the seal
  await seq.flush(); const last = seq.index - 1;
  assert.ok(sealed.length >= 20, `only ${sealed.length} batches`); assert.equal(seq.status().queued, 0);
  assert.ok(queuedSeen >= 2, 'no batch ever waited behind the append: the reproduction did not reproduce');
  const deadline = Date.now() + 60000; while (Date.now() < deadline && quorum.finalIndex < last) await sleep(10);
  assert.equal(quorum.finalIndex, last, `finality stopped at ${quorum.finalIndex} of ${last}`); assert.equal(quorum.halted, false);
  assert.equal(votes.filter((v) => !v.ok).length, 0, `dissents: ${votes.filter((v) => !v.ok).map((v) => v.index + ':' + v.why).join(' | ')}`);
  const ends = sealed.filter((b) => b.bookHash !== ZERO32); assert.ok(ends.length >= 5, `${ends.length} epoch commitments`);
  assert.ok(new Set(sealed.map((b) => b.ops.length)).size >= 4, 'the batches are of many sizes: the boundaries fell where the log put them');
  assert.equal(miner.state.bookHash(), state.bookHash());
  for (let i = 1; i < sealed.length; i++) { assert.equal(sealed[i].seqFrom, sealed[i - 1].seqTo + 1, `seq range gap at ${i}`); assert.equal(sealed[i].prevRoot, sealed[i - 1].batchRoot); }
  await miner.stop?.(); await seq.stop(); state.close(); await slow.close?.();
});
