// node --test engine/l3/miner/native-diff.test.mjs — THE GATE for L3_NATIVE_SEQ / L3_NATIVE_REPLAY: the in-process native
// path (native-core.js: the C++ book + the addon's roots) against matcher.js + merkle.js's REFERENCE roots, byte for byte.
//
//   1. the shard state: 120,000 random ops over five books (adds, cancels of resting and of unknown orders, crossing
//      orders, post-only, IOC, self-trades, partial fills, genesis `rem` carries, epoch boundaries) — every op's result
//      (fills with their seq and makerRemaining, rested, remaining, reason, seq) compared as JSON; every batch's
//      ordersRoot / fillsRoot / batchRoot; at every epoch boundary the bookHash AND every resting order with its seq;
//      a sixth book that is fed off-grid prices, so the exact move to matcher.js is inside the differential too;
//   2. the sequencer: createSequencer({ native }) against createSequencer() over the same ops — every sealed batch
//      identical (its signed root, ops, roots and commitment), the native one a byte-identical log;
//   3. the miners: a JS sequencer and a native one, each followed by two L3_NATIVE_REPLAY miners and one JS miner
//      replaying really-signed orders from a FileLog — every batch voted ok by all three, on the sequencer's roots.
//
// Skips (saying why) when the addon is not built: make -C native/book addon.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { createShardState, createMiner } from './miner.js';
import { createSequencer } from './sequencer.js';
import { ordersRootRef, fillsRootRef, batchRootOf, ZERO32 } from './merkle.js';
import { loadCore, CORE, coreRoots, coreStats } from './native-core.js';
import { createFileLog, ordersTopic, votesTopic, encodeRecord } from './log.js';
import { accountFromKey } from './sign.js';
import { orderHash } from './verify.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order } from '../desk.js';

const A = loadCore();
const skip = A ? false : `the addon is not built (${CORE.why})`;
const E = 10n ** 18n, TICK = 10n ** 14n;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v));
const hex = (b) => '0x' + Buffer.from(b).toString('hex');

/// a deterministic random op stream over `books` (market, outcome) pairs. Unsigned (the state machine does not check
/// signatures; part 3 does), hashes random, users from a small set so self-trades happen.
function opStream(count, seed, { oddBook = true } = {}) {
  let s = seed >>> 0; const r = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const books = [[1, 0], [1, 1], [2, 0], [3, 0], [3, 1]];
  const users = Array.from({ length: 6 }, (_, i) => '0x' + String(i + 1).repeat(40).slice(0, 40));
  const live = books.map(() => []);
  const mid = books.map(() => 5000);
  const ops = [];
  for (let i = 0; i < count; i++) {
    const b = Math.floor(r() * books.length), [market, outcome] = books[b];
    const roll = r();
    if (roll < 0.12 && live[b].length) { ops.push({ t: 'cancel', hash: live[b].splice(Math.floor(r() * live[b].length), 1)[0], market, outcome, user: users[0] }); continue; }
    if (roll < 0.13) { ops.push({ t: 'cancel', hash: hex(crypto.createHash('sha256').update(`nobody${i}`).digest()), market, outcome }); continue; }
    mid[b] = Math.max(200, Math.min(9800, mid[b] + Math.floor(r() * 21) - 10));
    const buy = r() < 0.5, cross = r() < 0.3, off = Math.floor(r() * 120);
    const tick = buy ? (cross ? mid[b] + off : mid[b] - 1 - off) : (cross ? mid[b] - off : mid[b] + 1 + off);
    const size = BigInt(1 + Math.floor(r() * 200)) * E / 4n;
    const hash = hex(crypto.createHash('sha256').update(`${seed}:${i}`).digest());
    const order = { user: users[Math.floor(r() * users.length)], marketId: String(market), outcome: String(outcome), token: '0x' + 'c0'.repeat(20), buy,
      price: String(BigInt(Math.max(1, Math.min(10000, tick))) * TICK), size: String(size), deadline: '9999999999', nonce: String(i), salt: String(seed), postOnly: r() < 0.08, ioc: r() < 0.1 };
    const op = { t: 'add', hash, market, outcome, order, sig: '0x' + crypto.createHash('sha512').update(hash).digest('hex') + '1b', signer: order.user, at: 1700000000000 + i };
    if (r() < 0.02) op.rem = String(size / 3n || 1n);                       // a genesis carry
    ops.push(op);
    if (!order.ioc) live[b].push(hash);
  }
  if (oddBook) {
    // the sixth book: on the grid, then off it — native-core moves it to matcher.js mid-stream, exactly
    for (let i = 0; i < 400; i++) {
      const at = Math.floor((i / 400) * ops.length) + 1;
      const off = i >= 200 && i % 7 === 0 ? 3n : 0n;
      const hash = hex(crypto.createHash('sha256').update(`odd${seed}:${i}`).digest());
      const order = { user: users[i % 3], marketId: '9', outcome: '0', token: '0x' + 'c0'.repeat(20), buy: i % 2 === 0, price: String(BigInt(4900 + (i % 200)) * TICK + off), size: String(BigInt(1 + (i % 9)) * E), deadline: '9999999999', nonce: String(i), salt: '9' };
      ops.splice(at, 0, { t: 'add', hash, market: 9, outcome: 0, order, sig: '0x' + 'ab'.repeat(65), signer: order.user, at: 1 });
    }
  }
  return ops;
}

test('the shard state: 120,000 ops, every result, every root, every resting order with its seq, the native core vs matcher.js + merkle.js', { skip, timeout: 900000 }, () => {
  const R = coreRoots({ check: false });
  let total = 0, batches = 0, epochs = 0, fillsSeen = 0, rems = 0;
  const migrationsBefore = coreStats.migrations;
  for (const [seed, count] of [[7, 60000], [11, 60000]]) {
    const ops = opStream(count, seed);
    const js = createShardState({ env: {}, commit: 'bookhash' }), nat = createShardState({ env: {}, commit: 'bookhash', native: true });
    const BATCH = 500, EPOCH = 4;
    let prevJ = ZERO32, prevN = ZERO32, seqFrom = 1;
    for (let at = 0, index = 0; at < ops.length; at += BATCH, index++) {
      const slice = ops.slice(at, at + BATCH), fj = [], fn = [];
      for (const op of slice) {
        let a, b;
        try { const x = js.apply(op); fj.push(...x.fills); a = J(x); } catch (e) { a = `throws ${e.message}`; }
        try { const y = nat.apply(op); fn.push(...y.fills); b = J(y); } catch (e) { b = `throws ${e.message}`; }
        assert.equal(b, a, `seed ${seed} op ${at} … ${J(op).slice(0, 200)}`);
        if (op.rem) rems++;
      }
      fillsSeen += fj.length;
      const oj = ordersRootRef(slice), on = R.orders(slice);
      const fjr = fillsRootRef(fj), fnr = R.fills(fn);
      assert.equal(on, oj, `ordersRoot, seed ${seed} batch ${index}`);
      assert.equal(fnr, fjr, `fillsRoot, seed ${seed} batch ${index}`);
      const atEpoch = (index + 1) % EPOCH === 0;
      let bhJ = ZERO32, bhN = ZERO32;
      if (atEpoch) {
        bhJ = js.bookHash(); bhN = nat.bookHash(); epochs++;
        assert.equal(bhN, bhJ, `bookHash, seed ${seed} batch ${index}`);
        assert.equal(J(nat.resting()), J(js.resting()), `resting orders, seed ${seed} batch ${index}`);
      }
      const hj = { shard: `diff-${seed}`, epoch: Math.floor(index / EPOCH), index, seqFrom, seqTo: js.seq, prevRoot: prevJ, ordersRoot: oj, fillsRoot: fjr, bookHash: bhJ };
      const hn = { ...hj, seqTo: nat.seq, prevRoot: prevN, ordersRoot: on, fillsRoot: fnr, bookHash: bhN };
      const rj = batchRootOf(hj), rn = R.batch(hn);
      assert.equal(rn, rj, `batchRoot, seed ${seed} batch ${index}`);
      prevJ = rj; prevN = rn; seqFrom = js.seq + 1; batches++;
    }
    assert.equal(nat.bookHash(), js.bookHash());
    assert.equal(J(nat.resting()), J(js.resting()));
    assert.equal(J(nat.stat().resting), J(js.stat().resting));
    for (const [key, b] of js.books) { assert.equal(nat.books.get(key).seq, b.seq, `book ${key} counter`); assert.equal(J(nat.books.get(key).depth(1e9)), J(b.depth(1e9)), `book ${key} depth`); }
    assert.equal(nat.books.get('9:0').migrated, true, 'the off-grid book moved to matcher.js');
    for (const [key, b] of nat.books) if (key !== '9:0') assert.equal(b.migrated, false, `book ${key} stayed native`);
    total += ops.length; js.close(); nat.close();
  }
  assert.ok(total >= 120000, `${total} ops`);
  assert.equal(coreStats.migrations, migrationsBefore + 2);   // the sixth book of each seed, and nothing else
  assert.ok(fillsSeen > 30000 && epochs >= 50 && rems > 1000, `fills ${fillsSeen} · epochs ${epochs} · rem ${rems}`);
  console.log(`# ${total} ops · ${batches} batches · ${epochs} epoch boundaries · ${fillsSeen} fills · ${rems} rem carries — identical`);
});

test('the sequencer: createSequencer({ native: true }) seals the same batches, byte for byte, as createSequencer()', { skip, timeout: 600000 }, async () => {
  const ops = opStream(20000, 23, { oddBook: true });
  const account = accountFromKey('0x' + crypto.createHash('sha256').update('native-diff-seq').digest('hex'));
  const run = async (native) => {
    const out = [];
    let n = 0;
    const log = { kind: 'diff', append: async (_t, v, o) => { out.push(o && o.encoded ? o.encoded : encodeRecord(v)); return n++; }, appendMany: async (_t, vs, o) => { const f = n; vs.forEach((v, i) => out.push(o && o.encoded ? o.encoded[i] : encodeRecord(v))); n += vs.length; return f; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] };
    const seq = createSequencer({ shard: '77', log, account, batchMs: 1e6, batchMax: 333, epochBatches: 5, logger: () => {}, native });
    await seq.resume();
    for (const op of ops) seq.submit(op);
    await seq.flush();
    const st = seq.status(); await seq.stop();
    return { out: out.map((t) => { const b = JSON.parse(t); delete b.at; return JSON.stringify(b); }), st };
  };
  const a = await run(false), b = await run(true);
  assert.equal(b.out.length, a.out.length);
  assert.ok(a.out.length >= 60, `${a.out.length} batches`);
  for (let i = 0; i < a.out.length; i++) assert.equal(b.out[i], a.out[i], `batch ${i}`);
  assert.ok(b.st.native && b.st.native.roots && b.st.native.roots.native >= a.out.length * 2, J(b.st.native));
  assert.equal(b.st.state.native.migrated, 1);   // market 9, off the grid
});

// ------------------------------------------------------------------------------------------------ part 3: miners
const SECP = (() => { try { return createRequire(import.meta.url)('secp256k1'); } catch { return null; } })();
async function cluster({ nativeSeq, n = 1500 }) {
  const { privateKeyToAccount } = await import('viem/accounts');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'native-diff-'));
  const domain = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20));
  const keyOf = (t) => '0x' + crypto.createHash('sha256').update('native-diff:' + t).digest('hex');
  const users = Array.from({ length: 6 }, (_, i) => { const k = keyOf('u' + i); return { kb: Buffer.from(k.slice(2), 'hex'), address: privateKeyToAccount(k).address }; });
  let s = 4242; const r = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const ops = [], live = [];
  for (let i = 0; i < n; i++) {
    if (live.length && r() < 0.1) { ops.push({ t: 'cancel', hash: live.splice(Math.floor(r() * live.length), 1)[0], market: 5, outcome: 0 }); continue; }
    const u = users[i % users.length], buy = r() < 0.5, cross = r() < 0.33, off = Math.floor(r() * 30), t = buy ? (cross ? 5000 + off : 4999 - off) : (cross ? 5000 - off : 5001 + off);
    const order = l3OrderFor({ user: u.address, marketId: 5, outcome: 0, token: '0x' + 'c0'.repeat(20), buy, price: BigInt(t) * TICK, size: BigInt(1 + Math.floor(r() * 40)) * E, ioc: r() < 0.08, postOnly: r() < 0.05 });
    order.nonce = BigInt(1700000000000 + i); order.salt = BigInt(i) + 1n;
    const ser = serializeL3Order(order), hash = orderHash(domain, ser);
    const { signature, recid } = SECP.ecdsaSign(Buffer.from(hash.slice(2), 'hex'), u.kb);
    ops.push({ t: 'add', hash, market: 5, outcome: 0, order: ser, sig: hex(signature) + (recid ? '1c' : '1b'), signer: u.address.toLowerCase(), at: 1700000000000 + i });
    if (!order.ioc) live.push(hash);
  }
  const log = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  const seqAcct = accountFromKey(keyOf('sequencer'));
  const sealed = [];
  const seq = createSequencer({ shard: '5', log, account: seqAcct, batchMs: 30, batchMax: 200, epochBatches: 3, onSealed: (b) => sealed.push(b), logger: () => {}, native: nativeSeq });
  await seq.resume();
  const miners = [], votes = new Map();
  for (let i = 0; i < 3; i++) {
    const env = { ...process.env, L3_CHECKPOINT_BATCHES: '0', L3_NATIVE_REPLAY: i < 2 ? '1' : '0' };
    const account = privateKeyToAccount(keyOf('miner' + i));
    votes.set(i, []);
    const m = createMiner({ shard: '5', log, account, domain, dir: path.join(dir, `m${i}`), workers: 0, sequencers: [seqAcct.address], threshold: 3, watchVotes: false, logger: () => {}, env, onVote: (v) => votes.get(i).push(v) });
    await m.start(); miners.push(m);
  }
  for (let i = 0; i < ops.length; i++) { seq.submit(ops[i]); if (i % 50 === 0) await new Promise((res) => setImmediate(res)); }
  await seq.flush();
  const last = sealed.length - 1, deadline = Date.now() + 240000;
  while (Date.now() < deadline && [...votes.values()].some((vs) => !vs.some((v) => v.index === last))) await new Promise((res) => setTimeout(res, 20));
  try {
    for (const b of sealed) for (const [i, vs] of votes) {
      const v = vs.find((x) => x.index === b.index);
      assert.ok(v, `miner ${i} never voted on ${b.index}`);
      assert.equal(v.ok, true, `miner ${i} (${i < 2 ? 'native' : 'js'}) dissented on ${b.index}: ${v.why}`);
      assert.equal(v.batchRoot, b.batchRoot); assert.equal(v.fillsRoot, b.fillsRoot); assert.equal(v.ordersRoot, b.ordersRoot); assert.equal(v.bookHash, b.bookHash);
    }
    assert.equal(miners[0].status().native.core, true);
    assert.equal(miners[2].status().native, null);
    const bh = miners[2].state.bookHash();
    for (const m of miners) assert.equal(m.state.bookHash(), bh);
    return { batches: sealed.length, ops: ops.length };
  } finally {
    for (const m of miners) await m.stop(); await seq.stop(); try { fs.rmSync(dir, { recursive: true, force: true }); } catch { }
  }
}
test('the miners: a JS sequencer, two L3_NATIVE_REPLAY miners and a JS miner agree on every batch of really-signed orders', { skip: skip || (!SECP && 'no secp256k1 binding'), timeout: 600000 }, async () => {
  const r = await cluster({ nativeSeq: false });
  assert.ok(r.batches >= 5, `${r.batches} batches`);
});
test('…and a NATIVE sequencer with the same miners: every batch voted ok by all three', { skip: skip || (!SECP && 'no secp256k1 binding'), timeout: 600000 }, async () => {
  const r = await cluster({ nativeSeq: true });
  assert.ok(r.batches >= 5, `${r.batches} batches`);
});
