// node --test engine/l3/miner/boot-replay.test.mjs — THE BOOT REPLAY IS EXACT, OR THE SHARD STAYS DOWN.
//
// What this pins is the live fault of 2026-11-28/29 (14 of 20 shards halted, 14,417 forks, nothing attested). At an
// engine restart the rig replays each shard's log in pages, and `KafkaLog.read` returns WHAT IT HAS when its window
// closes. The replay took every page for a whole one:
//
//   a short LAST page    → the "tail" was an old batch, the sequencer resumed there and sealed indexes the log
//                          already held (22863: 0..2528, then 1001 again; 19085: 4000 after 4527; 19096 twice);
//   a short MIDDLE page  → the chain stayed whole and ~1000 batches of ops went missing from the book the engine's
//                          matchers were then swapped for (22300: the op counter rolled back by 4,467).
//
// Here the log is a FileLog behind a fault injector that cuts chosen reads short, and every batch in it was sealed
// by the real sequencer, so the roots and the chain are real. Nothing below needs a broker or a miner: a boot
// replay never verifies a signature, so the orders carry real EIP-712 hashes and a placeholder signature.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createFileLog, ordersTopic, exactRows, readExact, readWindow, rangeOf } from './log.js';
import { createSequencer, createSequencerRig } from './sequencer.js';
import { createShardState } from './miner.js';
import { orderHash } from './verify.js';
import { ZERO32 } from './merkle.js';
import * as checkpoint from './checkpoint.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order, parseL3Order } from '../desk.js';

const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3boot-${tag}-`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const E = 10n ** 18n, MARKET = 71, SHARD = '71', TOPIC = ordersTopic(SHARD);
const DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20)), TOKEN = '0x' + 'c0'.repeat(20);
const USERS = ['0x' + 'a1'.repeat(20), '0x' + 'a2'.repeat(20), '0x' + 'a3'.repeat(20)];
// batches seal ONLY at flush() (the timer is a minute away, the size cap out of reach), so the log's shape is the
// test's: one batch per step. Pages of ten make a few dozen batches a multi-page log, as 1000 does to a live one.
const ENV = { L3_LOG: 'file', L3_THRESHOLD: '1', L3_BATCH_MS: '60000', L3_BATCH_MAX: '500', L3_EPOCH_BATCHES: '4', L3_RECONCILE_PAGE: '10',
  L3_REPLAY_RETRIES: '2', L3_REPLAY_RETRY_MS: '1', L3_LOG_RETRY_MS: '20', L3_RETIRE: '0', CHAIN_ID: '46630',
  L3_BOOT_REARM: '0' };   // a failed boot is re-armed by the next prepare() only, so each test decides when (the timer has its own test)

/**
 * A Log that lies the way the live one did. `faults` are functions (topic, from, limit, rows) → rows | undefined:
 * the first that answers decides what the read "received". With `honest` (the default) an exact read then does
 * what KafkaLog's does and throws L3_SHORT_READ; without it the short page is returned as if it were whole —
 * KafkaLog.read as it was on 2026-11-28 — and it is readExact's own check that has to catch it.
 * `low` is a front that retention trimmed: range() says so and nothing below it can be read.
 */
function faulty(base, { honest = true } = {}) {
  const f = {
    ...base, kind: 'faulty', faults: [], low: 0, reads: 0, cut: 0, honest,
    async range(topic) { const r = await base.range(topic); return { low: Math.min(f.low, r.high), high: r.high }; },
    async read(topic, from = 0, limit = Infinity, opts = {}) {
      f.reads++;
      const { high } = await base.range(topic);
      const lo = Math.max(Number(from) || 0, f.low), hi = Math.min((Number(from) || 0) + limit, high);
      let rows = hi > lo ? await base.read(topic, lo, hi - lo) : [];
      for (const fault of f.faults) { const got = fault(topic, lo, hi - lo, rows); if (got) { if (got.length < rows.length) f.cut++; rows = got; break; } }
      return opts && opts.exact && f.honest ? exactRows(rows, topic, lo, hi) : rows;
    },
  };
  return f;
}
/// the fault: any read that covers offset `at` comes back without it and without what follows
const lose = (at, times = Infinity) => (topic, from, n, rows) => (topic === TOPIC && times > 0 && rows.some((r) => r.offset === at) ? (times--, rows.filter((r) => r.offset < at)) : undefined);

/// the engine's side of a venue: its books, its order records, the three hooks book.js hands the rig
function engine() {
  const books = new Map(), recs = new Map(); let n = 0, s = 9 >>> 0;
  const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const bookFor = (outcome) => { const key = `${MARKET}:${outcome}`; let b = books.get(key); if (!b) { b = { key, market: MARKET, outcome, token: TOKEN, m: null }; books.set(key, b); } return b; };
  const order = (outcome, buy, cents, { postOnly = false, size = 1 + Math.floor(rnd() * 5) } = {}) => {
    const o = l3OrderFor({ user: USERS[n % USERS.length], marketId: MARKET, outcome, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(size) * E, postOnly });
    o.nonce = BigInt(1700000000000 + n); o.salt = BigInt(++n);
    const ser = serializeL3Order(o);
    const rec = { hash: orderHash(DOMAIN, ser), o: parseL3Order(ser), sig: '0x' + '11'.repeat(65), signer: o.user.toLowerCase(), at: 1700000000000 + n };
    recs.set(rec.hash, rec); return rec;
  };
  const opOf = (rec) => ({ t: 'add', hash: rec.hash, market: MARKET, outcome: Number(rec.o.outcome), order: serializeL3Order(rec.o), sig: rec.sig, signer: rec.signer, at: rec.at });
  /// one random step of flow: mostly orders (some cross, some are post-only and get refused), sometimes a cancel
  const next = (resting) => {
    const outcome = rnd() < 0.5 ? 0 : 1;
    const mine = resting(outcome);
    if (mine.length && rnd() < 0.25) return { cancel: mine[Math.floor(rnd() * mine.length)], outcome };
    const buy = rnd() < 0.5, cross = rnd() < 0.35, off = Math.floor(rnd() * 6);
    return { rec: order(outcome, buy, buy ? (cross ? 50 + off : 49 - off) : (cross ? 50 - off : 51 + off), { postOnly: rnd() < 0.2 }), outcome };
  };
  return { books, recs, bookFor, order, opOf, next, hooks: { booksOf: () => [...books.values()], recOf: (h) => recs.get(h) || null, swapBook: (b, m) => { b.m = m; } } };
}
const makeRig = (dir, log, eng, { env = {}, said = [], resumeFrom = null } = {}) => createSequencerRig({ env: { ...ENV, ...env }, dir: path.join(dir, 'log'), log, account: OPERATOR,
  logger: (m) => said.push(String(m)), onFinal: () => { }, onFork: () => { }, resumeFrom, ...eng.hooks });
const OPERATOR = privateKeyToAccount(generatePrivateKey());

/// session one: a rig on a clean log, `batches` batches of real flow through the engine's hooks, then a clean stop
async function venue(tag, batches = 27) {
  const dir = tmp(tag), eng = engine();
  const { createBook } = await import('../matcher.js');
  for (const outcome of [0, 1]) eng.bookFor(outcome).m = createBook();
  const rig = makeRig(dir, createFileLog({ dir: path.join(dir, 'log') }), eng);
  for (const b of eng.books.values()) assert.equal(await rig.prepare(b), SHARD);
  for (let i = 0; i < batches; i++) {
    for (let k = 0; k < 3; k++) {
      const step = eng.next((outcome) => eng.bookFor(outcome).m.orders());
      const b = eng.bookFor(step.outcome);
      if (step.cancel) { const o = b.m.cancel(step.cancel.hash); assert.ok(rig.recordCancel(b, eng.recs.get(step.cancel.hash), 'user', o)); }
      else { const o = step.rec.o; const r = b.m.add({ hash: step.rec.hash, user: o.user.toLowerCase(), buy: o.buy, price: o.price, size: o.size, postOnly: o.postOnly, ts: step.rec.at }); assert.ok(rig.record(b, step.rec, r.fills, r)); }
    }
    await rig.flush();
  }
  assert.equal(rig.shard(SHARD).seq.index, batches);
  await rig.stop();
  return { dir, eng, open: (o) => faulty(createFileLog({ dir: path.join(dir, 'log') }), o) };
}
/// the log as it is on disk, and what a from-scratch replay of (some of) it holds — the miners' book
const rowsOf = async (dir) => { const l = createFileLog({ dir: path.join(dir, 'log') }); const rows = await l.read(TOPIC, 0, Infinity); await l.close(); return rows; };
const truthOf = (rows) => { const st = createShardState({}); for (const { value } of rows) for (const op of value.ops) st.apply(op); return st; };
const opsIn = (rows) => rows.reduce((n, r) => n + r.value.ops.length, 0);
/// the engine's books ARE the replay's: the same resting orders under the same sequence numbers, the same counters
function sameBooks(eng, truth, what) {
  for (const [key, t] of truth.books) {
    const b = eng.books.get(key); assert.ok(b, `${what}: no engine book ${key}`);
    assert.deepEqual(b.m.orders(), t.orders(), `${what}: book ${key} holds different resting orders`);
    assert.equal(b.m.seq, t.seq, `${what}: book ${key}'s sequence counter is ${b.m.seq}, the log's is ${t.seq}`);
  }
}
/// one more order through the rig, sealed: the next batch of the chain
async function sealOne(rig, eng) {
  const b = eng.bookFor(0); const rec = eng.order(0, true, 20, { postOnly: true });
  const r = b.m.add({ hash: rec.hash, user: rec.o.user.toLowerCase(), buy: rec.o.buy, price: rec.o.price, size: rec.o.size, postOnly: true, ts: rec.at });
  const slot = rig.record(b, rec, r.fills, r); await rig.flush(); return slot;
}

// ------------------------------------------------------------------------------------------- 1 · the last page
test('a short LAST page: the shard stays down (nothing sealed, nothing appended), and comes up at tail + 1 once the read is whole', async () => {
  const v = await venue('last'); const before = await rowsOf(v.dir); const tail = before.at(-1).value;
  assert.equal(before.length, 27); assert.equal(tail.index, 26);
  const log = v.open(); log.faults.push(lose(26));                 // the page [20, 27) never arrives whole
  // what the replay of 2026-11-28 took for the tail: a plain read of that page, an old batch at its end
  const plain = await log.read(TOPIC, 20, 7);
  assert.equal(plain.at(-1).value.index, 25, 'the plain read hands back a short page without a word');
  const said = []; const rig = makeRig(v.dir, log, v.eng, { said });
  const b0 = v.eng.bookFor(0);
  assert.equal(await rig.prepare(b0), null, 'the shard came up on a log it could not read whole');
  let st = rig.status(), sh = st.shards[SHARD];
  assert.equal(sh.sequencer.ready, false); assert.equal(sh.sequencer.index, 0, 'the sequencer was resumed from an incomplete replay');
  assert.match(sh.replay.error, /short read/); assert.equal(sh.replay.high, 27); assert.equal(sh.replay.low, 0);
  // Each PAGE gets L3_REPLAY_RETRIES (2 here) and is halved on a retry, so the replay reads right up to the record it
  // cannot get: [20,27) short → [20,24) whole; [24,27) short → [24,26) whole; [26,27) short, short, short → the boot fails
  assert.match(sh.replay.error, /short read of orders\.71@26: 0 of 1/);
  assert.equal(st.replayFailures, 1); assert.equal(st.replayRetries, 4, 'the retries are bounded'); assert.equal(sh.replay.retries, 4);
  assert.equal(st.shortReads, 5, 'every short read is counted: the four a retry followed and the one that failed the boot');
  assert.ok(said.some((l) => /shard 71 not ready: short read/.test(l)), said.join(' | '));
  // an order on a shard that is not ready is not sequenced: no slot, the op waits, the log does not move
  assert.equal(await sealOne(rig, v.eng), null, 'an order was given a batch on a shard that is down');
  assert.equal(rig.status().shards[SHARD].deferred, 1);
  assert.equal((await rowsOf(v.dir)).length, 27, 'something was appended by a shard that is down');

  // the read is whole again: the next prepare() after the retry window boots the shard, at the log's real tail
  log.faults.length = 0; await sleep(40);
  assert.equal(await rig.prepare(b0), SHARD, said.join(' | '));
  st = rig.status(); sh = st.shards[SHARD];
  assert.equal(sh.replay.error, null); assert.equal(sh.replay.base, 'log'); assert.equal(sh.replay.batches, 27); assert.equal(sh.replay.ops, opsIn(before));
  assert.equal(sh.replay.fromOffset, 0); assert.equal(sh.replay.abandoned, 0); assert.equal(sh.replay.attempts, 2);
  assert.equal(sh.reconcile.deferred, 1, 'the order taken while the shard was down is sequenced now, in order');
  await rig.flush();
  const after = await rowsOf(v.dir);
  assert.equal(after.length, 28); assert.equal(after[27].value.index, tail.index + 1, 'the next sealed index is tail + 1');
  assert.equal(after[27].value.prevRoot, tail.batchRoot, 'and it continues the chain');
  assert.deepEqual(after.map((r) => r.value.index), [...Array(28).keys()], 'no index was used twice');
  await rig.stop();
});

// ----------------------------------------------------------------------------------------- 2 · a middle page
test('a short MIDDLE page: never a book with a hole in it — the op counter is the log\'s count and the book is the from-scratch replay', async () => {
  const v = await venue('middle'); const rows = await rowsOf(v.dir); const truth = truthOf(rows);
  // (a) the page never arrives whole. The log here is KafkaLog.read as it WAS — it returns the short page as if it
  //     were whole — so it is readExact's own check that refuses it
  {
    const log = v.open({ honest: false }); log.faults.push(lose(15));
    const rig = makeRig(v.dir, log, v.eng, { env: { L3_REPLAY_RETRIES: '1' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), null, 'the shard came up on a replay that lost a page');
    const sh = rig.status().shards[SHARD];
    // the page [10,20) came back as 10..14: halved, [10,15) is whole — and five is then what the next page asks for
    // (the size that worked is remembered), so it is [15,20) that comes back empty, and its half [15,18) after it
    assert.match(sh.replay.error, /short read of orders\.71@15: 0 of 3/, 'the page [10,20) came back as 10..14; its first half is whole, the second never is');
    assert.equal(sh.sequencer.ready, false); assert.equal(sh.reconcile, null, 'the engine\'s books were reconciled with an incomplete replay');
    sameBooks(v.eng, truth, 'after a failed boot');           // and so nobody swapped the matchers
    await rig.stop();
  }
  // (b) it arrives whole on the second try: the boot goes through, and the state is the whole log's
  {
    const log = v.open({ honest: false }); log.faults.push(lose(15, 1));
    const rig = makeRig(v.dir, log, v.eng);
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    const s = rig.shard(SHARD), st = rig.status(), sh = st.shards[SHARD];
    assert.equal(s.state.ops, opsIn(rows), 'the op counter is not the log\'s count');
    assert.equal(s.state.ops, rows.at(-1).value.seqTo); assert.equal(sh.replay.seqDrift, 0);
    assert.equal(sh.replay.ops, opsIn(rows)); assert.equal(sh.replay.batches, rows.length);
    assert.equal(sh.replay.base, 'log', 'a log that has its front is replayed from the log unless L3_REPLAY_FROM_CHECKPOINT=1');
    assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.unreconciled + sh.reconcile.kept, 0, `the reconcile found a difference: ${JSON.stringify(sh.reconcile)}`);
    assert.equal(sh.reconcile.rebuilt, v.eng.books.size, 'the matchers were swapped for the replay\'s');
    sameBooks(v.eng, truth, 'after the boot');
    assert.equal(s.state.bookHash(), truth.bookHash(), 'the commitment is not the from-scratch replay\'s');
    assert.equal((await rowsOf(v.dir)).length, rows.length, 'the boot appended a batch to a log it agrees with');
    await rig.stop();
  }
});

// ---------------------------------------------------------------------------------------------- 3 · retries
test('retries: a page that is short twice and then whole does not fail the boot, and both retries are counted', async () => {
  const v = await venue('retry'); const rows = await rowsOf(v.dir);
  const log = v.open(); log.faults.push(lose(12, 2));
  const said = []; const rig = makeRig(v.dir, log, v.eng, { said });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
  const st = rig.status(), sh = st.shards[SHARD];
  assert.equal(sh.replay.retries, 2); assert.equal(st.replayRetries, 2); assert.equal(st.shortReads, 2); assert.equal(st.replayFailures, 0);
  assert.equal(sh.replay.error, null); assert.equal(sh.replay.batches, rows.length); assert.equal(sh.replay.ops, opsIn(rows));
  assert.equal(log.cut, 2);
  assert.ok(said.filter((l) => /reading it again/.test(l)).length === 2, said.join(' | '));
  sameBooks(v.eng, truthOf(rows), 'after two retries');
  assert.equal(rig.shard(SHARD).seq.index, rows.at(-1).value.index + 1);
  await rig.stop();
});

// ------------------------------------------------------------------------------------ 4 · an abandoned branch
test('a log that already holds an abandoned branch is replayed along the chain that ends at its last record', async () => {
  const v = await venue('branch', 25); const first = await rowsOf(v.dir);
  // The incident, reproduced with the real sequencer: it is shown a log that ends at offset 10 (the short last page),
  // resumes from batch 10 and seals 11.. AGAIN — onto the end of a log that already holds 11..24.
  const base = createFileLog({ dir: path.join(v.dir, 'log') });
  const stale = { ...base, range: async (t) => ({ low: 0, high: Math.min(11, (await base.range(t)).high) }), read: (t, f, l, o) => base.read(t, f, Math.min(l, Math.max(0, 11 - f)), o) };
  const state = truthOf(first.slice(0, 11));
  const seq = createSequencer({ shard: SHARD, log: stale, account: OPERATOR, state, batchMs: 60000, batchMax: 500, epochBatches: 4, logger: () => { } });
  assert.equal((await seq.resume()).index, 11);
  for (let i = 0; i < 6; i++) {
    for (let k = 0; k < 2; k++) { const step = v.eng.next((outcome) => (state.books.get(`${MARKET}:${outcome}`)?.orders() || [])); seq.submit(step.cancel ? { t: 'cancel', hash: step.cancel.hash, market: MARKET, outcome: step.outcome, user: step.cancel.user, by: 'user', at: 1 } : v.eng.opOf(step.rec)); }
    await seq.flush();
  }
  await seq.stop(); await base.close();
  const rows = await rowsOf(v.dir);
  assert.deepEqual(rows.map((r) => r.value.index), [...Array(25).keys(), 11, 12, 13, 14, 15, 16], 'the fixture is not the log of 2026-11-28');
  const canon = [...rows.slice(0, 11), ...rows.slice(25)], truth = truthOf(canon), last = rows.at(-1).value;
  // the engine after that restart: its books are the canonical chain's (it matched those ops)
  { const eng = truthOf(canon); for (const [key, m] of eng.books) v.eng.books.get(key).m = m; }

  const said = []; const forks = [];
  const rig = createSequencerRig({ env: { ...ENV }, dir: path.join(v.dir, 'log'), log: v.open(), account: OPERATOR, logger: (m) => said.push(String(m)),
    onFinal: () => { }, onFork: (f) => forks.push(f), resumeFrom: async () => 0, ...v.eng.hooks });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
  const s = rig.shard(SHARD), sh = rig.status().shards[SHARD];
  assert.equal(sh.replay.abandoned, 14, 'batches 11..24 of the first chain are the abandoned branch');
  assert.equal(sh.replay.base, 'log'); assert.equal(sh.replay.batches, 17); assert.equal(sh.replay.ops, opsIn(canon)); assert.equal(sh.replay.error, null);
  assert.ok(said.some((l) => /ABANDONED BRANCH/.test(l) && /14 batch/.test(l)), said.join(' | '));
  // and it is NOT passed off as recovered: a miner as deployed holds the other chain (miner.js skips index <= held)
  assert.equal(sh.replay.branched, true); assert.equal(rig.status().branchedShards, 1);
  assert.ok(said.some((l) => /HOLDS TWO CHAINS/.test(l) && /will NOT finalize/.test(l)), said.join(' | '));
  assert.equal(sh.replay.commitments.checked, 4, 'the canonical chain carries four epoch commitments: 3, 7, 11, 15'); assert.equal(sh.replay.commitments.mismatched, 0); assert.equal(sh.replay.exact, true);
  assert.ok(said.some((l) => /replayed offsets/.test(l) && /14 abandoned/.test(l)), 'the replay line reports the abandoned batches');
  assert.equal(s.state.ops, opsIn(canon), 'ops of the abandoned branch were applied');
  sameBooks(v.eng, truth, 'on the canonical chain');
  assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.unreconciled + sh.reconcile.kept, 0, JSON.stringify(sh.reconcile));
  assert.equal(s.seq.index, last.index + 1, 'the sequencer continues after the LAST record\'s index');
  // finality after the restart is re-announced from index 0: the canonical batches only — both batches of an index
  // would be "two different batches at the same index", a fork on every one of them
  assert.ok(said.some((l) => /re-announced 17 batch\(es\) from index 0/.test(l)), said.join(' | '));
  assert.equal(forks.length, 0, `the re-announce forked the quorum: ${JSON.stringify(forks[0])}`); assert.equal(sh.quorum.halted, false);

  // and it goes on from there: 17, 18, 19 — each one record after the tail, which is NOT its index on this log
  for (let i = 0; i < 3; i++) assert.ok(await sealOne(rig, v.eng));
  const after = await rowsOf(v.dir);
  assert.deepEqual(after.slice(31).map((r) => r.value.index), [17, 18, 19]); assert.equal(after[31].value.prevRoot, last.batchRoot);
  const snap = checkpoint.read(rig.checkpointDir, SHARD);          // batch 19 closes an epoch: the rig wrote its checkpoint
  assert.equal(snap.index, 19); assert.equal(snap.offset, 33, 'the checkpoint records where the batch SITS, not its index');
  assert.equal(snap.batchRoot, after[33].value.batchRoot); assert.equal(snap.opsAt, snap.seq);
  await rig.stop();

  // the next restart, from that checkpoint, with finality still wanted from index 0: the replay starts after the
  // branch and never sees it, so the re-announce has to walk the chain itself — and still announces one chain
  const said2 = []; const forks2 = [];
  const rig2 = createSequencerRig({ env: { ...ENV, L3_REPLAY_FROM_CHECKPOINT: '1' }, dir: path.join(v.dir, 'log'), log: v.open(), account: OPERATOR, logger: (m) => said2.push(String(m)),
    onFinal: () => { }, onFork: (f) => forks2.push(f), resumeFrom: async () => 0, ...v.eng.hooks });
  assert.equal(await rig2.prepare(v.eng.bookFor(0)), SHARD, said2.join(' | '));
  const sh2 = rig2.status().shards[SHARD];
  assert.equal(sh2.replay.base, 'checkpoint'); assert.deepEqual(sh2.replay.checkpoint, { index: 19, offset: 33 }); assert.equal(sh2.replay.fromOffset, 34); assert.equal(sh2.replay.batches, 0);
  // the shard is READY on the tail alone: batch 19 (the checkpoint's own, in hand) is announced at once, and what
  // lies before the replay's base is read in the background — it serves finality, not the boot
  assert.equal(sh2.replay.announced, 1); assert.ok(said2.some((l) => /re-announced 1 batch\(es\) from index 19/.test(l) && /batches 0\.\.18 lie before what the replay read/.test(l)), said2.join(' | '));
  const bg = await rig2.shard(SHARD).reannouncing;
  assert.equal(bg.state, 'done'); assert.equal(bg.announced, 19); assert.deepEqual([bg.from, bg.upto], [0, 19]);
  assert.equal(rig2.status().shards[SHARD].replay.abandoned, 14, 'found by the re-announce\'s own walk of the chain'); assert.equal(rig2.status().shards[SHARD].replay.branched, true);
  assert.ok(said2.some((l) => /re-announced 19 batch\(es\) of 0\.\.18/.test(l)), said2.join(' | '));
  { const q = rig2.shard(SHARD).quorum, canonical = [...canon, ...after.slice(31)]; for (const { value } of canonical) assert.equal(q.at(value.index)?.root, value.batchRoot, `batch ${value.index} of the canonical chain is not the one the quorum was told`); }
  assert.equal(forks2.length, 0); assert.equal(rig2.shard(SHARD).seq.index, 20);
  sameBooks(v.eng, truthOf([...canon, ...after.slice(31)]), 'from the checkpoint');
  await rig2.stop();
});

// -------------------------------------------------------------------------------------- 5 · a trimmed front
test('a trimmed front: from the rig\'s checkpoint the state is the untrimmed log\'s; without one it is base "trimmed", seeded and loud', async () => {
  const v = await venue('trim'); const rows = await rowsOf(v.dir); const truth = truthOf(rows);
  const cpDir = path.join(v.dir, 'log', 'checkpoints');
  const snap = checkpoint.read(cpDir, SHARD);
  assert.equal(snap.index, 23, 'the rig wrote a checkpoint at the last epoch boundary'); assert.equal(snap.offset, 23); assert.equal(snap.batchRoot, rows[23].value.batchRoot);
  const boot = async (low, env = {}) => {
    const log = v.open(); log.low = low; const said = [];
    const rig = makeRig(v.dir, log, v.eng, { said, env });
    const up = await rig.prepare(v.eng.bookFor(0));
    return { rig, log, said, up, sh: rig.status().shards[SHARD], s: rig.shard(SHARD) };
  };
  // (a) the front is gone and the checkpoint sits after it: restore, then replay only what follows
  {
    const { rig, said, up, sh, s } = await boot(15);
    assert.equal(up, SHARD, said.join(' | '));
    assert.equal(sh.replay.low, 15); assert.equal(sh.replay.high, 27); assert.equal(sh.replay.base, 'checkpoint');
    assert.deepEqual(sh.replay.checkpoint, { index: 23, offset: 23 }); assert.equal(sh.replay.fromOffset, 24); assert.equal(sh.replay.batches, 3);
    assert.equal(sh.replay.ops, opsIn(rows.slice(24))); assert.equal(sh.replay.seqDrift, 0);
    assert.equal(s.state.ops, truth.seq, 'the shard op counter is not the untrimmed log\'s');
    sameBooks(v.eng, truth, 'from the checkpoint');          // the resting orders AND every book's own counter
    assert.equal(s.state.bookHash(), truth.bookHash());
    assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.unreconciled + sh.reconcile.kept, 0, JSON.stringify(sh.reconcile));
    assert.equal(s.seq.index, 27);
    await rig.stop();
  }
  // (b) the same on a log that still has its front, when asked: boot is O(tail)
  {
    const { rig, log, up, sh } = await boot(0, { L3_REPLAY_FROM_CHECKPOINT: '1' });
    assert.equal(up, SHARD); assert.equal(sh.replay.base, 'checkpoint'); assert.equal(sh.replay.fromOffset, 24);
    assert.ok(log.reads <= 4, `a replay from the checkpoint read the log ${log.reads} times`);
    sameBooks(v.eng, truth, 'from the checkpoint, front intact');
    await rig.stop();
  }
  // (c) a checkpoint that does not reproduce its own bookHash is refused by checkpoint.restore — and with the front
  //     gone there is then nothing exact to stand on: base 'trimmed', the op counter seeded, and it SAYS so
  {
    const file = checkpoint.fileOf(cpDir, SHARD); const good = fs.readFileSync(file, 'utf8'); const bad = JSON.parse(good);
    const key = Object.keys(bad.books).find((k) => bad.books[k].length); assert.ok(key, 'the fixture left nothing resting at the checkpoint');
    bad.books[key] = bad.books[key].slice(1); bad.resting -= 1;
    fs.writeFileSync(file, JSON.stringify(bad)); try { fs.unlinkSync(file + '.bak'); } catch { }
    const eng = engine(); for (const [k, m] of truthOf(rows).books) eng.bookFor(Number(k.split(':')[1])).m = m;   // a fresh engine: this boot will rewrite its books
    const log = v.open(); log.low = 15; const said = [];
    const rig = makeRig(v.dir, log, eng, { said });
    assert.equal(await rig.prepare(eng.bookFor(0)), SHARD, said.join(' | '));
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'trimmed'); assert.equal(sh.replay.fromOffset, 15); assert.equal(sh.replay.batches, 12); assert.equal(sh.replay.checkpoint, null);
    assert.match(sh.replay.checkpointRefused, /commits to|resting order/);
    assert.equal(sh.replay.seqDrift, 0, 'the op counter was not seeded from the first held batch');
    assert.equal(rows[15].value.seqFrom - 1 + sh.replay.ops, truth.seq, 'seed + the ops replayed is the log\'s count');
    assert.ok(said.some((l) => /THE LOG'S FRONT IS GONE AND THERE IS NO USABLE CHECKPOINT/.test(l) && /NOT exact/.test(l) && /seeded to/.test(l)), said.join(' | '));
    assert.ok(said.some((l) => /replayed offsets/.test(l) && /TRIMMED log \(not exact\)/.test(l)));
    await rig.stop();
    fs.writeFileSync(file, good);
  }
  // (d) no checkpoint at all, and (e) one that sits BEFORE what the log still holds: the same honest answer
  for (const [low, drop] of [[15, true], [25, false]]) {
    if (drop) checkpoint.remove(cpDir, SHARD);
    const eng = engine(); for (const [k, m] of truthOf(rows).books) eng.bookFor(Number(k.split(':')[1])).m = m;
    const log = v.open(); log.low = low; const said = [];
    const rig = makeRig(v.dir, log, eng, { said });
    assert.equal(await rig.prepare(eng.bookFor(0)), SHARD, said.join(' | '));
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'trimmed', `low ${low}`); assert.equal(sh.replay.fromOffset, low); assert.equal(sh.replay.seqDrift, 0);
    if (!drop) assert.match(sh.replay.checkpointRefused, /holds no batch 23/);
    assert.equal(rig.shard(SHARD).seq.index, 27, 'the chain still continues from the real tail');
    await rig.stop();
    if (!drop) break;
    fs.mkdirSync(cpDir, { recursive: true }); fs.writeFileSync(checkpoint.fileOf(cpDir, SHARD), JSON.stringify(snap));
  }
  // (f) retention took EVERYTHING: the tail is not in the log, so there is no index to hand out — the shard stays down
  {
    const eng = engine(); for (const [k, m] of truthOf(rows).books) eng.bookFor(Number(k.split(':')[1])).m = m;
    const log = v.open(); log.low = 27;
    const rig = makeRig(v.dir, log, eng);
    assert.equal(await rig.prepare(eng.bookFor(0)), null);
    assert.match(rig.status().shards[SHARD].replay.error, /tail is gone/);
    await rig.stop();
  }
});

test('a chain with a link missing is not replayed: a batch that does not name its predecessor, or a skipped index, keeps the shard down', async () => {
  const v = await venue('chain', 14); const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`); const good = fs.readFileSync(file, 'utf8');
  const lines = good.split('\n').filter(Boolean);
  const boot = async () => { const said = []; const rig = makeRig(v.dir, v.open(), v.eng, { said }); const up = await rig.prepare(v.eng.bookFor(0)); const sh = rig.status().shards[SHARD]; await rig.stop(); return { up, sh }; };
  // batch 9 names a root that is not batch 8's (a log spliced or rewritten: docs/L3-MINERS.md §7)
  { const b = JSON.parse(lines[9]); b.prevRoot = '0x' + 'ee'.repeat(32); fs.writeFileSync(file, [...lines.slice(0, 9), JSON.stringify(b), ...lines.slice(10)].join('\n') + '\n'); }
  let r = await boot();
  assert.equal(r.up, null); assert.match(r.sh.replay.error, /batch 9 at offset 9 names prevRoot 0xeeeeeeeeee…, batch 8 at offset 8 is .*the chain is broken/); assert.equal(r.sh.sequencer.ready, false);
  // batch 9 is not in the log at all: every offset is there, the INDEX skips — an exact read cannot see that, the chain check does
  fs.writeFileSync(file, [...lines.slice(0, 9), ...lines.slice(10)].join('\n') + '\n');
  r = await boot();
  assert.equal(r.up, null); assert.match(r.sh.replay.error, /the log skips from batch 8 \(offset 8\) to batch 10 \(offset 9\)/);
  // and whole again, it boots
  fs.writeFileSync(file, good);
  r = await boot();
  assert.equal(r.up, SHARD); assert.equal(r.sh.replay.batches, 14); assert.equal(r.sh.replay.error, null);
});

// --------------------------------------------------------------------------------------------- 6 · the guard
test('the seal guard: an index is never used twice — a sequencer put back to an old index seals nothing and appends nothing', async () => {
  const dir = tmp('guard'); const base = createFileLog({ dir }); const eng = engine();
  // a view of the log that can be made to END EARLY: the short last page, as the sequencer's own tail read saw it
  const view = { ...base, end: null, range: async (t) => { const r = await base.range(t); return view.end == null ? r : { low: 0, high: Math.min(view.end, r.high) }; },
    read: (t, f, l, o) => base.read(t, f, view.end == null ? l : Math.min(l, Math.max(0, view.end - f)), o) };
  const state = createShardState({}); const said = [];
  const seq = createSequencer({ shard: SHARD, log: view, account: OPERATOR, state, batchMs: 60000, batchMax: 500, epochBatches: 4, logger: (m) => said.push(String(m)) });
  await seq.resume();
  const submit = () => seq.submit(eng.opOf(eng.order(0, true, 30 + (eng.recs.size % 10), { postOnly: true })));
  for (let i = 0; i < 6; i++) { submit(); submit(); await seq.flush(); }
  const rows = await base.read(TOPIC, 0, Infinity);
  assert.deepEqual(rows.map((r) => r.value.index), [0, 1, 2, 3, 4, 5]);

  // resume(known) checks `known` against the log's real tail, read exactly: a stale one is refused, an empty one too
  await assert.rejects(() => seq.resume(rows[2].value), (e) => e.code === 'L3_TAIL_MOVED' && /refusing to resume from batch 2/.test(e.message) && /is batch 5/.test(e.message));
  await assert.rejects(() => seq.resume(null), (e) => e.code === 'L3_TAIL_MOVED');
  await assert.rejects(() => seq.resume({ ...rows[5].value, batchRoot: ZERO32 }), (e) => e.code === 'L3_TAIL_MOVED', 'the same index under another root is another chain');
  assert.equal(seq.index, 6, 'a refused resume moved the sequencer'); assert.equal(seq.status().tailMoved, 3);

  // now the regression itself: the log "ends" at offset 3, the tail read says batch 2, and the sequencer is at index 3
  view.end = 3;
  assert.equal((await seq.resume()).index, 3);
  submit();
  await assert.rejects(() => seq.seal(), /refusing to seal 71#3: this sequencer already sealed or resumed from index 5/);
  await seq.flush();                                             // the timer's path: the same refusal, caught and counted
  const st = seq.status();
  assert.equal(st.indexRefused, 2); assert.equal(st.pending, 0); assert.equal(st.open, 1, 'the op is still queued: nothing was dropped');
  assert.ok(said.some((l) => /seal failed: refusing to seal/.test(l)), said.join(' | '));
  assert.deepEqual((await base.read(TOPIC, 0, Infinity)).map((r) => r.value.index), [0, 1, 2, 3, 4, 5], 'a batch with a used index reached the log');

  // put right — resumed from the log's real tail — the queued op is sealed as batch 6
  view.end = null;
  assert.equal((await seq.resume(rows[5].value)).index, 6);
  await seq.flush();
  const after = await base.read(TOPIC, 0, Infinity);
  assert.deepEqual(after.map((r) => r.value.index), [0, 1, 2, 3, 4, 5, 6]); assert.equal(after[6].value.prevRoot, rows[5].value.batchRoot); assert.equal(after[6].value.ops.length, 1);
  await seq.stop(); await base.close();
});

// --------------------------------------------------------------------------------------------- 7 · the reads
test('exact reads on FileLog: every offset of the range, in order, or L3_SHORT_READ', async () => {
  const dir = tmp('file'); const log = createFileLog({ dir }); const t = 'orders.x';
  assert.deepEqual(await log.range(t), { low: 0, high: 0 }); assert.deepEqual(await log.read(t, 0, 10, { exact: true }), []);
  assert.equal(log.exists(t), false, 'range() or an exact read created the topic');
  for (let i = 0; i < 5; i++) await log.append(t, { i });
  assert.deepEqual(await log.range(t), { low: 0, high: 5 }); assert.equal(await log.offset(t), 5, 'offset() is as it was');
  const offs = async (...a) => (await log.read(t, ...a)).map((r) => r.offset);
  assert.deepEqual(await offs(0, 10, { exact: true }), [0, 1, 2, 3, 4]);
  assert.deepEqual(await offs(3, 10, { exact: true }), [3, 4], 'clamped to high');
  assert.deepEqual(await offs(1, 2, { exact: true }), [1, 2], 'the limit is honoured');
  assert.deepEqual(await offs(0, Infinity, { exact: true }), [0, 1, 2, 3, 4]);
  assert.deepEqual(await offs(5, 3, { exact: true }), [], 'nothing at or past high'); assert.deepEqual(await offs(9, 3, { exact: true }), []);
  assert.deepEqual(await offs(2, 2), [2, 3], 'the plain read is unchanged');
  // a second handle on the same dir sees what the writer wrote (a miner beside the engine)
  const other = createFileLog({ dir }); await log.append(t, { i: 5 });
  assert.deepEqual(await other.range(t), { low: 0, high: 6 }); assert.deepEqual((await other.read(t, 4, 5, { exact: true })).map((r) => r.value.i), [4, 5]);
  await other.close();
  // a record that does not parse: the plain read skips it without a word, the exact read refuses the page
  const file = path.join(dir, `${t}.jsonl`); const lines = fs.readFileSync(file, 'utf8').split('\n'); lines[2] = '{"i":'; fs.writeFileSync(file, lines.join('\n'));
  assert.deepEqual(await offs(0, 10), [0, 1, 3, 4, 5], 'the old behaviour: a hole, silently');
  await assert.rejects(() => log.read(t, 0, 10, { exact: true }), (e) => e.code === 'L3_SHORT_READ' && e.topic === t && e.from === 0 && e.want === 6 && e.got === 5 && /short read of orders\.x@0: 5 of 6/.test(e.message));
  assert.deepEqual(await offs(3, 10, { exact: true }), [3, 4, 5], 'a range that does not touch the hole is whole');
  // a write in progress (no newline yet) is not a record
  fs.appendFileSync(file, '{"i":6');
  assert.deepEqual(await log.range(t), { low: 0, high: 6 }); assert.deepEqual(await offs(3, 10, { exact: true }), [3, 4, 5]);
  await log.close();
});

test('readExact checks the answer itself, retries with a backoff on half the page, and never returns a range with a hole', async () => {
  const dir = tmp('exact'); const base = createFileLog({ dir }); const t = TOPIC;
  for (let i = 0; i < 20; i++) await base.append(t, { i });
  // a Log that knows nothing of { exact } and has no range(): a wrapper, as the tests' logs are
  const dumb = { offset: (x) => base.offset(x), read: (x, f, l) => base.read(x, f, l) };
  assert.deepEqual(await rangeOf(dumb, t), { low: 0, high: 20 });
  assert.deepEqual((await readExact(dumb, t, 15, 10)).map((r) => r.offset), [15, 16, 17, 18, 19]);
  const holed = { ...dumb, read: async (x, f, l) => (await base.read(x, f, l)).filter((r) => r.offset !== 7) };
  await assert.rejects(() => readExact(holed, t, 0, 10), (e) => e.code === 'L3_SHORT_READ' && e.from === 0 && e.want === 10 && e.got === 9);
  assert.deepEqual((await readExact(holed, t, 8, 4)).map((r) => r.offset), [8, 9, 10, 11]);
  // a trimmed front: the range is [max(from, low), …), so nothing below `low` is waited for
  const trimmed = faulty(base); trimmed.low = 6;
  assert.deepEqual(await trimmed.range(t), { low: 6, high: 20 });
  assert.deepEqual((await readExact(trimmed, t, 0, 10)).map((r) => r.offset), [6, 7, 8, 9]);
  assert.deepEqual(await readExact(trimmed, t, 0, 6), []);
  // retries: short twice, then whole — on a smaller page each time, and always a PREFIX of what was asked
  const flaky = faulty(base); flaky.faults.push(lose(3, 2)); const seen = [];
  const got = await readExact(flaky, t, 0, 16, { retries: 3, retryMs: 1, onRetry: (e, k) => seen.push([k, e.code, e.want, e.got]) });
  assert.deepEqual(seen, [[1, 'L3_SHORT_READ', 16, 3], [2, 'L3_SHORT_READ', 8, 3]]);
  assert.deepEqual(got.map((r) => r.offset), [0, 1, 2, 3], 'the page was halved twice: 16 → 8 → 4');
  // and when the retries run out it throws — it does not return what it has
  const dead = faulty(base); dead.faults.push(lose(3));
  await assert.rejects(() => readExact(dead, t, 0, 16, { retries: 2, retryMs: 1 }), (e) => e.code === 'L3_SHORT_READ');
  assert.equal(dead.reads, 3);
  await base.close();
});

test('the KafkaLog read wrapper (readWindow) on a fake reader: whole → the rows; short → what it has, or L3_SHORT_READ when exact', async () => {
  /// a reader that delivers `offsets` (in that order) and then goes quiet, as a consumer waiting on a rebalance does
  const reader = (offsets) => { const r = { closed: 0, from: null, subscribe: async (topic, from, handler) => { r.from = from; (async () => { for (const o of offsets) { await sleep(1); await handler({ offset: o, value: { i: o }, topic }); } })(); return { close: async () => { await sleep(5); r.closed++; } }; } }; return r; };
  const t = 'orders.k';
  // whole, with what a real consumer adds: a redelivery, records before and past the window, out of order
  let r = reader([9, 11, 10, 10, 12, 13, 14, 15]);
  let rows = await readWindow({ subscribe: r.subscribe, topic: t, lo: 10, hi: 14, timeoutMs: 2000, exact: true });
  assert.deepEqual(rows.map((x) => [x.offset, x.value.i, x.topic]), [[10, 10, t], [11, 11, t], [12, 12, t], [13, 13, t]]);
  assert.equal(r.from, 10); assert.equal(r.closed, 1, 'an exact read is not done until its subscription is closed');
  // short: the window closes on a page that never completes
  r = reader([10, 11]);
  rows = await readWindow({ subscribe: r.subscribe, topic: t, lo: 10, hi: 14, timeoutMs: 40 });
  assert.deepEqual(rows.map((x) => x.offset), [10, 11], 'the plain read returns what it has — the old behaviour, kept');
  r = reader([10, 11]); const said = [];
  await assert.rejects(() => readWindow({ subscribe: r.subscribe, topic: t, lo: 10, hi: 14, timeoutMs: 40, exact: true, logger: (m) => said.push(m) }),
    (e) => e.code === 'L3_SHORT_READ' && e.topic === t && e.from === 10 && e.want === 4 && e.got === 2);
  assert.equal(r.closed, 1); assert.match(said[0], /2\/4 record\(s\) within \d+ ms \(none in the last 40 ms/);
  // a hole is short too: three of four offsets is not the range
  r = reader([10, 11, 13, 14]);
  await assert.rejects(() => readWindow({ subscribe: r.subscribe, topic: t, lo: 10, hi: 14, timeoutMs: 40, exact: true }), (e) => e.code === 'L3_SHORT_READ' && e.got === 3);
  // an empty window asks nothing, and a reader that cannot subscribe is an error, not an empty page
  assert.deepEqual(await readWindow({ subscribe: () => { throw new Error('not reached'); }, topic: t, lo: 5, hi: 5, exact: true }), []);
  await assert.rejects(() => readWindow({ subscribe: async () => { throw new Error('kafka reader: already following orders.k'); }, topic: t, lo: 0, hi: 2, timeoutMs: 40, exact: true }), /already following/);
});

// =====================================================================================================================
// The review of 2026-11-29. Each test below is a finding: it fails on the tree the review read and passes on this one.
// =====================================================================================================================
const until = async (f, ms, what) => { const t = Date.now(); while (!(await f())) { if (Date.now() - t > ms) throw new Error('timed out waiting for ' + what); await sleep(5); } };
/// a fresh engine whose books are a from-scratch replay of `rows` — what the miners hold
const engineOf = (rows) => { const eng = engine(); for (const [k, m] of truthOf(rows).books) eng.bookFor(Number(k.split(':')[1])).m = m; return eng; };

// ------------------------------------------------------------------------------- 11 · "empty" is an answer too
test('a log that reads as EMPTY when it is not: the shard does not start a chain at index 0 over the one that exists', async () => {
  const v = await venue('empty'); const before = await rowsOf(v.dir); assert.equal(before.length, 27);
  // (a) the answer itself is wrong — exactly what KafkaLog.range gave while admin.listTopics threw: { 0, 0 }, twice
  //     (the replay's range and, a moment later, resume's). The rig holds a checkpoint for this shard: it knows better.
  {
    const log = v.open(); const real = log.range; let lies = 2;                 // on the tree before: the replay's range() and resume()'s
    log.range = async (t) => (t === TOPIC && lies-- > 0 ? { low: 0, high: 0 } : real(t));
    const said = []; const rig = makeRig(v.dir, log, v.eng, { said });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), null, 'the shard came up at index 0 on a log that holds 27 batches');
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.sequencer.ready, false); assert.equal(sh.sequencer.index, 0); assert.equal(sh.reconcile, null, 'the engine\'s resting orders were re-sequenced into an "empty" log');
    assert.match(sh.replay.error, /reads as EMPTY, but this rig's own checkpoint for the shard is at batch 23/); assert.equal(sh.replay.state, 'vanished'); assert.equal(sh.replay.code, 'L3_LOG_VANISHED');
    assert.equal(await sealOne(rig, v.eng), null); assert.equal((await rowsOf(v.dir)).length, 27, 'a batch was appended by a shard that is down');
    lies = 0; await sleep(40);                                      // the log answers again: the same rig comes up at the real tail
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
    await rig.flush();
    const after = await rowsOf(v.dir);
    assert.deepEqual(after.map((r) => r.value.index), [...Array(28).keys()], 'an index was used twice'); assert.equal(after[27].value.prevRoot, before[26].value.batchRoot);
    await rig.stop();
  }
  // (b) no checkpoint, but finality has to resume above batch 0 (the chain attested batches of this shard): the same
  {
    const rows = await rowsOf(v.dir); const eng = engineOf(rows); checkpoint.remove(path.join(v.dir, 'log', 'checkpoints'), SHARD);
    const log = v.open(); const real = log.range; let lies = Infinity;
    log.range = async (t) => (t === TOPIC && lies-- > 0 ? { low: 0, high: 0 } : real(t));
    const rig = makeRig(v.dir, log, eng, { resumeFrom: async () => 20 });
    assert.equal(await rig.prepare(eng.bookFor(0)), null);
    assert.match(rig.status().shards[SHARD].replay.error, /reads as EMPTY, but finality has to resume at batch 20/);
    await rig.stop();
    // a RETIRED shard is the one case where "the log is gone and I know it existed" is the ordinary state: its market
    // is finished on chain and the sweep dropped its topics. It is let go — not down, not re-armed, nothing sealed
    const rig3 = createSequencerRig({ env: { ...ENV, L3_BOOT_REARM: '1' }, dir: path.join(v.dir, 'log'), log, account: OPERATOR, logger: () => { }, onFinal: () => { }, onFork: () => { },
      resumeFrom: async () => 20, retirableOf: async () => true, ...eng.hooks });
    assert.equal(await rig3.prepare(eng.bookFor(0)), null);
    assert.equal(rig3.shard(SHARD), null); const st3 = rig3.status(); assert.equal(st3.downShards, 0); assert.equal(st3.bootFailures, 0); assert.equal(st3.replayFailures, 0); assert.equal(st3.retirement.gone, 1);
    await sleep(60); assert.equal(rig3.shard(SHARD), null, 'a retired shard was re-armed');
    assert.equal((await rowsOf(v.dir)).length, rows.length);
    await rig3.stop();
    // and with nothing that says otherwise an empty log is an empty log: a new market's first boot is index 0
    const dir2 = tmp('fresh'); const eng2 = engine(); const { createBook } = await import('../matcher.js'); eng2.bookFor(0).m = createBook();
    const rig2 = makeRig(dir2, createFileLog({ dir: path.join(dir2, 'log') }), eng2);
    assert.equal(await rig2.prepare(eng2.bookFor(0)), SHARD); assert.equal(rig2.shard(SHARD).seq.index, 0);
    await rig2.stop();
  }
});

test('range() says "absent" only when the log was ASKED: a broker that cannot list its topics, a file that cannot be read, throw', async () => {
  // KafkaLog over a stand-in for kafkajs: a broker that holds orders.71 with 27 records and whose metadata request
  // fails `fails` times (a broker restarting, an admin timeout during a busy boot)
  const ctl = { fails: 0, lists: 0, offsets: [{ partition: 0, offset: '27', high: '27', low: '0' }] };
  const kafkajs = { logLevel: { ERROR: 1 }, Kafka: class {
    producer() { return { connect: async () => { }, disconnect: async () => { }, send: async () => [{ baseOffset: '27' }] }; }
    admin() { return { connect: async () => { }, disconnect: async () => { },
      listTopics: async () => { ctl.lists++; if (ctl.fails > 0) { ctl.fails--; throw new Error('KafkaJSConnectionError: Connection error: ECONNREFUSED'); } return ['orders.71', 'votes.71']; },
      fetchTopicOffsets: async () => ctl.offsets }; }
    consumer() { throw new Error('not needed'); }
  } };
  const { createKafkaLog } = await import('./log.js');
  const log = await createKafkaLog({ brokers: 'x:9092', kafkajs });
  ctl.fails = 3;
  await assert.rejects(() => log.range('orders.71'), /ECONNREFUSED/, 'a metadata request that failed was read as "no such topic": { 0, 0 }');
  await assert.rejects(() => rangeOf(log, 'orders.71'), /ECONNREFUSED/);
  await assert.rejects(() => log.read('orders.71', 0, 1000, { exact: true }), /ECONNREFUSED/, 'an exact read of a log that could not be asked "succeeded" with []');
  assert.equal(ctl.fails, 0);
  assert.deepEqual(await log.range('orders.71'), { low: 0, high: 27 });
  assert.deepEqual(await log.range('orders.nope'), { low: 0, high: 0 }, 'a topic the broker SAYS it does not hold is an empty one');
  ctl.fails = 1; assert.equal(await log.offset('orders.nope2'), 0, 'offset() is as it was (a reader that waits)'); ctl.fails = 0;
  // an answer that names no partition is not "high 0"
  const log2 = await createKafkaLog({ brokers: 'x:9092', kafkajs }); ctl.offsets = [];
  await assert.rejects(() => log2.range('orders.71'), /names no partition/);
  await log.close(); await log2.close();

  // FileLog: only "no such file" is an empty topic
  const dir = tmp('enoent'); const flog = createFileLog({ dir });
  assert.deepEqual(await flog.range('orders.a'), { low: 0, high: 0 });
  fs.mkdirSync(path.join(dir, 'orders.b.jsonl'));                   // the topic's file cannot be read (EISDIR stands in for EMFILE / EIO)
  await assert.rejects(() => flog.range('orders.b'), (e) => e.code === 'EISDIR');
  await assert.rejects(() => flog.read('orders.b', 0, 10, { exact: true }), (e) => e.code === 'EISDIR');
  assert.deepEqual(await flog.read('orders.b', 0, 10), [], 'the plain read is as it was');
  // and a sequencer on a log that cannot say what it holds does not become ready at index 0
  const seq = createSequencer({ shard: 'b', log: flog, account: OPERATOR, state: createShardState({}), logger: () => { } });
  await assert.rejects(() => seq.resume(), (e) => e.code === 'EISDIR'); assert.equal(seq.ready, false);
  await seq.stop(); await flog.close();
});

test("an empty offsets answer from kafkajs (19092's boot, 2026-11-29) is retried, not a failed boot", async () => {
  const ctl = { bad: 2, calls: 0 };
  const kafkajs = { logLevel: { ERROR: 1 }, Kafka: class {
    producer() { return { connect: async () => { }, disconnect: async () => { }, send: async () => [{ baseOffset: '27' }] }; }
    admin() { return { connect: async () => { }, disconnect: async () => { }, listTopics: async () => ['orders.71'],
      fetchTopicOffsets: async () => { ctl.calls++; if (ctl.bad > 0) { ctl.bad--; throw new TypeError("Cannot destructure property 'partitions' of 'low.pop(...)' as it is undefined."); } return [{ partition: 0, offset: '27', high: '27', low: '3' }]; } }; }
    consumer() { throw new Error('not needed'); }
  } };
  const { createKafkaLog } = await import('./log.js');
  const log = await createKafkaLog({ brokers: 'x:9092', kafkajs });
  assert.deepEqual(await log.range('orders.71'), { low: 3, high: 27 }, 'the first empty answer failed the boot');
  assert.equal(ctl.calls, 3);
  ctl.bad = 1000;                                                      // one that never clears still throws, after the bounded wait
  await assert.rejects(() => log.range('orders.71'), /Cannot destructure/);
  await log.close();
});

// --------------------------------------------------------------------- 12 · an inexact replay is never acted on
test('base "trimmed" on a HEALTHY shard: the engine keeps its matchers, nothing is re-sequenced, and the miners still agree at the next epoch boundaries', async () => {
  for (const low of [2, 7, 12, 20]) {
    const v = await venue('trimh' + low); const rows = await rowsOf(v.dir);
    checkpoint.remove(path.join(v.dir, 'log', 'checkpoints'), SHARD);
    const eng = engineOf(rows);                                     // the engine's books ARE what the miners hold
    const log = v.open(); log.low = low; const said = [];
    const rig = makeRig(v.dir, log, eng, { said });
    assert.equal(await rig.prepare(eng.bookFor(0)), SHARD, said.join(' | '));
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'trimmed'); assert.equal(sh.replay.exact, false);
    assert.equal(sh.reconcile.inexact, 'trimmed', `low ${low}: the reconcile acted on a replay it knows is not the miners' book: ${JSON.stringify(sh.reconcile)}`);
    assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.rebuilt, 0, JSON.stringify(sh.reconcile));
    assert.equal(rig.status().inexactShards, 1);
    assert.ok(said.some((l) => /NOT reconciled with the log/.test(l) && /keeps its 2 matcher/.test(l)), said.join(' | '));
    sameBooks(eng, truthOf(rows), `low ${low}, after the boot`);    // nobody swapped the matchers
    for (let i = 0; i < 6; i++) assert.ok(await sealOne(rig, eng)); // 27..32: epoch boundaries at 27 and 31
    const after = await rowsOf(v.dir); const added = after.slice(rows.length);
    assert.equal(opsIn(added), 6, `low ${low}: ${opsIn(added) - 6} op(s) the miners already hold were appended again`);
    const miner = truthOf(rows); const dissent = [];
    for (const { value } of added) { for (const op of value.ops) miner.apply(op); if (value.bookHash !== ZERO32 && miner.bookHash() !== value.bookHash) dissent.push(value.index); }
    assert.deepEqual(dissent, [], `low ${low}: a miner holding the true history dissents at epoch boundary batch(es) ${dissent}`);
    assert.deepEqual(added.filter((r) => r.value.bookHash !== ZERO32).map((r) => r.value.index), [27, 31]);
    await rig.stop();
  }
});

// ------------------------------------------------- 13 · the quorum's floor, and what the boot reads for finality
test('a tail that moves during the replay: the boot is refused, and the retry announces EVERY batch finality needs — the floor was not spent on the failed attempt', async () => {
  const v = await venue('tailmove'); const before = await rowsOf(v.dir);
  const log = v.open(); const real = log.range; let first = true;
  // the first range() (the replay's) is taken a moment before another writer's last TWO batches land
  log.range = async (t) => { const r = await real(t); if (t === TOPIC && first) { first = false; return { low: r.low, high: r.high - 2 }; } return r; };
  const said = []; const rig = makeRig(v.dir, log, v.eng, { said });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), null);
  assert.match(rig.status().shards[SHARD].replay.error, /refusing to resume from batch 24/); assert.equal(rig.status().shards[SHARD].replay.code, 'L3_TAIL_MOVED');
  assert.equal(rig.shard(SHARD).quorum.finalIndex, -1, 'the quorum\'s floor was set by a boot that did not come up');
  await sleep(40);
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
  const q = rig.shard(SHARD).quorum;
  assert.equal(q.finalIndex, 26, 'no resumeFrom: finality resumes at the log\'s real tail');
  assert.ok(!said.some((l) => /the quorum already ran/.test(l)), said.join(' | '));
  assert.ok(await sealOne(rig, v.eng));
  await until(() => q.finalIndex === 27 || q.status().pending.length, 2000, 'batch 27');
  assert.deepEqual(q.status().pending.map((p) => p.index), [27], 'finality waits for batch 27\'s votes and for nothing nobody will announce');
  await rig.stop();

  // the same with finality wanted from index 20: every batch from 20 is announced, the two that landed late included
  const v2 = await venue('tailmove2'); const log2 = v2.open(); const real2 = log2.range; let first2 = true;
  log2.range = async (t) => { const r = await real2(t); if (t === TOPIC && first2) { first2 = false; return { low: r.low, high: r.high - 2 }; } return r; };
  const rig2 = makeRig(v2.dir, log2, v2.eng, { resumeFrom: async () => 20 });
  assert.equal(await rig2.prepare(v2.eng.bookFor(0)), null); await sleep(40);
  assert.equal(await rig2.prepare(v2.eng.bookFor(0)), SHARD);
  const q2 = rig2.shard(SHARD).quorum, rows2 = await rowsOf(v2.dir);
  assert.equal(q2.finalIndex, 19);
  for (let i = 20; i <= 26; i++) assert.equal(q2.at(i)?.root, rows2[i].value.batchRoot, `batch ${i} is in the log, below the sequencer, and was never announced: finality (in order) waits for it for good`);
  await rig2.stop();
  assert.equal(before.length, 27);
});

test('finality from index 0 costs the boot NO second pass over the log, and what lies before a checkpoint base is read in the background', async () => {
  const v = await venue('passes', 27);
  // (a) the replay reads the whole log: the batches finality needs are kept from that pass
  {
    const log = v.open(); const said = [];
    const rig = makeRig(v.dir, log, v.eng, { said, resumeFrom: async () => 0 });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    assert.equal(log.reads, 4, `three pages and the tail: the boot read the orders topic ${log.reads} times`);
    assert.equal(rig.status().shards[SHARD].replay.announced, 27); assert.equal(rig.shard(SHARD).reannouncing, null);
    const q = rig.shard(SHARD).quorum, rows = await rowsOf(v.dir);
    for (const { value } of rows) assert.equal(q.at(value.index)?.root, value.batchRoot);
    await rig.stop();
  }
  // (b) from the checkpoint (batch 23): ready on the tail; 0..22 follow in the background — and a log that cannot be
  //     read there does not take the shard down, it is tried again
  {
    const log = v.open(); log.faults.push(lose(5)); const said = [];
    const rig = makeRig(v.dir, log, v.eng, { said, resumeFrom: async () => 0, env: { L3_REPLAY_FROM_CHECKPOINT: '1' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, `a re-announce that could not read the log failed the boot: ${said.join(' | ')}`);
    const s = rig.shard(SHARD); let sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'checkpoint'); assert.equal(sh.replay.error, null); assert.equal(sh.replay.announced, 4, 'batches 23..26: the checkpoint\'s own and the tail');
    assert.ok(await sealOne(rig, v.eng), 'the shard sequences while its history is still being announced');
    await until(() => rig.status().shards[SHARD].replay.reannounce.attempts >= 2, 3000, 'a second attempt at the background re-announce');
    sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.reannounce.state, 'pending'); assert.match(sh.replay.reannounce.error, /short read/); assert.equal(s.quorum.at(3), null);
    log.faults.length = 0;
    const bg = await s.reannouncing;
    assert.equal(bg.state, 'done'); assert.equal(bg.announced, 23); assert.deepEqual([bg.from, bg.upto], [0, 23]);
    const rows = await rowsOf(v.dir); for (const { value } of rows) assert.equal(s.quorum.at(value.index)?.root, value.batchRoot, `batch ${value.index}`);
    assert.equal(s.quorum.status().forks, 0);
    await rig.stop();
  }
});

// ------------------------------------------------------------------- 14 · a record that is not this shard's batch
test('a record of another shard at the log\'s tail: the replay and resume() agree on what the tail is', async () => {
  const v = await venue('foreign', 6); const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`);
  fs.appendFileSync(file, JSON.stringify({ shard: 'other', index: 0, batchRoot: ZERO32 }) + '\n');
  const said = []; const rig = makeRig(v.dir, v.open(), v.eng, { said });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, `one foreign record keeps the shard down for good: ${said.join(' | ')}`);
  assert.equal(rig.shard(SHARD).seq.index, 6);
  assert.ok(await sealOne(rig, v.eng));
  const rows = await rowsOf(v.dir); assert.equal(rows.at(-1).value.index, 6); assert.equal(rows.at(-1).value.prevRoot, rows[5].value.batchRoot);
  await rig.stop();
  // and a sequencer resuming on its own passes over it too — it used to take the log for empty and begin at index 0
  fs.appendFileSync(file, JSON.stringify({ shard: 'other', index: 1, batchRoot: ZERO32 }) + '\n');
  const base = createFileLog({ dir: path.join(v.dir, 'log') });
  const seq = createSequencer({ shard: SHARD, log: base, account: OPERATOR, state: createShardState({}), logger: () => { } });
  assert.equal((await seq.resume()).index, 7, 'a foreign record at the tail made the sequencer start a second chain at index 0');
  await assert.rejects(() => seq.resume(rows[5].value), (e) => e.code === 'L3_TAIL_MOVED' && /offset 7 is batch 6/.test(e.message));
  await seq.stop(); await base.close();
});

// ------------------------------------------------------------------------- 15 · a boot the broker can survive
test('shards boot a few at a time, an order does not wait out a long boot, and a failed boot backs off and re-arms itself', async () => {
  // (a) L3_BOOT_CONCURRENCY: six shards prepared in the same instant (book.js does that at engine start), two replay at once
  {
    const dir = tmp('conc'); const base = createFileLog({ dir: path.join(dir, 'log') }); let inFlight = 0, peak = 0;
    const slow = { ...base, range: async (t) => { if (!t.startsWith('orders.')) return base.range(t); inFlight++; peak = Math.max(peak, inFlight); await sleep(15); inFlight--; return base.range(t); } };
    const rig = createSequencerRig({ env: { ...ENV, L3_BOOT_CONCURRENCY: '2' }, dir: path.join(dir, 'log'), log: slow, account: OPERATOR, logger: () => { }, onFinal: () => { }, onFork: () => { } });
    const books = [81, 82, 83, 84, 85, 86].map((market) => ({ market, outcome: 0, m: { orders: () => [] } }));
    const up = await Promise.all(books.map((b) => rig.prepare(b)));
    assert.deepEqual(up, ['81', '82', '83', '84', '85', '86']);
    assert.equal(peak, 2, `${peak} logs were being replayed at once`);
    const st = rig.status(); assert.equal(st.boots.peak, 2); assert.equal(st.boots.concurrency, 2); assert.equal(st.boots.queuedPeak, 4); assert.equal(st.boots.running, 0); assert.equal(st.downShards, 0);
    await rig.stop();
  }
  // (b) L3_PREPARE_WAIT_MS: a boot that takes long answers "not ready" to the order, and goes on booting
  {
    const v = await venue('wait', 6); const log = v.open(); const real = log.range;
    log.range = async (t) => { if (t === TOPIC) await sleep(150); return real(t); };
    const rig = makeRig(v.dir, log, v.eng, { env: { L3_PREPARE_WAIT_MS: '20' } });
    const t0 = Date.now(); const first = await rig.prepare(v.eng.bookFor(0)); const ms = Date.now() - t0;
    assert.equal(first, null); assert.ok(ms < 120, `the order was held for ${ms} ms of a boot that takes 300`);
    assert.equal(rig.status().shards[SHARD].boot.booting, true);
    await rig.shard(SHARD).ready;
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD); assert.equal(rig.status().shards[SHARD].replay.attempts, 1, 'the order that gave up waiting must not have started a second boot');
    await rig.stop();
  }
  // (c) the wait doubles, a fault no retry cures waits the maximum, and the shard comes back WITHOUT an order
  {
    const v = await venue('rearm', 14); const log = v.open(); log.faults.push(lose(12));
    const rig = makeRig(v.dir, log, v.eng, { env: { L3_BOOT_REARM: '1', L3_LOG_RETRY_MS: '15', L3_BOOT_RETRY_MAX_MS: '5000' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), null);
    assert.equal(rig.status().shards[SHARD].boot.retryInMs, 15);
    await until(() => rig.status().shards[SHARD].boot.failures >= 3, 3000, 'the timer to re-arm the boot twice');   // no prepare() in between: nobody is trading on it
    assert.ok(rig.status().shards[SHARD].boot.retryInMs >= 60, `after three failures the wait is ${rig.status().shards[SHARD].boot.retryInMs} ms`);
    assert.equal(rig.status().bootFailures, rig.status().shards[SHARD].boot.failures);
    log.faults.length = 0;
    await until(() => rig.status().shards[SHARD].boot.live, 3000, 'the shard to come up by itself');
    assert.equal(rig.shard(SHARD).seq.index, 14); assert.equal(rig.status().shards[SHARD].boot.failures, 0);
    await rig.stop();
    // a chain with a link missing: the maximum at once, and an order arriving meanwhile does not re-read the log
    const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`); const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    fs.writeFileSync(file, [...lines.slice(0, 9), ...lines.slice(10)].join('\n') + '\n');
    const log2 = v.open(); const rig2 = makeRig(v.dir, log2, v.eng, { env: { L3_BOOT_RETRY_MAX_MS: '5000' } });
    assert.equal(await rig2.prepare(v.eng.bookFor(0)), null);
    const b = rig2.status().shards[SHARD];
    assert.equal(b.replay.code, 'L3_CHAIN'); assert.equal(b.replay.state, 'broken'); assert.equal(b.boot.retryInMs, 5000);
    const reads = log2.reads; await sleep(40);
    assert.equal(await rig2.prepare(v.eng.bookFor(0)), null); assert.equal(log2.reads, reads, 'an order re-armed a boot that cannot succeed'); assert.equal(rig2.status().shards[SHARD].replay.attempts, 1);
    await rig2.stop();
  }
});

test('a log that delivers a few records a read: the page size that worked is remembered, and one pass has a retry budget', async () => {
  const v = await venue('slow', 60);
  /// the broker under load: no read returns more than four records
  const four = (topic, from, n, rows) => (topic === TOPIC && rows.length > 4 ? rows.slice(0, 4) : undefined);
  {
    const log = v.open(); log.faults.push(four); const said = [];
    const rig = makeRig(v.dir, log, v.eng, { said, env: { L3_RECONCILE_PAGE: '16' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
    const sh = rig.status().shards[SHARD];
    // 16 → 8 → 4 once (two retries); then four at a time, and one failed probe of eight per four whole pages
    assert.ok(sh.replay.retries <= 6, `${sh.replay.retries} retries for 60 batches: every page paid for the full page again (it was two per four records — 30)`);
    assert.equal(sh.replay.batches, 60); sameBooks(v.eng, truthOf(await rowsOf(v.dir)), 'a slow log');
    await rig.stop();
  }
  {
    const log = v.open(); log.faults.push(four);
    const rig = makeRig(v.dir, log, v.eng, { env: { L3_RECONCILE_PAGE: '16', L3_REPLAY_RETRY_BUDGET: '3' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), null);
    const sh = rig.status().shards[SHARD];
    assert.match(sh.replay.error, /this pass has used its 3 retries \(L3_REPLAY_RETRY_BUDGET\)/); assert.equal(sh.replay.code, 'L3_REPLAY_BUDGET'); assert.equal(sh.sequencer.ready, false);
    await rig.stop();
  }
});

test('an exact read (readWindow) is judged by progress: a page that is still arriving is not thrown away, one that has stopped is', async () => {
  /// one record every `gap` ms
  const drip = (offsets, gap) => ({ subscribe: async (topic, from, handler) => { let stop = false; (async () => { for (const o of offsets) { await sleep(gap); if (stop) return; await handler({ offset: o, value: { i: o }, topic }); } })(); return { close: async () => { stop = true; } }; } });
  const t = 'orders.p', offs = [...Array(8).keys()];
  // 8 records at 15 ms apiece is 120 ms: three 40 ms windows, each of which brought something
  const rows = await readWindow({ subscribe: drip(offs, 15).subscribe, topic: t, lo: 0, hi: 8, timeoutMs: 40, exact: true });
  assert.deepEqual(rows.map((r) => r.offset), offs, 'a page that was arriving was cut at the first window');
  // the plain read is as it was: what it has at the first window
  const plain = await readWindow({ subscribe: drip(offs, 15).subscribe, topic: t, lo: 0, hi: 8, timeoutMs: 40 });
  assert.ok(plain.length > 0 && plain.length < 8, `the plain read returned ${plain.length} of 8`);
  // progress has a ceiling (maxMs), and a page that stops arriving is short one window later
  await assert.rejects(() => readWindow({ subscribe: drip(offs, 15).subscribe, topic: t, lo: 0, hi: 8, timeoutMs: 40, maxMs: 80, exact: true }), (e) => e.code === 'L3_SHORT_READ' && e.got > 0 && e.got < 8);
  const t0 = Date.now();
  await assert.rejects(() => readWindow({ subscribe: drip([0, 1], 5).subscribe, topic: t, lo: 0, hi: 8, timeoutMs: 40, exact: true }), (e) => e.code === 'L3_SHORT_READ' && e.got === 2);
  assert.ok(Date.now() - t0 < 200, 'a page that stopped arriving was waited for past the window after its last record');
});

// --------------------------------------------------------------------- 16 · locating an old checkpoint's batch
test('a trimmed, drifted log and a checkpoint from before 2026-11-29: one short read while its batch is located does not cost the boot', async () => {
  const v = await venue('locate'); const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`); const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  // batches 5..9 were appended twice (a restart that re-appended): every batch after them sits five past its index
  fs.writeFileSync(file, [...lines.slice(0, 10), ...lines.slice(5, 10), ...lines.slice(10)].join('\n') + '\n');
  const rows = await rowsOf(v.dir); assert.equal(rows[28].value.index, 23);
  // the checkpoint as the old code wrote it: its INDEX for an offset, the batch's prevRoot, no batchRoot, no opsAt
  const cpDir = path.join(v.dir, 'log', 'checkpoints'); const snap = checkpoint.read(cpDir, SHARD); assert.equal(snap.index, 23);
  const old = { ...snap, offset: 23, prevRoot: rows[28].value.prevRoot }; delete old.batchRoot; delete old.opsAt;
  checkpoint.remove(cpDir, SHARD); fs.mkdirSync(cpDir, { recursive: true }); fs.writeFileSync(checkpoint.fileOf(cpDir, SHARD), JSON.stringify(old));
  const truth = truthOf(lines.map((l) => ({ value: JSON.parse(l) }))); const eng = engineOf(lines.map((l) => ({ value: JSON.parse(l) })));
  const log = v.open(); log.low = 16; log.faults.push(lose(28, 1));          // the front is gone; one read that covers the batch comes back short, once
  const said = []; const rig = makeRig(v.dir, log, eng, { said, env: { L3_REPLAY_RETRIES: '5' } });
  assert.equal(await rig.prepare(eng.bookFor(0)), SHARD, `a single short read cost the boot with five retries configured: ${said.join(' | ')}`);
  const sh = rig.status().shards[SHARD];
  assert.equal(sh.replay.base, 'checkpoint'); assert.deepEqual(sh.replay.checkpoint, { index: 23, offset: 28 }); assert.ok(sh.replay.retries >= 1);
  assert.ok(said.some((l) => /locating the checkpoint's batch/.test(l)), said.join(' | '));
  sameBooks(eng, truth, 'from the old checkpoint');
  // and the file the venue serves is brought up to date: where the batch sits, and the root the NEXT batch names
  const now = checkpoint.read(cpDir, SHARD);
  assert.equal(now.offset, 28); assert.equal(now.batchRoot, rows[28].value.batchRoot); assert.equal(now.prevRoot, rows[28].value.batchRoot); assert.equal(rig.status().checkpoints.upgraded, 1);
  await rig.stop();
});

// ------------------------------------------------------------- 17 · retirement must not drop a log nobody read
test('a shard whose boot failed is not retirable: its log is the only record of the fault', async () => {
  const v = await venue('retire'); const log = v.open(); log.faults.push(lose(13));
  const rig = createSequencerRig({ env: { ...ENV, L3_RETIRE: '1' }, dir: path.join(v.dir, 'log'), log, account: OPERATOR, logger: () => { }, onFinal: () => { }, onFork: () => { },
    resumeFrom: async () => 0, retirableOf: async () => true, ...v.eng.hooks });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), null);
  const r = await rig.retire();
  assert.equal(r.retired, 0, 'the log of a shard that could not be replayed was dropped'); assert.equal(r.dropped, 0);
  assert.equal(r.byWhy['not booted (its log was not replayed)'], 1);
  assert.equal((await rowsOf(v.dir)).length, 27);
  await rig.stop();
});

// ------------------------------------------------------------------------------- 18 · a log retention emptied
test('a log retention emptied is an operator\'s state, not an endless retry: named in the status, and an order does not re-arm it', async () => {
  const v = await venue('emptied'); const log = v.open(); log.low = 27; const said = [];
  const rig = makeRig(v.dir, log, v.eng, { said, env: { L3_BOOT_RETRY_MAX_MS: '5000' } });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), null);
  const sh = rig.status().shards[SHARD];
  assert.equal(sh.replay.state, 'emptied'); assert.equal(sh.replay.code, 'L3_LOG_EMPTIED'); assert.match(sh.replay.error, /tail is gone/);
  assert.equal(sh.boot.retryInMs, 5000, 'it is retried as if it were a short read'); assert.ok(sh.boot.nextAttemptAt);
  assert.ok(said.some((l) => /needs an operator/.test(l)), said.join(' | '));
  await sleep(40);
  assert.equal(await rig.prepare(v.eng.bookFor(0)), null); assert.equal(rig.status().shards[SHARD].replay.attempts, 1, 'the next order re-armed the boot');
  await rig.stop();
});

// ------------------------------------------------------- 19 · which book the chain's last batches were sealed on
/// The incident as it left a log: 0..24, then a sequencer that was shown a log ending at offset 10 seals 11..16 again
/// (the fork). `again` true adds what happened NEXT on the old code — a restart that read the log whole: it replayed
/// EVERY record in offset order, both chains, the engine's matchers were swapped for that, and 17..27 were sealed on
/// books numbered that way. Returns the engine as it stood then (its books ARE the sequencer's state).
async function forked(tag, { again = true } = {}) {
  const v = await venue(tag, 25); const first = await rowsOf(v.dir);
  const base = createFileLog({ dir: path.join(v.dir, 'log') });
  const stale = { ...base, range: async (t) => ({ low: 0, high: Math.min(11, (await base.range(t)).high) }), read: (t, f, l, o) => base.read(t, f, Math.min(l, Math.max(0, 11 - f)), o) };
  const drive = async (seq, state, n) => { for (let i = 0; i < n; i++) { for (let k = 0; k < 2; k++) { const step = v.eng.next((outcome) => (state.books.get(`${MARKET}:${outcome}`)?.orders() || [])); seq.submit(step.cancel ? { t: 'cancel', hash: step.cancel.hash, market: MARKET, outcome: step.outcome, user: step.cancel.user, by: 'user', at: 1 } : v.eng.opOf(step.rec)); } await seq.flush(); } };
  let state = truthOf(first.slice(0, 11));
  let seq = createSequencer({ shard: SHARD, log: stale, account: OPERATOR, state, batchMs: 60000, batchMax: 500, epochBatches: 4, logger: () => { } });
  assert.equal((await seq.resume()).index, 11); await drive(seq, state, 6); await seq.stop();
  if (again) {
    state = truthOf(await rowsOf(v.dir));                           // every record, in offset order: what the old replay built
    seq = createSequencer({ shard: SHARD, log: base, account: OPERATOR, state, batchMs: 60000, batchMax: 500, epochBatches: 4, logger: () => { } });
    assert.equal((await seq.resume()).index, 17); await drive(seq, state, 11); await seq.stop();
  }
  await base.close();
  const rows = await rowsOf(v.dir);
  assert.deepEqual(rows.map((r) => r.value.index), [...Array(25).keys(), 11, 12, 13, 14, 15, 16, ...(again ? [17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27] : [])]);
  checkpoint.remove(path.join(v.dir, 'log', 'checkpoints'), SHARD);  // session one's, written on the chain that was abandoned
  for (const [key, m] of state.books) v.eng.books.get(key).m = m;
  return { ...v, rows, canon: [...rows.slice(0, 11), ...rows.slice(25)] };
}
/// what a miner that agrees with the engine holds, fed the batches the engine seals from here on: the indexes of
/// the epoch-boundary batches whose bookHash it does NOT reproduce
function dissentsOf(miner, added) { const out = []; for (const { value } of added) { for (const op of value.ops) miner.apply(op); if (value.bookHash !== ZERO32 && miner.bookHash() !== value.bookHash) out.push(value.index); } return out; }

test('a forked log the OLD code restarted on: the replay stands on the book the chain\'s last batches commit to, not on the canonical chain alone', async () => {
  const v = await forked('incident'); const all = truthOf(v.rows), canonOnly = truthOf(v.canon);
  assert.equal(v.rows.at(-1).value.bookHash, all.bookHash(), 'the fixture: batch 27 commits to the every-record book');
  assert.notEqual(canonOnly.bookHash(), all.bookHash(), 'the fixture: the canonical chain alone is another book');
  const said = []; const rig = makeRig(v.dir, v.open(), v.eng, { said });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
  let sh = rig.status().shards[SHARD];
  assert.equal(sh.replay.abandoned, 14); assert.equal(sh.replay.branched, true);
  assert.equal(sh.replay.base, 'log-all', `the replay stood on a book batch 27 does not commit to: ${JSON.stringify(sh.replay.commitments)}`);
  assert.equal(sh.replay.exact, true); assert.equal(sh.replay.commitments.lastOk, true); assert.equal(sh.replay.commitments.lastIndex, 27); assert.equal(sh.replay.seqDrift, 0);
  assert.ok(said.some((l) => /EVERY record in offset order does/.test(l)), said.join(' | '));
  assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.unreconciled + sh.reconcile.kept, 0, JSON.stringify(sh.reconcile));
  sameBooks(v.eng, all, 'after the boot');                          // the counters did not go back
  assert.equal(rig.shard(SHARD).seq.index, 28);
  // a miner that agreed with the engine before this boot still does: 28..31, 31 closes an epoch
  const miner = truthOf(v.rows);
  for (let i = 0; i < 4; i++) assert.ok(await sealOne(rig, v.eng));
  let after = await rowsOf(v.dir);
  assert.deepEqual(dissentsOf(miner, after.slice(v.rows.length)), [], 'a miner in agreement before the restart dissents after it');
  assert.equal(after.at(-1).value.index, 31); assert.notEqual(after.at(-1).value.bookHash, ZERO32);
  const snap = rig.checkpointOf(SHARD); assert.equal(snap.index, 31); assert.equal(snap.offset, after.length - 1);
  await rig.stop();

  // the next restart: a log with two chains is replayed from the rig's own checkpoint (as a trimmed one is) — the one
  // state KNOWN to be the book a batch of this chain was sealed on
  const said2 = []; const rig2 = makeRig(v.dir, v.open(), v.eng, { said: said2 });
  assert.equal(await rig2.prepare(v.eng.bookFor(0)), SHARD, said2.join(' | '));
  sh = rig2.status().shards[SHARD];
  assert.equal(sh.replay.base, 'checkpoint'); assert.deepEqual(sh.replay.checkpoint, { index: 31, offset: after.length - 1 }); assert.equal(sh.replay.abandoned, 14);
  for (let i = 0; i < 4; i++) assert.ok(await sealOne(rig2, v.eng));
  const later = await rowsOf(v.dir);
  assert.deepEqual(dissentsOf(miner, later.slice(after.length)), []); assert.equal(later.at(-1).value.index, 35);
  await rig2.stop();
});

test('a forked log on which NO replay reproduces the last commitment: the tail is taken, the engine\'s matchers are kept; and without a fork the commitments are counted, not obeyed', async () => {
  // (a) the fork alone (no old-code restart since): the canonical chain reproduces its own commitments and is the book
  {
    const v = await forked('fork-only', { again: false });
    const rig = makeRig(v.dir, v.open(), v.eng);
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'log'); assert.equal(sh.replay.commitments.mismatched, 0); assert.equal(sh.replay.commitments.lastIndex, 15);
    sameBooks(v.eng, truthOf(v.canon), 'the canonical chain'); await rig.stop();
  }
  // (b) batch 27's commitment is to a book neither replay holds
  {
    const v = await forked('unverified'); const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`); const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    const b = JSON.parse(lines.at(-1)); assert.equal(b.index, 27); b.bookHash = '0x' + 'ab'.repeat(32);
    fs.writeFileSync(file, [...lines.slice(0, -1), JSON.stringify(b)].join('\n') + '\n');
    const before = new Map([...v.eng.books].map(([k, bk]) => [k, bk.m])); const said = [];
    const rig = makeRig(v.dir, v.open(), v.eng, { said });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD, said.join(' | '));
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'unverified'); assert.equal(sh.replay.exact, false); assert.equal(sh.reconcile.inexact, 'unverified');
    assert.equal(sh.reconcile.cancelled + sh.reconcile.resequenced + sh.reconcile.rebuilt, 0);
    for (const [k, bk] of v.eng.books) assert.equal(bk.m, before.get(k), `book ${k}'s matcher was replaced by a replay that reproduces nothing`);
    assert.ok(said.some((l) => /NO REPLAY OF THIS LOG REPRODUCES/.test(l)), said.join(' | '));
    assert.equal(rig.shard(SHARD).seq.index, 28, 'the chain still continues from its tail'); assert.equal((await rowsOf(v.dir)).length, 42, 'the boot appended to the log');
    await rig.stop();
  }
  // (c) no fork: a commitment the log's replay does not reproduce (22300: 403 of them, from a boot that swapped in a
  //     book with a hole) is REPORTED — the log's replay is what the miners hold, so it is still what the engine takes
  {
    const v = await venue('counted'); const file = path.join(v.dir, 'log', `${TOPIC}.jsonl`); const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    const b = JSON.parse(lines[11]); b.bookHash = '0x' + 'cd'.repeat(32); lines[11] = JSON.stringify(b); fs.writeFileSync(file, lines.join('\n') + '\n');
    const rows = await rowsOf(v.dir); const said = [];
    const rig = makeRig(v.dir, v.open(), v.eng, { said });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'log'); assert.equal(sh.replay.exact, true);
    assert.deepEqual({ ...sh.replay.commitments }, { comparable: true, fromOffset: 0, checked: 6, mismatched: 1, first: 11, last: 11, lastIndex: 23, lastOk: true });
    assert.ok(said.some((l) => /1 of 6 epoch commitment\(s\) in the log are NOT the book this replay holds/.test(l)), said.join(' | '));
    assert.equal(sh.reconcile.rebuilt, 2); sameBooks(v.eng, truthOf(rows), 'the log\'s replay');
    await rig.stop();
    // a bookHash is not free, so only the log's last records are checked (L3_REPLAY_COMMIT_WINDOW): here the last 8,
    // which hold the commitments of batches 19 and 23
    const rig2 = makeRig(v.dir, v.open(), v.eng, { env: { L3_REPLAY_COMMIT_WINDOW: '8' } });
    assert.equal(await rig2.prepare(v.eng.bookFor(0)), SHARD);
    assert.deepEqual({ ...rig2.status().shards[SHARD].replay.commitments }, { comparable: true, fromOffset: 19, checked: 2, mismatched: 0, first: null, last: null, lastIndex: 23, lastOk: true });
    await rig2.stop();
  }
  // (d) on a forked log the commitment that DECIDES is checked wherever it sits: here the chain's last one (batch 27)
  //     is three records before the tail and the window is one record
  {
    const v = await forked('window'); const all = truthOf(v.rows);
    let rig = makeRig(v.dir, v.open(), v.eng); assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    for (let i = 0; i < 2; i++) assert.ok(await sealOne(rig, v.eng));   // 28, 29: no epoch boundary, so no checkpoint either
    await rig.stop();
    const rows = await rowsOf(v.dir); for (const { value } of rows.slice(v.rows.length)) for (const op of value.ops) all.apply(op);
    rig = makeRig(v.dir, v.open(), v.eng, { env: { L3_REPLAY_COMMIT_WINDOW: '1' } });
    assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
    const sh = rig.status().shards[SHARD];
    assert.equal(sh.replay.base, 'log-all'); assert.equal(sh.replay.commitments.lastIndex, 27); assert.equal(sh.replay.commitments.checked, 1); assert.equal(sh.replay.commitments.fromOffset, 41);
    sameBooks(v.eng, all, 'window 1'); await rig.stop();
  }
});

test('a checkpoint that is not the book of its batch is withheld from miners until the next one is written', async () => {
  const v = await venue('withheld'); const cpDir = path.join(v.dir, 'log', 'checkpoints'); const file = checkpoint.fileOf(cpDir, SHARD);
  // taken after its batch closed, as the rig takes it when ops keep arriving: the resting set (and the bookHash) is
  // the batch's, a book's sequence counter has moved on. It restores without complaint — the counter is in no hash
  const snap = JSON.parse(fs.readFileSync(file, 'utf8')); const key = Object.keys(snap.counters)[0];
  snap.counters[key] += 1; delete snap.opsAt;
  fs.writeFileSync(file, JSON.stringify(snap)); try { fs.unlinkSync(file + '.bak'); } catch { }
  { const st = createShardState({}); checkpoint.restore(st, checkpoint.read(cpDir, SHARD), { commitMode: st.commit.mode }); }   // does not throw
  const said = []; const rig = makeRig(v.dir, v.open(), v.eng, { said });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
  assert.equal(rig.checkpointOf(SHARD), null, 'the venue serves a checkpoint its own replay does not reproduce');
  assert.equal(rig.status().shards[SHARD].boot.checkpointWithheld, true); assert.equal(rig.status().checkpoints.withheld, 1);
  assert.ok(said.some((l) => /is NOT the book the replay holds at that batch/.test(l)), said.join(' | '));
  assert.ok(await sealOne(rig, v.eng));                             // batch 27 closes an epoch: a fresh checkpoint
  const fresh = rig.checkpointOf(SHARD); assert.equal(fresh.index, 27); assert.equal(rig.status().shards[SHARD].boot.checkpointWithheld, false);
  await rig.stop();
});

// ------------------------------------------------------------------------- 20 · the checkpoint a miner is handed
test('the venue\'s checkpoint on a log with two chains: a miner\'s check finds the batch it was written at, not the abandoned one of that index', async () => {
  const v = await forked('cpbranch', { again: false });
  const rig = makeRig(v.dir, v.open(), v.eng);
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
  for (let i = 0; i < 3; i++) assert.ok(await sealOne(rig, v.eng));  // 17, 18, 19 — 19 closes an epoch
  const snap = rig.checkpointOf(SHARD); const rows = await rowsOf(v.dir);
  assert.equal(snap.index, 19); assert.equal(snap.offset, 33); assert.equal(rows[19].value.index, 19); assert.notEqual(rows[19].value.batchRoot, snap.batchRoot);
  await rig.stop();
  const log = createFileLog({ dir: path.join(v.dir, 'log') }); const votesTopic = (s) => `votes.${s}`;
  const opts = { threshold: 2, ordersTopic, votesTopic, bootstrap: true, sequencers: [OPERATOR.address] };
  let r = await checkpoint.verifyAgainstLog(log, SHARD, snap, opts);
  assert.equal(r.ok, true, `a miner refuses the engine's correct checkpoint: ${r.why}`); assert.equal(r.offset, 33); assert.equal(r.batchRoot, snap.batchRoot);
  // the writer's offset is a hint, not the proof: wrong (the index, as files before 2026-11-29 have it), the batch is
  // still found by its root — near the tail, past the abandoned batch 19 that sits at offset 19
  r = await checkpoint.verifyAgainstLog(log, SHARD, { ...snap, offset: 19 }, opts);
  assert.equal(r.ok, true, r.why); assert.equal(r.offset, 33);
  assert.deepEqual(await checkpoint.locateBatch(log, TOPIC, 19, { root: snap.batchRoot }).then((f) => f.offset), 33);
  assert.equal((await checkpoint.locateBatch(log, TOPIC, 19)).offset, 19, 'without a root the index alone decides, as before');
  // a checkpoint for a batch the log does not hold is still refused
  r = await checkpoint.verifyAgainstLog(log, SHARD, { ...snap, batchRoot: '0x' + '77'.repeat(32) }, opts);
  assert.equal(r.ok, false); assert.match(r.why, /the log has no batch 19 with root 0x7777777777…/);
  await log.close();
});

test('a miner that starts from the venue\'s checkpoint votes ok on the NEXT batch: the file names the root that batch has to follow', async () => {
  const v = await venue('venuecp', 8);                              // 0..7; 7 closes an epoch and the rig wrote its checkpoint
  const rig = makeRig(v.dir, v.open(), v.eng, { env: { L3_THRESHOLD: '2' } });
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
  const snap = rig.checkpointOf(SHARD); let rows = await rowsOf(v.dir);
  assert.equal(snap.index, 7); assert.equal(snap.prevRoot, rows[7].value.batchRoot, 'the checkpoint names batch 6\'s root as the one batch 8 has to follow');
  // three miners that hold nothing but that file (the venue's has no `dissents` field: miner.js treats it as one to
  // check, and with no venue to ask falls back to it — the same restore a fetched checkpoint goes through)
  const { createMiner } = await import('./miner.js');
  const verifier = { workers: 0, verifyOrders: async (items) => items.map((it) => ({ hash: orderHash(DOMAIN, it.order), signer: String(it.order.user).toLowerCase() })), close: async () => { } };
  const votes = [[], [], []], miners = [];
  for (let i = 0; i < 3; i++) {
    const mdir = path.join(v.dir, 'm' + i); fs.mkdirSync(mdir, { recursive: true }); fs.writeFileSync(checkpoint.fileOf(mdir, SHARD), JSON.stringify(snap));
    const m = createMiner({ shard: SHARD, log: createFileLog({ dir: path.join(v.dir, 'log') }), account: privateKeyToAccount(generatePrivateKey()), domain: DOMAIN, dir: mdir, verifier,
      sequencers: [OPERATOR.address], threshold: 2, watchVotes: true, env: { CHAIN_ID: '46630', L3_CHECKPOINT_BATCHES: '200' }, logger: () => { }, onVote: (x) => votes[i].push(x) });
    await m.start(); assert.equal(m.index, 7); miners.push(m);
  }
  for (let i = 0; i < 4; i++) assert.ok(await sealOne(rig, v.eng)); // 8..11
  await until(() => votes.every((vs) => vs.length >= 4), 10000, 'the miners\' votes');
  for (const vs of votes) assert.deepEqual(vs.map((x) => [x.index, x.ok, x.why || null]), [[8, true, null], [9, true, null], [10, true, null], [11, true, null]], 'a miner holding the right book dissents on the first batch after the checkpoint');
  await until(() => rig.shard(SHARD).quorum.finalIndex === 11, 5000, 'finality');
  for (const m of miners) await m.stop();
  await rig.stop();
});

// ------------------------------------------------------------------- 21 · what announcing a history costs
test('announcing a shard\'s history to the quorum is linear: nothing attested means every boot announces every batch', async () => {
  const { createQuorum } = await import('./quorum.js'); const { batchRootOf } = await import('./merkle.js');
  const chainOfN = (n) => { const out = []; let prev = ZERO32; for (let i = 0; i < n; i++) { const b = { shard: SHARD, epoch: 0, index: i, seqFrom: i, seqTo: i, prevRoot: prev, ordersRoot: ZERO32, fillsRoot: ZERO32, bookHash: ZERO32, sig: '0x' }; b.batchRoot = batchRootOf(b); prev = b.batchRoot; out.push(b); } return out; };
  // 6,000 unfinalised batches: it was a copy and a sort of every key on every announce — 2.6 s here, 31 s at 20,000
  // (under hold(), as the rig's boot announces them: outside a replay the tracker keeps only the newest L3_QUORUM_PENDING of what is pending — quorum.js bound())
  { const q = createQuorum({ threshold: 2 }); q.start(0); q.hold(true); const bs = chainOfN(6000); const t0 = Date.now(); for (const b of bs) q.announce(b);
    const ms = Date.now() - t0; assert.ok(ms < 1500, `6,000 announces took ${ms} ms`); assert.equal(q.status().tracked, 6000); assert.equal(q.status().forks, 0); assert.equal(q.head, 5999); }
  // and what the scan was FOR still happens: finalised history is dropped down to `keep`, never anything else
  const final = []; const q = createQuorum({ threshold: 2, keep: 16, verify: async (v) => v.miner, onFinal: (f) => final.push(f.index) }); q.start(0);
  const bs = chainOfN(60); for (const b of bs.slice(0, 40)) q.announce(b);
  assert.equal(q.status().tracked, 40, 'an unfinalised batch was dropped to make room');
  const vote = (m, b) => q.vote({ shard: SHARD, epoch: 0, index: b.index, batchRoot: b.batchRoot, ok: true, miner: m, sig: '0x' });
  for (const b of bs.slice(0, 30)) { await vote('0xa', b); await vote('0xb', b); }
  assert.deepEqual(final, [...Array(30).keys()]); assert.equal(q.finalIndex, 29);
  q.announce(bs[40]);
  assert.equal(q.status().tracked, 16, 'finalised history was not pruned once finality moved'); assert.equal(q.at(5), null); assert.ok(q.at(30) && q.at(40));
  for (const b of bs.slice(41, 50)) q.announce(b);                 // the five finalised slots still held go first, then nothing is left to drop
  assert.equal(q.status().tracked, 20); assert.equal(q.at(29), null); assert.ok(q.at(30) && q.at(49));
  q.announce(bs[3]);                                               // a batch below the floor, announced again: dropped at once, as it always was
  assert.equal(q.at(3), null, 'a re-announced finalised batch stayed'); assert.equal(q.status().tracked, 20);
  q.announce(bs[50]); assert.equal(q.status().tracked, 21);
  for (const b of bs.slice(30, 51)) { await vote('0xa', b); await vote('0xb', b); }
  assert.equal(q.finalIndex, 50); q.announce(bs[51]); assert.equal(q.status().tracked, 16); assert.equal(final.length, 51);
});

// ------------------------------------------------------------- 22 · the checkpoint is taken with the commitment
test('the rig\'s checkpoint is the books as they were when the commitment was taken, not when the append answered: its counters are exact on a busy shard', async () => {
  // Until 2026-11-29 the file was a picture of the engine's books taken in onSealed, after the append had answered
  // (260–300 ms with the broker in another region). Orders kept arriving in that window: one that rested made the file
  // fail its own check; an add and its cancel left the resting set alone and moved a book's sequence COUNTER — a
  // file that passes every check a miner can make and restores a book whose next order takes the wrong number.
  const v = await venue('capture', 8);                              // 0..7; 11 is the next boundary
  const base = v.open(); let gate = null;
  const slow = { ...base, kind: 'slow',
    append: async (t, x) => { if (gate && t === TOPIC) await gate; return base.append(t, x); },
    appendMany: async (t, xs) => { if (gate && t === TOPIC) await gate; return base.appendMany(t, xs); } };
  const rig = makeRig(v.dir, slow, v.eng);
  assert.equal(await rig.prepare(v.eng.bookFor(0)), SHARD);
  for (let i = 0; i < 3; i++) assert.ok(await sealOne(rig, v.eng));  // 8, 9, 10
  // batch 11 closes the epoch while its append hangs, and the engine goes on taking orders meanwhile
  let release; gate = new Promise((r) => { release = r; });
  const b0 = v.eng.bookFor(0), b1 = v.eng.bookFor(1);
  const rec = v.eng.order(0, true, 20, { postOnly: true }); const o = rec.o;
  assert.ok(rig.record(b0, rec, [], b0.m.add({ hash: rec.hash, user: o.user.toLowerCase(), buy: o.buy, price: o.price, size: o.size, postOnly: true, ts: rec.at })));
  const sealing = rig.flush();
  await until(() => rig.shard(SHARD).seq.index === 12, 5000, 'batch 11 to be sealed (its append is held)');
  // in the window: one order that rests (on the other book), and one that is added and cancelled (the counter moves, the resting set does not)
  for (const [b, cents, cancel] of [[b1, 21, false], [b0, 22, true]]) {
    const r2 = v.eng.order(b.outcome, true, cents, { postOnly: true });
    assert.ok(rig.record(b, r2, [], b.m.add({ hash: r2.hash, user: r2.o.user.toLowerCase(), buy: true, price: r2.o.price, size: r2.o.size, postOnly: true, ts: r2.at })));
    if (cancel) assert.ok(rig.recordCancel(b, v.eng.recs.get(r2.hash), 'user', b.m.cancel(r2.hash)));
  }
  await sleep(20); release(); gate = null; await sealing;
  const snap = rig.checkpointOf(SHARD);
  assert.ok(snap, `no checkpoint served: ${JSON.stringify(rig.status().checkpoints)}`);
  assert.equal(snap.index, 11);
  const rows = (await rowsOf(v.dir)).filter((r) => r.value.index <= 11);
  assert.equal(rows.at(-1).value.index, 11);
  assert.equal(Number(snap.seq), Number(rows.at(-1).value.seqTo), 'the op count the file describes is not its batch\'s');
  assert.equal(Number(snap.opsAt), Number(snap.seq));
  // the file restores, and is exactly the book a from-scratch replay of the log up to batch 11 holds
  const st = createShardState({}); checkpoint.restore(st, snap, { commitMode: st.commit.mode });
  const truth = truthOf(rows);
  for (const [key, t] of truth.books) {
    const got = st.books.get(key); assert.ok(got, `the file has no book ${key}`);
    assert.deepEqual(got.orders(), t.orders(), `book ${key}: the file holds other resting orders`);
    assert.equal(got.seq, t.seq, `book ${key}: the file's counter is ${got.seq}, the log's is ${t.seq}`);
  }
  assert.equal(rig.status().checkpoints.uncaptured, 0);
  await rig.flush(); await rig.stop();
});
