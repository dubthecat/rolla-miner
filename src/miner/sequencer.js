// engine/l3/miner/sequencer.js — the shard sequencer, and the rig that wires it into the engine.
//
// The sequencer's only privilege is ORDER (docs/L3-MINERS.md §1). It admits signed orders — the engine already
// checks the signature, the session grant, the desk balance, the nonce floor and the deadline in
// engine/l3/book.js — decides the sequence, applies them to its book, and every `batchMs` (or `batchMax` orders)
// seals a batch: the ops in order, the Merkle root of the ops, the Merkle root of the fills they produced, the
// book commitment at epoch boundaries, the previous batch's root, and its own signature. Then it appends that
// to `orders.<shard>` and the miners take over.
//
// What it cannot do, and this is the whole design: change a fill after sealing (batchRoot is signed and
// chained), hide an order (its absence changes ordersRoot, and the trader holds a receipt), reorder silently
// (the ops are in the batch, in order, signed), or settle a batch no quorum accepted (the rig stages the fills
// until quorum.js finalizes the batch).
//
// The batch carries the ops and the roots but NEVER the fills, so a miner cannot vote without matching.
//
// Two shapes, one implementation:
//   submit(op)        — the sequencer applies the op to its own book and records it (a standalone sequencer,
//                       and what the tests drive).
//   record(op, fills) — the caller already matched (engine/l3/book.js has to: it answers the HTTP request with
//                       the fills) and hands over the op and the fills it produced. Returns the batch slot the
//                       fills belong to, which is what the engine stages them under until finality.
import path from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { fillsRootOf, ordersRootOf, batchRootOf, epochDigestOf, ZERO32 } from './merkle.js';
import { signDigest, bindSigner } from './sign.js';
import { createShardState } from './miner.js';
import { createCommitState } from './commit-state.js';
import { createQuorum } from './quorum.js';
import * as checkpoint from './checkpoint.js';
import { createLog, ordersTopic, votesTopic, rangeOf, readExact, shortRead, encodeRecord } from './log.js';
import { rewardsFromEnv } from './rewards.js';
import { serializeL3Order, BOOK_DOMAIN } from '../desk.js';
import { readState, writeState } from '../state-file.js';
import { shardName, parseShard, genesisRootOf, sealDigestOf, isSealOf, GEN_CAP, RULES_CAP, LAYOUT_CAP, rulesOf, thresholdFor, RULES_MAX, isLayoutSuccessor } from './generation.js';
import { recoverDigestSigner } from './verify.js';
import { voteDigestOf } from './merkle.js';
import { coreRoots } from './native-core.js';

const lower = (a) => String(a || '').toLowerCase();

/**
 * createSequencer({ shard, log, account, ... })
 *   shard         the shard id (the market id as a string, by default)
 *   log           a Log (log.js) — the replicated log, NOT a printer (`logger` is the printer)
 *   account       a viem account — the operator key. Only its address is ever printed.
 *   state         what the batch commits to: anything with `seq` (the shard's op counter) and `bookHash()`.
 *                 createShardState() from miner.js is the standalone case — the same state machine every miner
 *                 runs — and the rig passes an adapter over the engine's OWN books instead, because the engine
 *                 matched the orders and its book is what the commitment has to describe. `apply()` is needed
 *                 only if submit() is used.
 *   batchMs       seal interval, 50–100 ms in production (L3-SIDECHAIN.md §3)
 *   batchMax      seal early at this many ops
 *   sealMode      'timer' (default): a batch closes batchMs after its first op, as it always has.
 *                 'adaptive' (L3_SEAL=adaptive): group commit — see arm(). An op on an idle shard is sealed at the end
 *                 of the event-loop turn it arrived in; while an append is in flight the ops that arrive gather into
 *                 the next batch, which is sealed when the append is acknowledged or after lingerMs, whichever is
 *                 first. batchMax caps a batch in both modes.
 *   lingerMs      adaptive only: the longest an op waits for an append in flight before it is sealed anyway
 *                 (L3_SEAL_LINGER_MS, default 5)
 *   epochBatches  batches per epoch; the last batch of an epoch carries the book commitment (§6.6)
 *   sealEmpty     seal a batch with no ops (a liveness heartbeat). Off by default: the log stays meaningful.
 *   onSealed      (batch, fills) => void, after the batch is in the log
 *   rewardsRoot   () => { root, epoch } — the µROLLA rewards root of the last epoch whose batches are all
 *                 final (rewards.js). Carried in the epoch-boundary batch and attested with it; deliberately
 *                 NOT part of batchRoot, because rewards depend on votes that arrive after the batch is sealed
 *                 (docs/L3-MINERS.md §6a).
 *   onEpoch       (epochDigest, batch) => void, at an epoch boundary — what a validator attests
 *   native        the in-process native core (native-core.js, docs/L3-NATIVE-BOOK.md §12): ordersRoot, fillsRoot and
 *                 batchRoot computed by the addon, and — for a state this sequencer makes itself — the C++ book. The
 *                 same words as merkle.js by construction; anything the addon declines is merkle.js's. Default
 *                 L3_NATIVE_SEQ=1; without the addon, one log line and the JavaScript path.
 */
export function createSequencer({
  shard, log, account, state = null, batchMs = 60, batchMax = 500, epochBatches = 20, sealMode = 'timer', lingerMs = 5,
  sealEmpty = false, onSealed = null, onEpoch = null, rewardsRoot = null, logger: logFn = console.log, newBook = null,
  appendBytes = 6 << 20,   // one append request carries as many sealed batches as fit under this (the broker's limit is 8 MiB on rolla-l3-broker)
  tailRetries = 2, tailRetryMs = 500,   // resume()'s exact read of the log's tail: how often it is tried again before the resume fails
  native = null, nativeBook = null,
} = {}) {
  if (!shard) throw new Error('a sequencer needs a shard');
  if (!log) throw new Error('a sequencer needs a log');
  if (!account?.address) throw new Error('a sequencer needs an account');
  const { adaptive, lingerMs: linger } = sealConfig(sealMode, lingerMs);
  const NATIVE = native == null ? process.env.L3_NATIVE_SEQ === '1' : !!native;
  const NR = NATIVE ? coreRoots({ logger: logFn, what: 'L3_NATIVE_SEQ' }) : null;
  // the C++ book too, unless L3_NATIVE_BOOK=0 (or nativeBook: false): from JavaScript it is not faster per op than
  // matcher.js (docs/L3-NATIVE-BOOK.md §12.3) — the roots are where native pays — so the book is a choice of its own
  const NATIVE_BOOK = NATIVE && (nativeBook == null ? process.env.L3_NATIVE_BOOK !== '0' : !!nativeBook);
  const st = state || createShardState({ newBook, logger: logFn, native: NATIVE_BOOK });
  const ownState = !state;    // a state the sequencer made is the sequencer's to close (its books, its commit tree)
  if (typeof st.bookHash !== 'function') throw new Error('a sequencer state needs bookHash()');
  const topic = ordersTopic(shard);
  const m = { batches: 0, ops: 0, fills: 0, sealed: 0, failed: 0, retried: 0, indexRefused: 0, tailMoved: 0, sealMs: 0, rootMs: 0, lastSealAt: 0 };
  let index = 0, epoch = 0, prevRoot = ZERO32, seqFrom = 1;
  let lastIndex = -1;   // the highest index this process has sealed or resumed from: seal() never emits one at or below it
  let open = { ops: [], fills: [] };
  const queued = [];   // full batches (batchMax ops) waiting for their seal, in order — a seal in flight must not let the next batch grow past batchMax
  let timer = null, chain = Promise.resolve(), stopped = false, ready = false;
  let soon = null, sealing = 0;   // adaptive: the end-of-turn seal that is scheduled; seals between taking a batch and queueing its append
  const retry = [];
  const pending = [];   // sealed, signed batches waiting for the log, in order — the seal never waits for the append (see pump)
  let pumping = null;

  const slotOf = (i) => `${shard}#${i}`;
  /// where an op recorded right now will land. Known before the batch is sealed, which is what lets the engine
  /// stage a fill under its batch the moment it happens.
  const slot = () => slotOf(index + queued.length);

  /// is a batch on its way to the log: being signed, waiting for the pipeline, in a request, or refused and waiting
  const inFlight = () => sealing > 0 || pumping !== null || pending.length > 0 || retry.length > 0;
  /// The open batch has ops: decide when it is sealed.
  ///
  /// timer — batchMs after its first op. On a quiet shard that is the whole latency of an order: 60 ms of waiting
  /// for company that is not coming (the live venue seals 1–2 ops a batch).
  ///
  /// adaptive — group commit, the way a database log does it. WHEN a batch closes is not a consensus input: a miner
  /// replays whatever batch it is handed, the roots chain by index, and the snapshot rules above (closeOpen, seal)
  /// take seqTo and the book commitment at the moment a batch is TAKEN, whatever made that moment come. So:
  ///   · nothing in flight → seal at the end of this turn of the event loop (setImmediate, not now: a cancel-all
  ///     loop or several requests read in one poll land in ONE batch rather than one each);
  ///   · an append in flight → wait for it. Its acknowledgement seals what gathered meanwhile (pumpLoop), so under
  ///     load the batch size follows the log's round trip by itself — and lingerMs caps the wait when the round
  ///     trip is long (260–300 ms from outside the broker's region), at the price of smaller batches;
  ///   · the log is REFUSING batches → back to batchMs. A linger-paced seal against a log that is down would make a
  ///     batch every 5 ms for the length of the outage, each retried on its own when it ends.
  /// The cost is batches, and it is real: one vote per miner, one L3Final and one attest per batch, and the µROLLA
  /// base credit is per batch — which is why this is opt-in.
  function arm() {
    if (stopped) return;
    if (adaptive) {
      if (!inFlight()) {
        if (soon) return;
        soon = setImmediate(() => { soon = null; if (inFlight()) arm(); else sealSoon(); });
        soon.unref?.();
        return;
      }
      if (timer) return;
      timer = setTimeout(() => { timer = null; sealSoon(); }, retry.length ? batchMs : linger);
      timer.unref?.();
      return;
    }
    if (timer) return;
    timer = setTimeout(() => { timer = null; sealSoon(); }, batchMs);
    timer.unref?.();
  }
  const sealSoon = () => { chain = chain.then(() => seal()).catch((e) => { m.failed++; logFn(`[l3seq] seal failed: ${e.message}`); }); return chain; };

  /// a full batch closes NOW: its seq range and, at an epoch end, its book commitment are taken from the state as it
  /// is at this moment — later ops keep being applied to the state while this batch waits for its seal, and a hash
  /// taken at seal time would describe a book the batch's own ops never produced (the miners dissented on exactly
  /// the epoch-boundary batches when a remote log made batches queue up)
  function closeOpen() {
    const idx = index + queued.length;
    open.seqTo = st.seq;
    if (epochBatches > 0 && (idx + 1) % epochBatches === 0) open.bookHash = st.bookHash();
    queued.push(open); open = { ops: [], fills: [] };
  }
  /// record an op the caller has already applied to the shard's book
  function record(op, fills = []) {
    if (stopped) return null;
    open.ops.push(op);
    if (fills.length) open.fills.push(...fills);
    m.ops++; m.fills += fills.length;
    const here = slot();
    if (open.ops.length >= batchMax) { closeOpen(); sealSoon(); } else arm();
    return here;
  }
  /// apply an op to the sequencer's own book and record it
  function submit(op) {
    if (typeof st.apply !== 'function') throw new Error('this sequencer records only (no state to apply to)');
    const r = st.apply(op);
    const where = record(op, r.fills || []);
    return { ...r, slot: where, index };
  }

  /// seal the open batch. Everything up to the signature is synchronous, so an op that arrives mid-seal lands in
  /// the NEXT batch and nothing is ever counted twice or dropped.
  async function seal() {
    if (stopped) return null;
    if (!queued.length && !open.ops.length && !sealEmpty && !open.genesis) return null;
    // An index is handed out ONCE. On 2026-11-28 shard 22863's sequencer was resumed from a batch that was not the
    // log's tail and sealed 1001 again, with 1001..2528 already in the log: two chains in one topic, and since
    // RollaBookL3.attest wants index == nextIndex and prevRoot == lastRoot, a shard that can never settle again.
    // Whatever puts `index` back — a resume from a stale tail, a bug — the batch is refused HERE, before anything
    // is taken from the queue and before anything can reach the log: the ops stay queued, nothing is appended.
    if (index <= lastIndex) { m.indexRefused++; throw new Error(`refusing to seal ${shard}#${index}: this sequencer already sealed or resumed from index ${lastIndex} — an index is never used twice`); }
    const t0 = process.hrtime.bigint();
    const take = queued.length ? queued.shift() : open;   // oldest full batch first; the open one only when nothing is queued
    if (take === open) {
      open = { ops: [], fills: [] }; take.seqTo = st.seq;
      // adaptive: whatever was going to seal the open batch has nothing left to seal — a linger timer left armed
      // would cut the NEXT batch short by however much of it had already run
      if (adaptive) { if (timer) { clearTimeout(timer); timer = null; } if (soon) { clearImmediate(soon); soon = null; } }
    }
    const ops = take.ops, fills = take.fills;
    const atEpochEnd = epochBatches > 0 && (index + 1) % epochBatches === 0;
    const t1 = process.hrtime.bigint();
    const [ordersRoot, fillsRoot] = NR ? NR.both(ops, fills) : [ordersRootOf(ops), fillsRootOf(fills)];
    const bookHash = atEpochEnd ? (take.bookHash || st.bookHash()) : ZERO32;
    m.rootMs += Number(process.hrtime.bigint() - t1) / 1e6;
    const rw = atEpochEnd && rewardsRoot ? (rewardsRoot() || null) : null;
    const batch = {
      shard: String(shard), epoch, index, seqFrom, seqTo: take.seqTo,
      prevRoot, ordersRoot, fillsRoot, bookHash,
      rewardsRoot: rw?.root || ZERO32, rewardsEpoch: rw && rw.epoch >= 0 ? rw.epoch : -1,
      ops, ...(take.genesis ? { genesis: take.genesis } : {}), at: Date.now(), sequencer: account.address, batchRoot: ZERO32, sig: '0x',
    };
    batch.batchRoot = NR ? NR.batch(batch) : batchRootOf(batch);
    // advance the chain BEFORE awaiting anything: the next batch's prevRoot is this one's root, whatever
    // happens to the append
    const thisIndex = index, thisEpoch = epoch;
    lastIndex = thisIndex;
    prevRoot = batch.batchRoot; index++; seqFrom = take.seqTo + 1;
    if (atEpochEnd) epoch++;
    // sign.js: libsecp256k1 when the account's key was bound (61 µs against ~1.2 ms of pure-JS signing — at the 1–2
    // ops the live venue seals per batch the signature WAS the seal), the same 65 bytes either way
    sealing++;
    try { batch.sig = await signDigest(account, batch.batchRoot); } finally { sealing--; }
    // the seal is done: the batch joins the append pipeline and the NEXT seal starts now, while this one is in
    // flight. The log's order is the pipeline's order, and onSealed/onEpoch fire once the log has answered.
    // The batch is encoded ONCE, here, by the log's own encoder: the pipeline needs its size to group appends, and
    // the log is handed the same string instead of stringifying 300 KB a second time. Nothing may change the batch
    // between this line and the append — and nothing does: it is complete, and onSealed sees it only afterwards.
    const text = encodeRecord(batch);
    pending.push({ batch, fills, text, bytes: Buffer.byteLength(text), thisIndex, thisEpoch, atEpochEnd, bookHash, fillsTotal: m.fills });
    m.batches++; m.lastSealAt = Date.now(); m.sealMs += Number(process.hrtime.bigint() - t0) / 1e6;
    pump();
    if (queued.length) sealSoon(); else if (open.ops.length) arm();
    return batch;
  }
  /// the append pipeline. Seals never wait for the log: pending batches go out in order, as many per request as
  /// fit under appendBytes (one produce = one round trip whatever it carries, and a single-partition record batch
  /// is accepted or refused whole), and a seal in progress overlaps the request in flight. From outside the
  /// broker's region the round trip (260–300 ms to Amsterdam) WAS the sequencing budget (L3-MINERS.md §6).
  function pump() {
    if (!pumping) pumping = (async () => { try { await pumpLoop(); } catch (e) { logFn(`[l3seq] append pipeline: ${e.message}`); } finally { pumping = null; if (pending.length) pump(); } })();
    return pumping;
  }
  async function pumpLoop() {
    while (pending.length) {
      if (retry.length) await drain();
      const group = [pending[0]]; let bytes = pending[0].bytes;
      while (pending.length > group.length && bytes + pending[group.length].bytes <= appendBytes) { bytes += pending[group.length].bytes; group.push(pending[group.length]); }
      pending.splice(0, group.length);
      if (retry.length) {
        // the log is still refusing: these wait behind the batches already waiting, in order
        for (const p of group) refused(p.batch, 'the log is refusing earlier batches');
      } else if (group.length > 1 && typeof log.appendMany === 'function') {
        try { const first = await log.appendMany(topic, group.map((p) => p.batch), { encoded: group.map((p) => p.text) }); m.sealed += group.length; if (Number.isInteger(first) && first >= 0) group.forEach((p, i) => { p.offset = first + i; }); }
        catch (e) { for (const p of group) refused(p.batch, e.message); }
      } else {
        for (let i = 0; i < group.length; i++) {
          try { const at = await log.append(topic, group[i].batch, { encoded: group[i].text }); m.sealed++; if (Number.isInteger(at) && at >= 0) group[i].offset = at; }
          catch (e) { for (let j = i; j < group.length; j++) refused(group[j].batch, e.message); break; }
        }
      }
      for (const p of group) finish(p);
      // adaptive: the append is acknowledged — what gathered behind it is the next batch (see arm). Not while the log
      // is refusing, and not while more sealed batches are still waiting for it: those go first, and their own
      // acknowledgement comes back here.
      if (adaptive && !stopped && open.ops.length && !pending.length && !retry.length) sealSoon();
    }
  }
  /// the log refused a batch. The chain is already advanced, so the batch is kept and retried: a batch that
  /// never reaches the log can never finalize, and its fills therefore never settle — which is the correct
  /// failure (docs/L3-MINERS.md §7, "Kafka partition").
  function refused(batch, why) {
    retry.push(batch); m.failed++;
    logFn(`[l3seq] ${shard}#${batch.index} could not be logged (${why}); ${retry.length} batch(es) waiting`);
  }
  function finish(p) {
    // `offset`: where the log says the batch sits (null when it did not say, or refused the batch) — NOT its index
    try { onSealed && onSealed(p.batch, p.fills, { offset: p.offset ?? null }); } catch (e) { logFn(`[l3seq] onSealed failed: ${e.message}`); }
    if (p.atEpochEnd && onEpoch) {
      const e = { shard: String(shard), epoch: p.thisEpoch, index: p.thisIndex, batchRoot: p.batch.batchRoot, bookHash: p.bookHash, fills: p.fillsTotal, rewardsRoot: p.batch.rewardsRoot, rewardsEpoch: p.batch.rewardsEpoch };
      try { onEpoch({ ...e, digest: epochDigestOf(e) }, p.batch); } catch (err) { logFn(`[l3seq] onEpoch failed: ${err.message}`); }
    }
  }
  const settled = async () => { while (pending.length || pumping) await (pumping || pump()); };
  /// re-append batches the log refused, oldest first; stops at the first failure so the log stays in order
  async function drain() {
    while (retry.length) {
      const b = retry[0];
      try { await log.append(topic, b); retry.shift(); m.retried++; m.sealed++; }
      catch { return; }
    }
  }

  /// THE GENESIS of a later shard generation (generation.js, docs/L3-MINERS.md §7.4): batch 0, holding `ops` — the
  /// engine's resting orders re-sequenced as signed adds — with the descriptor `g` beside it and `g.root`
  /// (genesisRootOf) as its prevRoot. An ordinary batch otherwise: epoch 0, seqFrom 1, the epoch rule untouched; it is
  /// sealed even when the book is empty, so a generation always has a batch 0 its miners can link to the parent.
  /// Only on a sequencer that has handed out nothing yet. → { batch, appended } once the log has answered (or the wait
  /// for a log that is refusing ran out: the batch then waits in the retry queue, ahead of everything after it).
  async function sealGenesis(ops, g, { waitMs = 15000 } = {}) {
    if (index !== 0 || lastIndex !== -1 || open.ops.length || queued.length || inFlight()) throw new Error(`${shard}: a genesis is batch 0 of a chain, and this sequencer has already handed out index ${Math.max(index, lastIndex)}`);
    if (!g || typeof g.root !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(g.root)) throw new Error(`${shard}: a genesis needs its link (genesisRootOf)`);
    const { root, ...desc } = g;
    prevRoot = root;
    open = { ops: [...ops], fills: [], genesis: desc };
    m.ops += ops.length;
    const batch = await sealSoon();
    await settled();
    for (const t0 = Date.now(); retry.length && Date.now() - t0 < waitMs;) { await new Promise((r) => setTimeout(r, 250)); await drain(); }
    return { batch, appended: !retry.length && !!batch };
  }

  /// resume from the log: the last batch there fixes index, epoch and prevRoot, so a restarted sequencer
  /// continues the same chain instead of forking it. One append per batch, so on a log that has only ever been
  /// sequenced once a batch's offset is its index — but nothing here relies on that: a log holding an abandoned
  /// branch (shard 19085: batch 24,479 sits at offset ~25,007) has drifted for good, and the tail is found by the
  /// log's RANGE, never by an index.
  /// `known`: the log's last record when the caller has already read the log (the rig replays the whole shard
  /// before resuming — see createSequencerRig's replayLog); undefined reads the tail here, null is an empty log.
  ///
  /// Either way the tail is read HERE, exactly, and `known` must be that record: the same index and the same
  /// batchRoot. A caller that replayed a short page (2026-11-28: batch 1000 of 2528), or a second writer that
  /// appended while the replay ran (the old machine of a rolling deploy), holds a tail that is not the tail — and
  /// continuing from it is how an index gets used twice. So it throws, and the shard stays down until a replay
  /// and the log agree.
  ///
  /// The tail is the last record that is a BATCH OF THIS SHARD: a record of another shard (nothing writes one into
  /// `orders.<shard>` today; a miner skips them, and so does the rig's replay) is passed over, going back — it used
  /// to be compared with `known` as it stood, so one at the end of a log kept its shard down for good, and with no
  /// `known` the sequencer took the log for empty and began again at index 0.
  /// `retries` / `retryMs` / `onRetry`: the budget for the tail read (readExact's). The rig passes its replay's, so
  /// a boot that read a whole log is not thrown away over the one record read after it.
  async function resume(known = undefined, { retries = tailRetries, retryMs = tailRetryMs, onRetry = null } = {}) {
    // The sequencer OWNS this topic, so it is the one that brings it into being: log.js made every reader pure, so
    // that a retired shard's log stays deleted instead of being resurrected (empty, still holding the broker's
    // per-topic floor) by the next miner that looks at it. A miner subscribing before this runs simply waits.
    if (typeof log.ensureTopic === 'function') { try { await log.ensureTopic(topic); } catch { } }
    const range = await rangeOf(log, topic);     // a log that cannot say what it holds THROWS here (log.js): "empty" is never a default
    let tail = null, tailAt = range.high - 1;
    if (range.high > range.low) {
      const mine = (v) => !!v && typeof v === 'object' && String(v.shard) === String(shard);
      // one record — the tail, nearly always — and then sixteen at a time for as long as what is there is not ours
      for (let top = range.high, n = 1; top > range.low && !tail; n = 16) {
        const from = Math.max(range.low, top - n);
        for (let o = from; o < top;) {            // an exact read may answer with a prefix after a retry: finish the page
          const rows = await readExact(log, topic, o, top - o, { range, retries, retryMs, onRetry });
          if (!rows.length) throw shortRead(topic, o, top - o, 0);
          for (const row of rows) if (mine(row.value)) { tail = row.value; tailAt = Number(row.offset); }
          o = Number(rows[rows.length - 1].offset) + 1;
        }
        top = from;
      }
    } else if (range.low > 0) {
      // retention took every record: the chain's tail is not in the log, and index 0 would be a second chain
      const e = new Error(`${topic} holds no record (its first offset is ${range.low}): the chain's tail is gone, so no index can be handed out`);
      e.code = 'L3_LOG_EMPTIED'; throw e;
    }
    let last = tail;
    if (known !== undefined) {
      const same = known == null ? tail == null : !!tail && Number(known.index) === Number(tail.index) && String(known.batchRoot) === String(tail.batchRoot);
      if (!same) {
        m.tailMoved++;
        const say = (b) => (b ? `batch ${b.index} (${String(b.batchRoot).slice(0, 12)}…)` : 'an empty log');
        const e = new Error(`${shard}: refusing to resume from ${say(known)} — the log's tail at offset ${tailAt} is ${say(tail)}`);
        e.code = 'L3_TAIL_MOVED'; throw e;
      }
      last = known;
    }
    if (last && String(last.shard) === String(shard)) {
      // an epoch-boundary batch (the one carrying a book commitment) closes its epoch
      index = Number(last.index) + 1; prevRoot = last.batchRoot; seqFrom = Number(last.seqTo) + 1;
      epoch = Number(last.epoch) + (last.bookHash && last.bookHash !== ZERO32 ? 1 : 0);
      if (Number(last.index) > lastIndex) lastIndex = Number(last.index);
      logFn(`[l3seq] ${shard}: resuming at index ${index}, epoch ${epoch}, prevRoot ${prevRoot.slice(0, 12)}…`);
    }
    ready = true;
    return { index, epoch, prevRoot };
  }

  return {
    shard: String(shard), topic, state: st, submit, record, seal, resume, slot, sealGenesis,
    get index() { return index; }, get epoch() { return epoch; }, get prevRoot() { return prevRoot; },
    get ready() { return ready; }, get open() { return open.ops.length + queued.reduce((n, b) => n + b.ops.length, 0); },
    async flush() { await sealSoon(); await chain; await settled(); return chain; },
    status: () => ({ shard: String(shard), index, epoch, prevRoot, open: open.ops.length + queued.reduce((n, b) => n + b.ops.length, 0), queued: queued.length, pending: pending.length, retry: retry.length, ready,
                     batchMs, batchMax, epochBatches, seal: adaptive ? 'adaptive' : 'timer', lingerMs: adaptive ? linger : null, ...m, perBatchMs: m.batches ? Number((m.sealMs / m.batches).toFixed(3)) : 0,
                     native: NATIVE ? { roots: NR ? NR.stats() : null } : null,
                     state: st.stat ? st.stat() : { seq: st.seq } }),      // the rig's adapter has no books of its own to report
    async stop() { stopped = true; if (timer) { clearTimeout(timer); timer = null; } if (soon) { clearImmediate(soon); soon = null; } try { await chain; await settled(); } catch {} if (ownState) { try { st.close?.(); } catch {} } },
  };
}

/// the seal schedule a sequencer was asked for, checked: { adaptive, lingerMs }. A mode nobody defined and a linger
/// that is not a time are refused by name — a typo in L3_SEAL must not quietly run the mode it was meant to replace.
export function sealConfig(mode = 'timer', lingerMs = 5) {
  if (mode !== 'timer' && mode !== 'adaptive') throw new Error(`L3_SEAL must be 'timer' or 'adaptive' — not '${mode}'`);
  const linger = Number(lingerMs);
  if (!(linger >= 0) || !Number.isFinite(linger)) throw new Error(`L3_SEAL_LINGER_MS must be a number of milliseconds ≥ 0 — not '${lingerMs}'`);
  return { adaptive: mode === 'adaptive', lingerMs: linger };
}

// --------------------------------------------------------------------------------------------------- the rig
/**
 * createSequencerRig — everything the engine needs behind L3_MINERS=1, in one object with three hooks.
 *
 *   record(book, rec, fills) → slot | null   the order (or cancel) is sequenced into the log; its fills are
 *                                            the caller's to stage under the returned slot. null means "not
 *                                            sequenced" (the log is not ready yet) and the caller settles as
 *                                            it does today.
 *   status()                                 for /v1/l3/status
 *   stop()
 *
 * Finality arrives through `onFinal({ slot, index, shard, batch, votes, finalSigs, stamps })` — `stamps`: the agreeing
 * votes' unsigned hop stamps (T6/T7) and arrival times, or null (quorum.js stampsOf) — and a fork through
 * `onFork(f)`. One sequencer and one quorum per shard; a shard is one market by default (L3_SHARD_BY=outcome
 * gives a shard per book instead, for a market hot enough to deserve it).
 *
 * `resumeFrom(shard)` → index | null (async allowed): after a restart, the first batch index whose finality the
 * caller still needs — the engine answers with the oldest batch it still has fills staged under, and, settling
 * from roots, the chain's own `nextIndex` (docs/L3-MINERS.md §4). The rig re-announces the log's batches from
 * there and replays the votes, so those batches finalize again instead of the quorum waiting forever for index 0.
 * Without it the quorum starts at the log's tail: nothing before the restart is finalized again.
 *
 * `booksOf()` → every engine book ({ key, market, outcome, m }), `recOf(hash)` → the engine's order record ({ hash,
 * o, sig, signer, at }) and `swapBook(book, matcher)` are what the boot-time RECONCILE needs (see reconcile() below):
 * the engine's books of a shard are compared with the log's own replay, whatever the log never got is sequenced,
 * and the engine's matchers are replaced by the log's so the sequence counters agree with every miner's. Without
 * booksOf only the books the rig has seen are reconciled; without swapBook the matchers are kept (native books).
 *
 * `log`: a Log to sequence into instead of the one the environment names — a test's FileLog behind a fault injector
 * (boot-replay.test.mjs). The rig closes it at stop() like its own.
 *
 * `finalDomain`: the EIP-712 domain of the RollaBookL3 the engine attests on (BOOK_DOMAIN(chainId, bookL3)). With it
 * every shard's quorum CHECKS a vote's finality signature before it can reach attest (quorum.js judgeFinal). Default:
 * built from the environment's PREDICT_BOOK_L3 / L3_BOOK_L3 and CHAIN_ID when one is set; book.js passes the book it
 * actually attests on (it may come from lib/versions.json, where the environment says nothing). null: unchecked.
 */
export function createSequencerRig({
  env = process.env, dir = null, account = null, logger: logFn = console.log,
  onFinal = null, onFork = null, onEpoch = null, newBook = null, resumeFrom = null,
  booksOf = null, recOf = null, swapBook = null, retirableOf = null, now = Date.now, log: logGiven = null, finalDomain = undefined, layoutOf = null,
} = {}) {
  const acct = account || (env.OPERATOR_KEY ? privateKeyToAccount(env.OPERATOR_KEY.startsWith('0x') ? env.OPERATOR_KEY : '0x' + env.OPERATOR_KEY) : null);
  if (!acct) throw new Error('the L3 sequencer needs OPERATOR_KEY');
  // sign.js: the batch signature through libsecp256k1. The engine hands over an account it built from the same
  // OPERATOR_KEY, and a viem account does not give its key back, so it is bound here — only if it IS this account's
  // key (bindSigner derives the address and compares); otherwise the account signs through viem as before.
  if (env.OPERATOR_KEY) bindSigner(acct, env.OPERATOR_KEY);
  const sealMode = env.L3_SEAL || 'timer', lingerMs = sealConfig(sealMode, env.L3_SEAL_LINGER_MS ?? 5).lingerMs;
  const logDir = dir || path.join(env.L3_DIR || (env.DATA_DIR ? path.join(env.DATA_DIR, 'l3') : '.l3'), 'log');
  const threshold = Number(env.L3_THRESHOLD || 2);
  const allow = (env.L3_MINERS_ALLOW || '').split(',').map((s) => s.trim()).filter(Boolean);
  // the book whose L3Final the miners' finality signatures must be over (see `finalDomain` above)
  const envBookL3 = env.PREDICT_BOOK_L3 || env.L3_BOOK_L3 || '';
  const FINAL_DOMAIN = finalDomain !== undefined ? finalDomain : (/^0x[0-9a-fA-F]{40}$/.test(envBookL3) ? BOOK_DOMAIN(Number(env.CHAIN_ID || 46630), envBookL3) : null);
  // how long a shard's quorum may stay held (see boot) when the votes topic cannot say where it ends
  const HOLD_MS = Math.max(1000, Number(env.L3_QUORUM_HOLD_MS ?? 600000) || 600000);
  const byOutcome = env.L3_SHARD_BY === 'outcome';
  // L3_NATIVE_SEQ=1 (native-core.js): the sequencer's roots are the addon's, and every book this rig builds — the boot
  // replay's, whose matchers are swapped into the engine's books, and a genesis shadow's — is the in-process C++ book,
  // so the engine keeps matching natively after a reconcile. Unlike bookd (L3_NATIVE) it can be swapped and restored.
  const NATIVE_SEQ = env.L3_NATIVE_SEQ === '1';
  const NATIVE_SEQ_BOOK = NATIVE_SEQ && env.L3_NATIVE_BOOK !== '0';   // the books too (L3_NATIVE_BOOK=0: the roots only)
  const batchMs = Number(env.L3_BATCH_MS || 60), batchMax = Number(env.L3_BATCH_MAX || 500), epochBatches = Number(env.L3_EPOCH_BATCHES || 20);
  // ---------------------------------------------------------------- shard generations (docs/L3-MINERS.md §7.4)
  // A market whose chain can never finalize continues on a NEW chain: `<base>.g<N>` (generation.js). Which generation a
  // base is on lives in three places, each a fence for the one before it:
  //   generations.json beside the log (lib/state-file.js: temp, fsync, rename, .bak) — the fast path, read here, now;
  //   the BROKER: an `orders.<base>.g<N>` topic exists only once that generation booted, so a wiped volume finds the
  //     live generation by topic name (discover(), when the log is first opened — before prepare() resolves a name);
  //   the SEAL record at the tail of the parent's orders topic, signed by this sequencer: a boot that meets it does not
  //     sequence there, adopts the successor and boots that instead.
  // `base` is today's shard string; generation 1 IS the base, so every shard that was never re-anchored is unchanged.
  const GEN_FILE = path.join(logDir, 'generations.json');
  const gens = new Map();       // base → { gen, shard, parent, parentIndex, parentRoot, parentFinal, at, by, reason, fills, state, genesisRoot, carried, partial, seal, sealed, history }
  // PER-MARKET LAYOUT (docs/L3-MINERS.md §7.8): the markets sequenced as one shard PER OUTCOME while the rig's default is
  // one shard per market (L3_SHARD_BY unset). market → { layout: 'outcome', gen, from, parentIndex, parentRoot,
  // parentFinal, at, by, reason, fills, outcomes, seal, sealed }. `gen` 1 is a market CREATED that way (its recipe's
  // l3Layout, through `layoutOf`); gen N ≥ 2 is a live market SWITCHED by a re-anchor whose successors are its outcome
  // shards `<m>-<o>.g<N>` and whose sealed parent is `from` (the market-wide chain). Kept in generations.json beside the
  // bases, so the decision is never taken twice: a market's layout only ever moves from 'market' to 'outcome'.
  const layouts = new Map();
  {
    const { data, from } = readState(GEN_FILE, { v: 1, shards: {}, layouts: {} });
    for (const [base, e] of Object.entries((data && data.shards) || {})) { const p = e && parseShard(e.shard); if (p && p.base === base && p.gen === Number(e.gen) && p.gen >= 2) gens.set(base, e); }
    for (const [m, e] of Object.entries((data && data.layouts) || {})) if (e && /^(0|[1-9]\d*)$/.test(m) && ((e.layout === 'outcome' && Number.isInteger(Number(e.gen)) && Number(e.gen) >= 1) || e.layout === 'market')) layouts.set(m, e);
    if (from === 'bak') logFn(`[l3rig] ${GEN_FILE} did not read; the shard generations come from its backup (${gens.size})`);
    else if (gens.size) logFn(`[l3rig] shard generations: ${[...gens.values()].map((e) => e.shard).join(', ')}`);
    const outs = [...layouts].filter(([, e]) => e.layout === 'outcome').map(([m]) => m);
    if (outs.length) logFn(`[l3rig] markets sequenced as one shard per outcome: ${outs.join(', ')}`);
  }
  const saveGens = () => writeState(GEN_FILE, { v: 1, shards: Object.fromEntries(gens), ...(layouts.size ? { layouts: Object.fromEntries(layouts) } : {}) });
  // a market's layout, decided once: by the global switch, by generations.json, or — the first time the rig names a shard
  // of the market — by its recipe (`layoutOf(market)` → 'outcome' | 'market' | null while the market is unknown). An
  // 'outcome' answer is persisted; an answer for a market the rig has ALREADY sequenced as one shard is refused (the
  // switch of a live market is a re-anchor, never a silent rename) and that refusal is persisted too (`layout: 'market'`,
  // by 'guard': a market created with the flag while an engine without this feature ran, then traded on one shard).
  // Plain 'market' answers are kept for the process only.
  const decided = new Map();    // market → boolean (outcome layout?)
  function outcomeLayout(market) {
    if (byOutcome) return true;
    const k = String(Number(market));
    const L0 = layouts.get(k); if (L0) return L0.layout === 'outcome';
    const d = decided.get(k); if (d !== undefined) return d;
    let want = null; try { want = typeof layoutOf === 'function' ? layoutOf(Number(market)) : null; } catch { want = null; }
    if (want == null) return false;                       // an unknown market: asked again next time, nothing decided
    let out = want === 'outcome';
    if (out && (gens.has(k) || shards.has(k) || hints.has(k))) {
      logFn(`[l3rig] market ${k} asks for one shard per outcome but is already sequenced as shard ${shardName(k, genOf(k))}: it stays one shard until it is re-anchored with layout 'outcome'`);
      out = false; layouts.set(k, { layout: 'market', by: 'guard', at: Date.now(), reason: 'its recipe asks for one shard per outcome, but it was already sequenced as one shard' }); saveGens();
    }
    if (out) {
      layouts.set(k, { layout: 'outcome', gen: 1, from: null, parentIndex: -1, parentRoot: ZERO32, parentFinal: -1, at: Date.now(), by: 'recipe', reason: 'created with l3Layout: outcome', fills: null, outcomes: null, seal: null, sealed: null });
      if (!saveGens()) { layouts.delete(k); logFn(`[l3rig] ${GEN_FILE} could not be written: market ${k} is not given one shard per outcome now (asked again on its next book)`); return false; }
      logFn(`[l3rig] market ${k}: one shard per outcome book (its recipe), ${k}-<outcome>`);
    }
    decided.set(k, out);
    return out;
  }
  const baseOf = (market, outcome) => (outcomeLayout(market) ? `${Number(market)}-${Number(outcome)}` : String(Number(market)));
  /// the generation an outcome base starts at because its market was switched to the outcome layout (else 1)
  const layoutGenOf = (p) => { if (!p || p.outcome == null || byOutcome) return 1; const L = layouts.get(String(p.market)); return L && L.layout === 'outcome' ? Number(L.gen) || 1 : 1; };
  /// the rule-set a market's LAYOUT SWITCH opted its outcome shards into (`rules` on its record; 1 when it did not)
  const layoutRulesOf = (p) => { if (!p || p.outcome == null || byOutcome) return 1; const L = layouts.get(String(p.market)); return L && L.layout === 'outcome' && Number(L.gen) >= 2 ? Number(L.rules) || 1 : 1; };
  const genOf = (base) => Math.max(Number(gens.get(String(base))?.gen) || 1, layoutGenOf(parseShard(base)));
  /// the shard string a base is on NOW: its generation entry's own string (which carries its rule-set) when that entry is
  /// the base's current generation; else the generation its market's layout switch started it at, under the rule-set the
  /// switch chose; else the base
  const curShard = (base) => {
    const e = gens.get(String(base)), g = genOf(base);
    if (e && typeof e.shard === 'string' && Number(e.gen) === g) return e.shard;
    return shardName(base, g, g >= 2 ? layoutRulesOf(parseShard(base)) : 1);
  };
  const rulesNow = (base) => { const p = parseShard(curShard(base)); return p ? p.rules : 1; };
  const shardOf = (market, outcome) => curShard(baseOf(market, outcome));
  // the number of miners that may vote (rule-set 2's BFT threshold needs it): the allowlist, else L3_QUORUM_N
  const quorumN = () => allow.length || Number(env.L3_QUORUM_N) || 0;
  /// a market learnt to be on the outcome layout from one of its outcome shards at generation `gen` (the broker's topics,
  /// a seal, the engine's journal): recorded as the switch it was. Never lowers a generation, never undoes a layout.
  function noteLayout(market, gen, how, from = null, rules = 1) {
    const k = String(Number(market)), L = layouts.get(k);
    if (byOutcome || (L && L.layout === 'outcome' && Number(L.gen) >= gen)) return false;
    layouts.set(k, { layout: 'outcome', gen, rules: Number(rules) || 1, from: from || (L && L.layout === 'outcome' && L.from) || curShard(k), parentIndex: -1, parentRoot: ZERO32, parentFinal: -1, at: Date.now(), by: how, reason: `discovered (${how})`, fills: null, outcomes: null, seal: null, sealed: null });
    decided.delete(k);
    saveGens();
    logFn(`[l3rig] market ${k} is sequenced as one shard per outcome from generation ${gen}, learnt from the ${how}: its market-wide chain is sealed and will not be sequenced by this rig`);
    return true;
  }
  /// a later generation of `base` learnt from the broker, a seal or the engine's journal: the base moves to it (never back)
  function noteGeneration(shard, how) {
    const p0 = parseShard(shard);
    if (p0 && p0.outcome != null && p0.gen >= 2 && !byOutcome) noteLayout(p0.market, p0.gen, how, null, p0.rules);
    const p = p0; if (!p || p.gen <= genOf(p.base)) return false;
    const prev = gens.get(p.base) || null;
    gens.set(p.base, { gen: p.gen, shard: String(shard), parent: prev && prev.gen === p.gen - 1 ? prev.shard : shardName(p.base, p.gen - 1, p.gen - 1 >= 2 ? p.rules : 1), parentIndex: -1, parentRoot: ZERO32, parentFinal: -1, at: Date.now(), by: how, reason: `discovered (${how})`, fills: null,
      state: 'discovered', genesisRoot: null, carried: null, partial: null, seal: null, sealed: null, history: prev ? [...(prev.history || []), { gen: prev.gen, shard: prev.shard, at: prev.at, reason: prev.reason, genesisRoot: prev.genesisRoot }] : [] });
    saveGens();
    logFn(`[l3rig] ${p.base} is on generation ${p.gen} (${shard}), learnt from the ${how}: the earlier generation is sealed and will not be sequenced by this rig`);
    return true;
  }
  /// a shard whose base has moved on to a later generation — or a market-wide chain whose market was switched to one shard
  /// per outcome at a later generation: sealed, never booted, never sequenced by this rig
  const superseded = (shard) => {
    const p = parseShard(shard); if (!p) return false;
    if (p.gen < genOf(p.base)) return true;
    if (p.outcome == null && !byOutcome) { const L = layouts.get(String(p.market)); if (L && L.layout === 'outcome' && Number(L.gen) >= 2 && p.gen < Number(L.gen)) return true; }
    return false;
  };
  // How many of the miners advertise a build that follows shard generations (`caps` in their votes, unsigned — generation.js
  // GEN_CAP): POST /v1/l3/regenerate refuses below the threshold, because a new chain no miner follows has no finality.
  // A miner counts when the newest vote seen from it carries the capability; the vote's signature is checked once per
  // change of that answer (a capability flag a third party pasted onto a copied vote counts for nothing).
  const allowSet = new Set(allow.map(lower));
  // The same for the per-market layout (LAYOUT_CAP, docs/L3-MINERS.md §7.8): a layout switch needs `threshold` miners that
  // accept an outcome shard's genesis naming the market-wide parent.
  const caps = new Map();       // miner → { at, gen, layout, build, shard, verified }
  function noteCaps(v, shard) {
    if (!v || typeof v !== 'object' || typeof v.miner !== 'string' || typeof v.sig !== 'string') return;
    const who = lower(v.miner); if (allowSet.size && !allowSet.has(who)) return;
    if (v.t === 'final') return;                     // a rule-set-2 finality record, not a vote
    const has = (c) => Array.isArray(v.caps) && v.caps.includes(c);
    const at = Number(v.at) || 0, gen = has(GEN_CAP), rules2 = has(RULES_CAP), layout = has(LAYOUT_CAP);
    const had = caps.get(who); if (had && at < had.at) return;
    if (had && had.gen === gen && !!had.rules2 === rules2 && !!had.layout === layout) { had.at = at; had.build = v.build || had.build; had.shard = shard; return; }
    let signer = null; try { signer = recoverDigestSigner(voteDigestOf(v), v.sig); } catch { signer = null; }
    if (signer !== who) return;
    caps.set(who, { at, gen, rules2, layout, build: v.build || null, shard });
  }

  const shards = new Map();     // shard → { seq, quorum, sub, books, state, rewards, closedEpoch, deferred, reconcile }
  // where the per-shard checkpoints live, for /v1/l3/checkpoint to serve. Off with L3_RIG_CHECKPOINTS=0.
  const cpDir = env.L3_RIG_CHECKPOINTS === '0' ? null : path.join(dir || path.join(env.L3_DIR || (env.DATA_DIR ? path.join(env.DATA_DIR, 'l3') : '.l3'), 'log'), 'checkpoints');
  const cpStats = { written: 0, lastIndex: -1, lastWhy: null, upgraded: 0, withheld: 0, captured: 0, uncaptured: 0 };
  let logImpl = null, started = null, stopping = false;
  const stats = { finalized: 0, forks: 0, records: 0, skipped: 0, deferred: 0, reconciled: 0, unreconciled: 0, rebuilt: 0, inexact: 0, epochsClosed: 0, shortReads: 0, replayRetries: 0, replayFailures: 0, bootFailures: 0 };
  const PAGE = Math.max(1, Number(env.L3_RECONCILE_PAGE || 1000));
  // the boot replay's exact reads (replayLog): how often a page is tried again, and the backoff between tries
  const REPLAY_RETRIES = Math.max(0, Number(env.L3_REPLAY_RETRIES ?? 5));
  const REPLAY_RETRY_MS = Math.max(0, Number(env.L3_REPLAY_RETRY_MS ?? 2000));
  // '1': a log that still has its front may ALSO be replayed from the rig's checkpoint (boot is O(tail), not
  // O(history)). Off until measured; a log whose front is gone has no choice and uses one regardless.
  const REPLAY_FROM_CP = String(env.L3_REPLAY_FROM_CHECKPOINT ?? '0') === '1';
  // one pass over a log may spend this many retries in all (0: no limit) — see page()
  const RETRY_BUDGET = Math.max(0, Number(env.L3_REPLAY_RETRY_BUDGET ?? Math.max(20, REPLAY_RETRIES * 4)));
  // how many shards replay their logs AT ONCE. book.js prepares every shard with a resting order the moment the
  // engine starts, and until 2026-11-29 every one of them began reading its whole log in the same instant: ~30
  // subscriptions joining one broker together is the load that made the pages short in the first place.
  const BOOT_CONCURRENCY = Math.max(1, Number(env.L3_BOOT_CONCURRENCY ?? 4));
  // how long prepare() — an ORDER, held open — waits for a shard that is still booting before it answers "not ready"
  const PREPARE_WAIT_MS = Math.max(0, Number(env.L3_PREPARE_WAIT_MS ?? 5000));
  // a shard whose boot failed is tried again by itself (L3_BOOT_REARM=0: only by its next order, as before), with the
  // wait doubling from L3_LOG_RETRY_MS up to this; a failure no retry cures (a broken chain, an emptied log) waits this
  const BOOT_RETRY_MAX = Math.max(1, Number(env.L3_BOOT_RETRY_MAX_MS ?? 600000));
  const BOOT_REARM = String(env.L3_BOOT_REARM ?? '1') === '1';
  // Which of the log's epoch commitments the replay checks its own book against (checkCommitment): those in the last
  // this-many records, plus — on a log with two chains — the canonical chain's last one wherever it sits, because
  // that one DECIDES which book the replay stands on. 'all' checks every one (a bookHash is ~28 ms at 1,000 resting
  // orders, and a 25,000-batch log has 1,250 of them: half a minute of one core, in the engine's event loop); 0, none.
  const COMMIT_WINDOW = String(env.L3_REPLAY_COMMIT_WINDOW ?? '') === 'all' ? Infinity : Math.max(0, Number(env.L3_REPLAY_COMMIT_WINDOW ?? Math.max(64, 4 * epochBatches)) || 0);
  // THE BOOT ORDER. Slots used to go first come, first served — and at the deploy of 2026-11-29 the first four to ask
  // were big HALTED shards, each replaying a long log, while the small live shards the venue was actually trading on
  // waited behind them and refused every order for ~12 minutes. A slot now goes to the best-ranked waiting shard:
  //   1. a shard an ORDER is waiting on (prepare(book, { order: true })) — and such a shard may use up to
  //      L3_BOOT_URGENT_EXTRA (2) slots beyond L3_BOOT_CONCURRENCY, so it never waits for a long replay to end;
  //   2. a shard that costs nothing to boot (a generation that has moved on: it hands over without a replay);
  //   3. a shard that was NOT halted when this rig last ran (boot-hints.json, below);
  //   4. a shard with recent activity — an op within L3_BOOT_RECENT_MS (1 h) by the hints, or a trade in its books;
  //   5. the smaller log first — its size from range() (asked, two at a time, for a shard still waiting after
  //      L3_BOOT_PROBE_AFTER_MS, 1 s; negative: never), else the hints' last index, else the checkpoint's;
  //   6. then the order they asked in.
  // Slots are handed out one turn after they are asked for, so the burst of boots at engine start is ranked as a
  // whole instead of the first four callers taking every slot. BOOT-HINTS: <log dir>/boot-hints.json, written every
  // L3_BOOT_HINTS_MS (60 s) and at stop (lib/state-file.js) — per shard its last op time, whether its quorum was
  // halted and its next batch index. A hint only orders the queue; it never decides what a boot does.
  const URGENT_EXTRA = Math.max(0, Number(env.L3_BOOT_URGENT_EXTRA ?? 2));
  const RECENT_MS = Math.max(0, Number(env.L3_BOOT_RECENT_MS ?? 3600000));
  const HINTS_FILE = path.join(logDir, 'boot-hints.json');
  const hints = new Map();      // shard → { lastOpAt, halted, index, at }
  {
    let data = null; try { data = readState(HINTS_FILE, { v: 1, shards: {} }).data; } catch { data = null; }
    for (const [k, v] of Object.entries((data && data.shards) || {})) if (v && typeof v === 'object') hints.set(String(k), v);
  }
  const bootQ = { running: 0, waiting: [], peak: 0, queuedPeak: 0, n: 0, order: [], urgent: 0, probes: 0, probing: 0 };
  const cpIndexOf = (shard) => { if (!cpDir) return null; try { const c = checkpoint.read(cpDir, String(shard)); return c && Number.isFinite(Number(c.index)) ? Number(c.index) : null; } catch { return null; } };
  /// the rank of a waiting boot (lower goes first) — see THE BOOT ORDER above
  function bootRank(w, t = Date.now()) {
    const s = w.s; if (!s) return [1, 1, 0, 1, 0, w.n];
    const h = hints.get(s.shard) || {};
    let act = Number(h.lastOpAt) || 0;
    for (const b of s.books || []) { const tr = b && b.trades; const last = tr && tr.length ? Number(tr[tr.length - 1].at) || 0 : 0; if (last > act) act = last; }
    const size = s.sizeHint != null ? s.sizeHint : Number.isFinite(Number(h.index)) ? Number(h.index) : (s.cpIndex != null ? s.cpIndex : 0);
    return [s.urgentAt ? 0 : 1, superseded(s.shard) ? 0 : 1, h.halted ? 1 : 0, RECENT_MS && t - act < RECENT_MS ? 0 : 1, size, w.n];
  }
  const rankLess = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };
  let grantArmed = null;
  const scheduleGrant = () => { if (!grantArmed) grantArmed = setImmediate(grantSlots); };
  function grantSlots() {
    grantArmed = null;
    const t = Date.now();
    while (bootQ.waiting.length) {
      let bi = 0, br = bootRank(bootQ.waiting[0], t);
      for (let i = 1; i < bootQ.waiting.length; i++) { const r = bootRank(bootQ.waiting[i], t); if (rankLess(r, br)) { bi = i; br = r; } }
      const urgent = br[0] === 0;
      if (bootQ.running >= BOOT_CONCURRENCY + (urgent ? URGENT_EXTRA : 0)) break;
      const [w] = bootQ.waiting.splice(bi, 1);
      bootQ.running++; if (bootQ.running > bootQ.peak) bootQ.peak = bootQ.running; if (urgent) bootQ.urgent++;
      if (w.s) { bootQ.order.push(w.s.shard); if (bootQ.order.length > 200) bootQ.order.shift(); }
      let done = false;
      w.resolve(() => { if (done) return; done = true; bootQ.running--; scheduleGrant(); });
    }
    if (bootQ.waiting.length > bootQ.queuedPeak) bootQ.queuedPeak = bootQ.waiting.length;   // the boots that found every slot taken
  }
  const PROBE_AFTER_MS = Number(env.L3_BOOT_PROBE_AFTER_MS ?? 1000);
  /// the size of a waiting shard's log, for the rank: range() — a metadata call, two at a time, never a replay
  const probeQ = [];
  function probeSize(s, impl) {
    if (!impl || s.sizeHint != null || s.sizeProbe) return;
    s.sizeProbe = true; probeQ.push(() => rangeOf(impl, s.seq.topic).then((r) => { s.sizeHint = Math.max(0, Number(r.high) - Number(r.low)) || 0; bootQ.probes++; }, () => { }));
    pumpProbes();
  }
  function pumpProbes() {
    while (bootQ.probing < 2 && probeQ.length) { const f = probeQ.shift(); bootQ.probing++; f().finally(() => { bootQ.probing--; pumpProbes(); scheduleGrant(); }); }
  }
  /// a slot to replay a log in: resolves to its release. `s`: the shard asking (ranked; null: last in line)
  function bootSlot(s = null, impl = null) {
    return new Promise((resolve) => {
      if (s && s.cpIndex === undefined) s.cpIndex = cpIndexOf(s.shard);
      const w = { s, resolve, n: bootQ.n++ }; bootQ.waiting.push(w);
      // only a shard that is still waiting after L3_BOOT_PROBE_AFTER_MS has its log's size asked: a queue that drains
      // at once costs the broker nothing extra
      if (s && impl && PROBE_AFTER_MS >= 0) { const t = setTimeout(() => { if (bootQ.waiting.includes(w)) probeSize(s, impl); }, PROBE_AFTER_MS); t.unref?.(); }
      scheduleGrant();
    });
  }
  /// the hints for the next boot: every shard loaded now, plus what the file knew of the others (30 days)
  let hintsAt = 0;
  function saveHints() {
    const t = Date.now(); const out = {};
    for (const [k, v] of hints) if (t - (Number(v.at) || 0) < 30 * 86400000) out[k] = v;
    for (const [k, s] of shards) {
      let halted = false; try { halted = !!(s.quorum && s.quorum.halted); } catch { }
      const prev = hints.get(k) || {};
      out[k] = { lastOpAt: s.lastOpAt || Number(prev.lastOpAt) || 0, halted, index: s.seq && s.seq.ready ? s.seq.index : (Number.isFinite(Number(prev.index)) ? Number(prev.index) : null), at: t };
    }
    try { writeState(HINTS_FILE, { v: 1, at: t, shards: out }); hintsAt = t; } catch (e) { logFn(`[l3rig] could not write ${HINTS_FILE}: ${e.message}`); }
  }
  const HINTS_MS = Math.max(0, Number(env.L3_BOOT_HINTS_MS ?? 60000));
  const htimer = HINTS_MS ? setInterval(() => { if (shards.size) saveHints(); }, HINTS_MS) : null;
  htimer && htimer.unref?.();

  // ---------------------------------------------------------------- retirement
  // The broker keeps `orders.<market>` and `votes.<market>` for every market the venue has ever sequenced and
  // reclaimed neither: 2,045 topics and 26 GB by 2026-11-16. Each topic is a raft group, and on one node with four
  // cores that crowd stopped being a storage bill and became an outage — 190 of 237 shards could not finish booting
  // their sequencer, so every order on them was refused with "the L3 sequencer is not ready" and the board showed
  // "no book yet" across most of it.
  //
  // A shard's log protects exactly one thing: the miners' ability to agree on a batch and, if challenged, to prove
  // it. Once the market has resolved and the quorum has finalised every index there is no batch left to agree and no
  // challenge left to serve, so the log has no remaining reader. Nothing on chain is touched by dropping it.
  //
  // `retirableOf(id)` is the engine's answer, read from the CHAIN rather than a cache, because the cache only holds
  // the open markets plus the last 300 resolutions and a stale "I don't know this id" must never be read as "it is
  // finished". Everything else here is a local proof, and every one of them must hold:
  const RETIRE = String(env.L3_RETIRE ?? '1') === '1';
  const RETIRE_MS = Math.max(60000, Number(env.L3_RETIRE_MS || 3600000));
  const RETIRE_PER_RUN = Math.max(1, Number(env.L3_RETIRE_PER_RUN || 200));
  const RETIRE_RETRY_MS = Math.max(50, Number(env.L3_RETIRE_RETRY_MS || 300000));   // after a sweep that could judge nothing
  const RETIRE_RETRIES = Math.max(0, Number(env.L3_RETIRE_RETRIES || 6));            // how many such retries, so it cannot spin
  const rstats = { runs: 0, retired: 0, dropped: 0, refused: 0, lastAt: null, lastRetired: 0, lastUnknown: 0, byWhy: {}, error: null };
  const refuse = (why) => { rstats.refused++; rstats.byWhy[why] = (rstats.byWhy[why] || 0) + 1; return false; };
  const marketOfShard = (shard) => { const p = parseShard(shard); return p ? p.market : NaN; };   // '19102', '19102-1', '19102.g2' → 19102

  /// may this shard's log go? Every clause is a reason it may not, and the default is no.
  function retirable(shard) {
    const s = shards.get(shard);
    if (!s) return true;                                              // not loaded this boot: judged by the chain alone
    if (s.booting) return refuse('booting');
    // A shard whose boot FAILED never started its quorum and never resumed its sequencer: index 0, head -1, nothing
    // pending — every clause below passes because nothing was ever looked at. That is the shard whose log could not
    // be replayed (a short read that would not heal, a broken chain): its log is the only record of its unfinalised
    // batches and of the fault itself, and it is the one log that must not be dropped on a proof that proves nothing.
    if (!s.seq.ready || !s.live) return refuse('not booted (its log was not replayed)');
    if (s.deferred.length) return refuse('ops not yet sequenced');
    const q = s.quorum.status();
    if (q.halted) return refuse('quorum halted');                     // a halted shard is the one case that still needs its log
    if (Number(q.forks) > 0) return refuse('forks outstanding');
    const head = Number(s.seq.index) - 1;                             // the last index handed out
    if (head >= 0 && Number(q.finalIndex) < head) return refuse('tail not finalised');
    if ((q.pending || []).length) return refuse('batches pending a vote');
    return true;
  }

  /// retire one shard: stop it, then drop both of its topics. Stopping first is what makes it safe — a sequencer
  /// still sealing into a topic that is about to vanish would hand out indices nobody can ever agree on.
  async function retire(impl, shard) {
    const s = shards.get(shard);
    if (s) {
      if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; }
      try { await s.seq.stop(); } catch { }
      try { s.sub && (await s.sub.close()); } catch { }
      try { s.state.close(); } catch { }
      shards.delete(shard);
    }
    let dropped = 0;
    for (const t of [ordersTopic(shard), votesTopic(shard)]) { try { await impl.drop(t); dropped++; } catch (e) { logFn(`[l3rig] ${shard}: drop ${t} failed: ${e.message}`); } }
    // its checkpoint describes a log that is gone: left behind, it would be this rig's own evidence that an EMPTY log
    // for the shard is a lie (replayLog), and it is nothing a miner can verify any more
    if (cpDir && dropped) { try { checkpoint.remove(cpDir, shard); } catch { } }
    rstats.retired++; rstats.dropped += dropped;
    return dropped;
  }

  /// one pass: every topic the broker holds whose market the chain says is finished and whose local proof holds
  async function sweepRetired() {
    if (!RETIRE || typeof retirableOf !== 'function') return rstats;
    // the log is opened on demand (boot), so a sweep that runs before the first order has to open it itself — this
    // is also how the backlog is reached at all: on a fresh engine nothing has been sequenced yet
    let impl = logImpl;
    if (!impl) { try { impl = await ready(); } catch { return rstats; } }
    if (!impl || typeof impl.topics !== 'function' || typeof impl.drop !== 'function') return rstats;
    const t0 = now(); let retired = 0, unknown = 0;
    try {
      const seen = new Set();
      for (const t of await impl.topics()) {
        const m = /^(?:orders|votes)\.(.+)$/.exec(t); if (!m) continue;
        seen.add(m[1]);
      }
      for (const shard of seen) {
        if (retired >= RETIRE_PER_RUN) break;
        const id = marketOfShard(shard); if (!Number.isFinite(id)) continue;
        let ok = false;
        try { ok = await retirableOf(id); } catch (e) { rstats.error = e.message; continue; }
        if (ok == null) { unknown++; refuse('not known yet (the market cache is still loading)'); continue; }
        if (!ok) { refuse('the chain says it is not finished'); continue; }
        if (!retirable(shard)) continue;
        await retire(impl, shard); retired++;
      }
    } catch (e) { rstats.error = e.message; logFn(`[l3rig] retirement sweep failed: ${e.message}`); }
    rstats.runs++; rstats.lastAt = new Date(t0).toISOString(); rstats.lastRetired = retired; rstats.lastUnknown = unknown;
    // A sweep that could not judge anything has not done its job, so it must not wait the full interval: the market
    // cache needs minutes to load and the first sweep runs a minute after boot, which is how the first run refused
    // every candidate and then slept for an hour.
    // Bounded, because an unbounded retry spins: a permanently-unknown id used to re-arm this forever, 833 runs for
    // 11 retirements. Only the first few sweeps after boot may retry, which is the window the cache actually needs.
    if (unknown > 0 && retired === 0 && rstats.runs <= RETIRE_RETRIES) { setTimeout(() => { sweepRetired().catch(() => { }); }, RETIRE_RETRY_MS).unref?.(); }
    if (retired) logFn(`[l3rig] retired ${retired} shard(s): their markets have resolved and their quorums finalised every index — ${rstats.dropped} topic(s) dropped in all`);
    // this process's own producer once wrote to the topics just dropped: kafkajs keeps them in its target set, and on a
    // broker that auto-creates its next metadata refresh would bring them back (empty), on one that does not it would
    // fail every refresh after (the 2026-12-01 incident, on the miners' side). A fresh pair of clients names none of them.
    if (retired && typeof impl.rebuildClients === 'function') { try { await impl.rebuildClients(`retired ${retired} shard(s)`); } catch { } }
    return rstats;
  }

  // ---------------------------------------------------------------- the boot replay
  // THE BOOT REPLAY IS EXACT, OR THE SHARD STAYS DOWN.
  //
  // At a restart the shard's log is replayed through the state machine a miner runs, and two things are taken from
  // the result: the chain's TAIL (where the sequencer continues) and the BOOK the miners hold (what the engine's
  // matchers are swapped for — see reconcile). Both used to be built from `impl.read()` pages taken at their word,
  // and KafkaLog.read returns what it has when its window closes. During a busy boot that was not the whole page:
  //
  //   a short LAST page    the replay's "last batch" was an old one, the sequencer resumed there and sealed indexes
  //                        the log already held. Shard 22863 holds 0..2528 and then, from 2026-11-28 10:36, 1001
  //                        again; 19085 went back to 4000 after 4527, 19096 to 7001 after 7020 and to 6000 after
  //                        7074 — always a page boundary. attest() wants index == nextIndex and prevRoot == lastRoot,
  //                        so each of those shards stopped settling for good.
  //   a short MIDDLE page  the index chain stays whole and ~1000 batches of ops are missing from the book: shard
  //                        22300's op counter rolled back by 4,467 at index 12999 and its bookHash differs from the
  //                        log's at 403 epoch boundaries from there on, because the engine's matchers were swapped
  //                        for a book built from a log with a hole in it.
  //
  // By 2026-11-29 that was 14 of 20 live shards halted and 14,417 forks, with nothing attested. So now:
  //
  //   every page is an EXACT read (log.js readExact) — every offset of the range or an error, retried
  //   L3_REPLAY_RETRIES times with a backoff, and when it still fails the replay THROWS: boot() marks the shard not
  //   ready, nothing is sequenced into it, and the next prepare() after L3_LOG_RETRY_MS tries again. A shadow state
  //   that could not be completed is never returned;
  //   the CHAIN is checked as it is applied — a batch at prev.index + 1 must name prev's root — and a log that
  //   already holds an abandoned branch is replayed along the chain that ends at its LAST record (chainOf), the
  //   abandoned batches counted and left out;
  //   a log whose FRONT retention has trimmed (orders.19085 begins at offset 3,103) starts from the rig's own
  //   checkpoint when it has one that the log bears out, and says so plainly when it does not (base 'trimmed').
  //
  // And, from the review of that change (each has its test in boot-replay.test.mjs):
  //
  //   "EMPTY" is an answer the log has to GIVE (log.js range() throws when it could not ask), and one the rig does
  //   not take against its own checkpoint or the chain's nextIndex — an empty log is what index 0 is sealed on;
  //   a replay that is NOT EXACT ('trimmed', 'unverified') gives the chain's tail and nothing else: reconcile keeps
  //   the engine's matchers and re-sequences nothing on its word;
  //   on a log with two chains the replay stands on the book the chain's LAST COMMITMENT names — the rig's
  //   checkpoint, else the canonical chain if it reproduces that bookHash, else every record in offset order (what
  //   the old code replayed) if THAT does, else it is 'unverified';
  //   the quorum's floor is set after the sequencer has accepted the tail, the batches finality needs come from the
  //   replay's own pass, and what lies before a checkpoint base is announced in the background;
  //   at most L3_BOOT_CONCURRENCY shards replay at once, the page size that worked is remembered, a pass has a
  //   retry budget, an order waits L3_PREPARE_WAIT_MS for a boot and no longer, and a failed boot backs off and
  //   re-arms itself.
  //
  // Nothing on the wire changes: the batches, the roots and the votes are what they were. A miner needs no new
  // build to follow a shard whose log holds ONE chain. One that holds two is another matter (miner.js keeps the
  // first batch it saw of an index; see the note at boot and docs/L3-MINERS.md §7.2).
  const chainError = (msg, code = 'L3_CHAIN') => { const e = new Error(msg); e.code = code; return e; };
  const ownBatch = (v, shard) => !!v && typeof v === 'object' && String(v.shard) === String(shard);
  /// what the chain needs of a batch: a few words, so a whole log's worth can be held where its batches cannot
  const headOf = (offset, v) => {
    const i = Number(v.index);
    if (!Number.isInteger(i) || i < 0 || typeof v.batchRoot !== 'string') throw chainError(`offset ${offset} does not hold a batch (index ${v.index})`);
    return { o: Number(offset), i, p: v.prevRoot || ZERO32, r: v.batchRoot, sf: Number(v.seqFrom), st: Number(v.seqTo), b: v.bookHash && v.bookHash !== ZERO32 ? v.bookHash : null };
  };
  /// a batch without its ops: all the quorum is told (quorum.js keeps the header and nothing else), so the batches
  /// finality still needs can be held from the replay's own pass instead of being read a second time
  const announceable = (v) => { const { ops, ...h } = v; return h; };
  /// one exact page from `from` (at most `n` records; fewer after a retry — readExact halves a page that came back
  /// short). Every short read is counted, the ones a retry cured included. Each page has L3_REPLAY_RETRIES of its
  /// own, and one pass over a log has L3_REPLAY_RETRY_BUDGET in all: a log that needs a retry on every page is not
  /// going to be read this hour, and holding one of the boot slots while it is tried is what keeps the others down.
  async function page(impl, topic, from, n, range, info) {
    try {
      const rows = await readExact(impl, topic, from, n, { range, retries: REPLAY_RETRIES, retryMs: REPLAY_RETRY_MS,
        onRetry: (e, k) => {
          stats.replayRetries++; info.retries = (info.retries || 0) + 1; if (e && e.code === 'L3_SHORT_READ') stats.shortReads++;
          if (RETRY_BUDGET && info.retries > RETRY_BUDGET) { const x = new Error(`${topic}: ${e.message} — and this pass has used its ${RETRY_BUDGET} retries (L3_REPLAY_RETRY_BUDGET)`); x.code = 'L3_REPLAY_BUDGET'; throw x; }
          logFn(`[l3rig] ${topic}: ${e.message} — reading it again (${k} of ${REPLAY_RETRIES})`);
        } });
      if (!rows.length) throw shortRead(topic, from, n, 0);
      return rows;
    } catch (e) { if (e && e.code === 'L3_SHORT_READ') stats.shortReads++; throw e; }
  }
  /// every record of [start, high) in offset order, a page at a time, so a long shard is never in memory at once.
  /// The offsets are checked once more as they pass: contiguous, or the replay stops.
  ///
  /// The page size is REMEMBERED. readExact halves a page that came back short, and the size that then arrived whole
  /// is what this log can deliver in one window right now — asking for the full L3_RECONCILE_PAGE again at the next
  /// offset pays the same failed windows again, on every page (94 short reads for a 96-batch log that could deliver
  /// four records a read). So the next page asks for what last worked, and the size grows back one doubling per four
  /// whole pages.
  async function* records(impl, topic, start, range, info) {
    let size = PAGE, whole = 0;
    for (let from = start; from < range.high;) {
      const ask = Math.min(size, range.high - from);
      const rows = await page(impl, topic, from, ask, range, info);
      if (rows.length < ask) { size = Math.max(1, rows.length); whole = 0; }
      else if (size < PAGE && ++whole >= 4) { size = Math.min(PAGE, size * 2); whole = 0; }
      for (const row of rows) { if (Number(row.offset) !== from) throw shortRead(topic, from, 1, 0); from++; yield row; }
    }
  }
  /**
   * chainOf — the canonical chain of a log that holds more than one, from its headers alone.
   *
   * The canonical chain is the one that ENDS AT THE LOG'S LAST RECORD, followed backwards: a batch's parent is the
   * nearest earlier record that carries the index before it and the root it names as prevRoot. That is the chain
   * the sequencer has been extending since it last went back, so it is the only one a new batch can follow; every
   * other record is an abandoned branch (or a batch appended twice) and is not applied. Shard 22863: 0..1000, then
   * the second 1001.. — the first 1001..2528 are abandoned, 1,528 batches.
   *
   * Only the headers are kept (seven words a batch), so this costs a pass over the log but not its memory — and it
   * runs only when a pass has SEEN an index go back, or when finality has to resume from before a checkpoint.
   * `keepFrom`: the batches at or after this index keep their whole header too (announceable), so the caller that
   * walked the chain to re-announce them does not read the log again for what this pass already held.
   */
  async function chainOf(impl, topic, shard, range, info, keepFrom = null, keepTo = Infinity) {
    const { low, high } = range; const hs = [];
    for await (const { offset, value } of records(impl, topic, low, range, info)) if (ownBatch(value, shard)) { const h = headOf(offset, value); if (keepFrom != null && h.i >= keepFrom && h.i < keepTo) h.full = announceable(value); hs.push(h); }
    if (!hs.length) throw chainError(`${topic} holds no batch of shard ${shard}`);
    const canon = new Uint8Array(high - low);
    let cur = hs[hs.length - 1], n = 1; canon[cur.o - low] = 1;
    for (let j = hs.length - 2; j >= 0; j--) { const h = hs[j]; if (h.i === cur.i - 1 && h.r === cur.p) { canon[h.o - low] = 1; cur = h; n++; } }
    for (const h of hs) if (h.full && !canon[h.o - low]) h.full = null;      // an abandoned batch is never announced
    // The chain's first batch is the genesis, or the first record a trimmed log still holds, or a batch whose parent
    // retention took. On a log that still has its front, anything else is a chain with a link missing.
    if (cur.i !== 0 && cur.o !== hs[0].o && low === 0) throw chainError(`batch ${cur.i} at offset ${cur.o} names a parent (${String(cur.p).slice(0, 12)}…) the log does not hold, and the log's front is intact: the chain is broken`);
    let lastCommit = null; for (let j = hs.length - 1; j >= 0 && !lastCommit; j--) if (hs[j].b && canon[hs[j].o - low]) lastCommit = hs[j];
    return { head: cur, abandoned: hs.length - n, lastCommit,     // lastCommit: the last batch of the chain that carries a book commitment
      on: (offset) => canon[offset - low] === 1,
      /// the canonical batch with this index / the first canonical batch at or after it
      find: (index) => { for (const h of hs) if (h.i === index && canon[h.o - low]) return h; return null; },
      from: (index) => { for (const h of hs) if (h.i >= index && canon[h.o - low]) return h; return null; },
      /// the canonical batches of [from, upto), as the quorum is told them — those `keepFrom` kept
      announceable: (from, upto) => hs.filter((h) => h.full && h.i >= from && h.i < upto).map((h) => h.full) };
  }
  /// is this the batch the checkpoint was written at? `batchRoot` says so outright (files since 2026-11-29); an
  /// older file is matched on what it does carry — the batch's prevRoot (which is what `prevRoot` meant then) and
  /// the op counter the batch closed at.
  const batchOfSnap = (snap, h) => (snap.batchRoot ? h.r === snap.batchRoot : (h.p === (snap.prevRoot || ZERO32) && h.st === Number(snap.seq)));
  /// does a replayed state hold the book the checkpoint describes — the same resting orders under the same sequence
  /// numbers, the same per-book counters? Compared directly, not by hash: the file's bookHash is in the venue's
  /// commitment mode and says nothing about a counter (restingLeaf is keyed on side/price/seq, the COUNTER is the
  /// next seq to be handed out), and a checkpoint whose counters have moved on restores without complaint.
  function sameAsSnapshot(state, snap) {
    const counters = snap.counters || {}, books = snap.books || {};
    for (const key of new Set([...Object.keys(books), ...Object.keys(counters), ...state.books.keys()])) {
      const b = state.books.get(key), rows = books[key] || [], mine = b ? b.orders() : [];
      if (mine.length !== rows.length) return false;
      const m = new Map(mine.map((o) => [lower(o.hash), o]));
      for (const r of rows) { const o = m.get(lower(r.h)); if (!o || Number(o.seq) !== Number(r.q) || BigInt(o.remaining) !== BigInt(r.r)) return false; }
      if (Object.prototype.hasOwnProperty.call(counters, key) && Number(counters[key]) !== (b && typeof b.seq === 'number' ? b.seq : 0)) return false;
    }
    return true;
  }
  /// the chain's own commitments, checked as the replay passes them: at an epoch-boundary batch the sequencer signed
  /// the book it held, so a replay that does not arrive at that word is not the book those batches were sealed on.
  /// Comparable only when the venue commits in the mode the replay runs in (bookhash); under L3_COMMIT=tree the
  /// words differ by construction and nothing is counted.
  /// `from`: the first offset whose commitment is looked at (L3_REPLAY_COMMIT_WINDOW; see the constant).
  const newCommitments = (comparable, range = null, chain = null) => {
    const from = !range || COMMIT_WINDOW === Infinity ? 0 : Math.max(range.low, Math.min(range.high - COMMIT_WINDOW, chain && chain.lastCommit ? chain.lastCommit.o : Infinity));
    return { comparable: comparable && COMMIT_WINDOW > 0, fromOffset: from, checked: 0, mismatched: 0, first: null, last: null, lastIndex: null, lastOk: null };
  };
  function checkCommitment(c, state, h) {
    if (!c.comparable || !h.b || h.o < c.fromOffset) return;
    state.flush();                                           // a no-op in bookhash mode; a tree has its updates buffered
    const ok = state.bookHash() === h.b;
    c.checked++; c.lastIndex = h.i; c.lastOk = ok;
    if (!ok) { c.mismatched++; if (c.first == null) c.first = h.i; c.last = h.i; }
  }
  /**
   * baseFromCheckpoint — the rig's own checkpoint as the state the replay starts from, or null (and why).
   *
   * The rig writes one per shard at every epoch boundary (onSealed below). It is usable here when the LOG bears it
   * out: the batch it names is in the log (on the canonical chain, when the log holds more than one), that batch is
   * the one it was written at — the same index and batchRoot; an older file without `batchRoot` is matched on
   * prevRoot and seqTo — and commits to the same bookHash; and the restored book reproduces that bookHash, which
   * is checkpoint.restore's own check (resting set, every order's sequence number, the commitment mode), not a
   * second implementation of it.
   *
   * A read that fails here THROWS like any other: "the log could not be read" must fail the boot, not quietly
   * demote a trimmed shard to the inexact base. And the reads that LOCATE the batch have the replay's own retry
   * budget (checkpoint.locateBatch is ~16 reads on a drifted log, and every file written before 2026-11-29 names an
   * offset that is wrong on one): a single window that timed out among them used to cost the boot, with five
   * retries configured and none of them spent.
   */
  async function baseFromCheckpoint(impl, topic, shard, range, chain, snap, info) {
    const refuse = (why) => { info.checkpointRefused = why; logFn(`[l3rig] ${shard}: not replaying from the checkpoint at batch ${snap.index} (${why})`); return null; };
    const { low, high } = range; const want = Number(snap.index);
    const rowAt = async (o) => { if (!Number.isInteger(o) || o < low || o >= high) return null; const [r] = await page(impl, topic, o, 1, range, info); return r && ownBatch(r.value, shard) && Number(r.value.index) === want ? r : null; };
    let row = null;
    if (chain) { const h = chain.find(want); row = h ? await rowAt(h.o) : null; }
    else {
      // where the writer said it sits, else where its index is found: a checkpoint written before 2026-11-29
      // recorded the INDEX as its offset, which is wrong on any log that has drifted (checkpoint.js locateBatch)
      row = await rowAt(Number(snap.offset));
      if (!row) {
        const found = await checkpoint.locateBatch(impl, topic, want, { head: high, root: snap.batchRoot || null, retries: REPLAY_RETRIES, retryMs: REPLAY_RETRY_MS,
          onRetry: (e, k) => { stats.replayRetries++; info.retries = (info.retries || 0) + 1; if (e && e.code === 'L3_SHORT_READ') stats.shortReads++; logFn(`[l3rig] ${topic}: ${e.message} — reading it again (${k} of ${REPLAY_RETRIES}, locating the checkpoint's batch)`); } });
        if (found && Number(found.offset) >= low && ownBatch(found.batch, shard)) row = { offset: Number(found.offset), value: found.batch };
      }
    }
    if (!row) return refuse(`the log${chain ? "'s chain" : ''} holds no batch ${want}`);
    const h = headOf(row.offset, row.value);
    if (!h.b || h.b !== snap.bookHash) return refuse(`batch ${h.i} at offset ${h.o} commits to ${String(h.b).slice(0, 12)}…, the checkpoint says ${String(snap.bookHash).slice(0, 12)}…`);
    if (!batchOfSnap(snap, h)) return refuse(`batch ${h.i} at offset ${h.o} is not the batch it was written at (another branch of the log)`);
    // the file is a picture of the ENGINE's books taken when the append answered, not when the batch closed; ops
    // in between leave the resting set (and so the bookHash) alone often enough — a post-only order refused as
    // crossing spends a sequence number and rests nothing — while the per-book counters have moved
    if (snap.opsAt != null && Number(snap.opsAt) !== Number(snap.seq)) return refuse(`it was taken ${Number(snap.opsAt) - Number(snap.seq)} op(s) after its batch closed: the books' sequence counters had moved on`);
    const state = createShardState({ commit: { mode: snap.commit || 'bookhash', native: false }, env, logger: logFn, native: NATIVE_SEQ_BOOK });
    try { checkpoint.restore(state, snap, { commitMode: state.commit.mode }); }
    catch (e) { try { state.close(); } catch { } return refuse(e.message); }
    return { state, at: h, batch: row.value };
  }
  /// one pass over the log: from a base, apply every batch of the (canonical) chain, checking the chain as it goes.
  /// `chain` null is the common case — a log that has never gone back — and an index that does go back ends the pass
  /// with L3_REGRESSION, which replayLog answers with chainOf and a second pass.
  /// `ctx`: { want, mode } — the first index finality still needs (the batches from there are kept, without their
  /// ops, for the quorum: see boot), and the venue's commitment mode (the chain's bookHash words can be compared with
  /// this replay's only when it runs in the same one).
  async function replayOnce(impl, topic, shard, range, chain, info, ctx = {}, base = null, cpTried = false) {
    const { low, high } = range;
    const snap = cpDir ? checkpoint.read(cpDir, shard) : null;
    // A log that cannot be replayed from nothing (its front is gone) has to use the checkpoint. So does one that
    // holds MORE THAN ONE CHAIN: the code before 2026-11-29 replayed every record of such a log in offset order, the
    // abandoned branch included, and swapped the engine's matchers for that — so the batches sealed since are
    // numbered by a book the canonical chain alone does not produce, and the checkpoint is the one state that is
    // known to be the book a batch of this chain was sealed on (replayLog has the rest). One that can, may.
    if (!base && !cpTried && snap && (REPLAY_FROM_CP || chain || low > 0)) { base = await baseFromCheckpoint(impl, topic, shard, range, chain, snap, info); cpTried = true; }
    const state = base ? base.state : createShardState({ commit: 'bookhash', env, logger: logFn, native: NATIVE_SEQ_BOOK });
    const start = base ? base.at.o + 1 : chain ? chain.head.o : low;
    let prev = base ? base.at : null, first = prev, last = base ? base.batch : null, lastOffset = base ? base.at.o : -1;
    let kind = base ? 'checkpoint' : 'log', batches = 0, ops = 0, bad = 0, foreign = 0, done = false, sealed = null;
    const commit = newCommitments(ctx.mode != null && state.commit.mode === ctx.mode, range, chain), announce = [];
    let cp = base ? { index: base.at.i, offset: base.at.o, batchRoot: base.at.r, agrees: true } : null;
    if (base && ctx.want != null && base.at.i >= ctx.want) announce.push(announceable(base.batch));   // the checkpoint's own batch is in hand
    try {
      for await (const { offset, value } of records(impl, topic, start, range, info)) {
        if (!ownBatch(value, shard)) { if (isSealOf(value, shard)) sealed = value; foreign++; continue; }
        if (chain && !chain.on(offset)) continue;            // an abandoned branch: counted by chainOf, never applied
        const h = headOf(offset, value);
        if (!prev) {
          // The first batch the replay stands on. If it is not the genesis batch, the state before it is not in the
          // log: the front was trimmed (or the chain's first held batch had its parent trimmed).
          if (h.i !== 0) {
            if (!cpTried && snap) { const b = await baseFromCheckpoint(impl, topic, shard, range, chain, snap, info); if (b) { done = true; try { state.close(); } catch { } return await replayOnce(impl, topic, shard, range, chain, info, ctx, b, true); } cpTried = true; }
            // No checkpoint the log bears out. The shard's op counter can be seeded — the batch says where it was
            // (scripts/ops/l3-divergence.mjs does the same) — but each BOOK's sequence counter, and any order still
            // resting from before this offset, are gone with the prefix. Commit 650bb24: restingLeaf is keyed on
            // side/price/seq, so this book is not the miners' book and must not be passed off as it.
            kind = 'trimmed'; const seed = Math.max(0, (Number.isFinite(h.sf) ? h.sf : 1) - 1); state.restoreSeq(seed);
            logFn(`[l3rig] ${shard}: THE LOG'S FRONT IS GONE AND THERE IS NO USABLE CHECKPOINT — the log begins at offset ${h.o} with batch ${h.i} (seqFrom ${h.sf})${info.checkpointRefused ? `; the checkpoint was refused: ${info.checkpointRefused}` : ''}. The op counter is seeded to ${seed}, but the per-book sequence counters and anything still resting from before that offset CANNOT be recovered from the log: this replay is NOT exact (replay.base 'trimmed'). It gives the chain's tail and nothing else — the engine's matchers are NOT replaced by it and nothing is re-sequenced from it (reconcile)`);
          }
          first = h;
        } else if (h.i === prev.i + 1) {
          if (h.p !== prev.r) throw chainError(`batch ${h.i} at offset ${h.o} names prevRoot ${String(h.p).slice(0, 12)}…, batch ${prev.i} at offset ${prev.o} is ${String(prev.r).slice(0, 12)}…: the chain is broken`);
        } else if (h.i <= prev.i) {
          if (chain) throw chainError(`batch ${h.i} at offset ${h.o} follows batch ${prev.i} on the canonical chain`);
          const e = new Error(`index ${h.i} at offset ${h.o} follows index ${prev.i} at offset ${prev.o}`); e.code = 'L3_REGRESSION'; throw e;
        } else throw chainError(`the log skips from batch ${prev.i} (offset ${prev.o}) to batch ${h.i} (offset ${h.o})`);
        for (const op of value.ops || []) { try { state.apply(op); ops++; } catch { bad++; } }
        prev = h; last = value; lastOffset = Number(offset); batches++;
        checkCommitment(commit, state, h);
        if (snap && !cp && h.i === Number(snap.index)) cp = { index: h.i, offset: h.o, batchRoot: h.r, agrees: kind !== 'trimmed' && batchOfSnap(snap, h) && sameAsSnapshot(state, snap) };
        if (ctx.want != null && h.i >= ctx.want) announce.push(announceable(value));
      }
      // a chain that was sealed before it sealed a single batch: nothing to replay, and the seal to obey
      if (!last && sealed) { done = true; return { state, last: null, lastOffset: -1, batches: 0, ops: 0, n: high, range, chain, first: null, foreign, base: kind, exact: true, commit, cp: null, announce: [], sealed, covered: 0 }; }
      if (!last) throw chainError(`${topic} holds no batch of shard ${shard}`);
      // the pass ended on the log's last record, or it did not read the log
      if (!foreign && lastOffset !== high - 1) throw shortRead(topic, lastOffset + 1, high - 1 - lastOffset, 0);
      done = true;
    } finally { if (!done) { try { state.close(); } catch { } } }
    if (bad) logFn(`[l3rig] ${shard}: ${bad} op(s) in the log could not be replayed`);
    Object.assign(info, { base: kind, exact: kind !== 'trimmed', fromOffset: start, batches, ops, abandoned: chain ? chain.abandoned : 0, commitments: commit,
      checkpoint: base ? { index: base.at.i, offset: base.at.o } : null,
      // the last batch's own count against the log's: non-zero on a shard an earlier boot rebuilt from a short page
      seqDrift: Number(last.seqTo) - state.seq });
    // `covered`: the first index this pass applied (and so could keep for the quorum)
    return { state, last, lastOffset, batches, ops, n: high, range, chain, first, foreign, base: kind, exact: kind !== 'trimmed', commit, cp, announce, sealed,
      covered: base ? base.at.i : first ? first.i : 0 };
  }
  /**
   * replayAll — the log as the code before 2026-11-29 replayed it: EVERY record in offset order, the abandoned branch
   * included; the tail, the commitments and the batches kept for the quorum are still the canonical chain's.
   *
   * Not a state anyone would choose. It is the one the engine actually stood on after an old-code restart of a shard
   * that had already forked: that replay applied both chains' ops, reconcile swapped the engine's matchers for the
   * result, and every batch sealed afterwards — epoch commitments included — was numbered by it. A miner that took the
   * venue's checkpoint since then agrees with THOSE books. So when the canonical chain alone does not reproduce the
   * last commitment its own tail carries, this is tried, and kept only if it does (replayLog).
   */
  async function replayAll(impl, topic, shard, range, chain, info, ctx = {}) {
    const state = createShardState({ commit: 'bookhash', env, logger: logFn, native: NATIVE_SEQ_BOOK });
    const snap = cpDir ? checkpoint.read(cpDir, shard) : null;
    const commit = newCommitments(ctx.mode != null && state.commit.mode === ctx.mode, range, chain), announce = [];
    let last = null, lastOffset = -1, batches = 0, ops = 0, bad = 0, first = null, cp = null, done = false, sealed = null;
    try {
      for await (const { offset, value } of records(impl, topic, range.low, range, info)) {
        if (!ownBatch(value, shard)) { if (isSealOf(value, shard)) sealed = value; continue; }
        const h = headOf(offset, value);
        for (const op of value.ops || []) { try { state.apply(op); ops++; } catch { bad++; } }
        batches++;
        if (!chain.on(offset)) continue;
        if (!first) first = h;
        last = value; lastOffset = Number(offset);
        checkCommitment(commit, state, h);
        if (snap && !cp && h.i === Number(snap.index)) cp = { index: h.i, offset: h.o, batchRoot: h.r, agrees: batchOfSnap(snap, h) && sameAsSnapshot(state, snap) };
        if (ctx.want != null && h.i >= ctx.want) announce.push(announceable(value));
      }
      if (!last) throw chainError(`${topic} holds no batch of shard ${shard}`);
      done = true;
    } finally { if (!done) { try { state.close(); } catch { } } }
    return { state, last, lastOffset, batches, ops, bad, n: range.high, range, chain, first, foreign: 0, base: 'log-all', exact: true, commit, cp, announce, sealed, covered: first ? first.i : 0 };
  }
  /// the log's view of a shard: every batch replayed through the same state machine a miner runs (miner.js's
  /// createShardState, bookhash mode — the resting SET and the sequence counters are what matter here). What the
  /// miners hold is exactly this, so it is what the engine's books have to be reconciled with before anything
  /// new is sequenced. `info` is the shard's `replay` status, filled in as it goes; a failure is recorded there
  /// and THROWN.
  async function replayLog(impl, topic, shard, info = {}, ctx = {}) {
    const t0 = Date.now();
    Object.assign(info, { low: 0, high: 0, base: 'log', exact: true, fromOffset: 0, batches: 0, ops: 0, abandoned: 0, branched: false, retries: 0, ms: 0, error: null, state: null, checkpoint: null, checkpointRefused: null, seqDrift: 0, commitments: null });
    try {
      const range = await rangeOf(impl, topic); info.low = range.low; info.high = range.high;
      if (range.high <= range.low) {
        // retention took every record: the tail is not in the log, and resuming at index 0 would be a second chain.
        // This is not a fault a retry cures — it is a state an operator has to settle (docs/L3-MINERS.md §7.2)
        if (range.low > 0) { info.state = 'emptied'; throw chainError(`${topic} holds no record (its first offset is ${range.low}): the chain's tail is gone, so the shard cannot be resumed from the log`, 'L3_LOG_EMPTIED'); }
        // "Empty" is the answer a chain is STARTED on, so it is not taken on the log's word alone when this rig knows
        // better: its own checkpoint for the shard says batches were sealed, or finality has to resume above batch 0.
        // (log.js throws when it could not ask; this is for the answer that is wrong anyway — a wrapper, a broker that
        // lost the topic, a log directory that is not the one the checkpoints were written beside.)
        const snap = cpDir ? checkpoint.read(cpDir, shard) : null;
        const known = snap ? `this rig's own checkpoint for the shard is at batch ${snap.index}` : (ctx.want != null && ctx.want > 0) ? `finality has to resume at batch ${ctx.want}` : null;
        if (known) { info.state = 'vanished'; throw chainError(`${topic} reads as EMPTY, but ${known}: a sequencer resumed on this answer would seal index 0 over a chain that exists. The shard stays down until the log is there again`, 'L3_LOG_VANISHED'); }
        return { state: createShardState({ commit: 'bookhash', env, logger: logFn, native: NATIVE_SEQ_BOOK }), last: null, lastOffset: -1, batches: 0, ops: 0, n: 0, range, chain: null, first: null, foreign: 0, base: 'log', exact: true, commit: newCommitments(false, range), cp: null, announce: [], covered: 0 };
      }
      let out;
      try { out = await replayOnce(impl, topic, shard, range, null, info, ctx); }
      catch (e) {
        if (!e || e.code !== 'L3_REGRESSION') throw e;
        // The log holds more than one chain. Only now is it read twice: once for its headers, to find the chain
        // that ends at its last record, and once to apply that chain and nothing else.
        const chain = await chainOf(impl, topic, shard, range, info);
        logFn(`[l3rig] ${shard}: THE LOG HOLDS AN ABANDONED BRANCH (${e.message}) — ${chain.abandoned} batch(es) are not on the chain that ends at its last record and are not applied; the chain replayed begins at batch ${chain.head.i} (offset ${chain.head.o})`);
        out = await replayOnce(impl, topic, shard, range, chain, info, ctx);
        // WHICH book the chain's last batches were sealed on is not settled by the chain alone (see replayAll): the
        // last commitment the canonical chain carries decides. A replay that does not reproduce it is not stood on.
        if (out.exact && out.commit.lastOk === false) {
          const c = out.commit; let all = null;
          if (out.base === 'log') all = await replayAll(impl, topic, shard, range, chain, info, ctx);
          if (all && all.commit.lastOk === true) {
            try { out.state.close(); } catch { }
            out = all;
            Object.assign(info, { base: 'log-all', exact: true, fromOffset: range.low, batches: all.batches, ops: all.ops, commitments: all.commit, checkpoint: null, seqDrift: Number(all.last.seqTo) - all.state.seq });
            logFn(`[l3rig] ${shard}: the canonical chain alone does not reproduce the book batch ${c.lastIndex} commits to; EVERY record in offset order does (the abandoned branch included — what the code before 2026-11-29 replayed, and the book the chain's last batches were sealed on). The replay stands on that (replay.base 'log-all')`);
          } else {
            if (all) { try { all.state.close(); } catch { } }
            out.exact = false; out.base = 'unverified'; Object.assign(info, { base: 'unverified', exact: false });
            logFn(`[l3rig] ${shard}: NO REPLAY OF THIS LOG REPRODUCES THE BOOK ITS LAST COMMITMENT NAMES (batch ${c.lastIndex}; ${c.mismatched} of ${c.checked} commitment(s) on the canonical chain differ${all ? ', and every record in offset order does not either' : ''}). The replay gives the chain's tail and nothing else (replay.base 'unverified'): the engine's matchers are NOT replaced by it and nothing is re-sequenced from it`);
          }
        }
      }
      info.branched = !!out.chain && out.chain.abandoned > 0;
      info.ms = Date.now() - t0;
      const from = { log: 'the log alone', checkpoint: `the checkpoint at batch ${info.checkpoint ? info.checkpoint.index : '?'}`, trimmed: 'a TRIMMED log (not exact)', 'log-all': 'every record in offset order (the abandoned branch included)', unverified: 'the canonical chain, which does NOT reproduce its own last commitment (not exact)' }[info.base];
      const cm = info.commitments;
      logFn(`[l3rig] ${shard}: replayed offsets ${info.fromOffset}..${range.high - 1} of [${range.low}, ${range.high}) from ${from}: ${info.batches} batch(es), ${info.ops} op(s), ${info.abandoned} abandoned, ${info.retries} retr${info.retries === 1 ? 'y' : 'ies'}, ${info.ms} ms${info.seqDrift ? ` · the last batch's seqTo is ${info.seqDrift > 0 ? 'ahead of' : 'behind'} the log's own count by ${Math.abs(info.seqDrift)}` : ''}${cm && cm.mismatched ? ` · ${cm.mismatched} of ${cm.checked} epoch commitment(s) in the log are NOT the book this replay holds at them (batches ${cm.first}..${cm.last})` : ''}`);
      return out;
    } catch (e) { info.error = e.message; info.ms = Date.now() - t0; stats.replayFailures++; throw e; }
  }
  /**
   * re-announce the log's batches of [from, upto), so the quorum can finalize them again after a restart — the
   * CANONICAL ones, found by OFFSET and read exactly. Only for the batches the boot's own pass did NOT read: it keeps
   * what finality needs as it goes (replayOnce `announce`), so this runs when finality resumes from before the
   * replay's base (a checkpoint) and at no other time — in the BACKGROUND, after the shard is ready (boot).
   *
   * This was one plain read of `tail - from` records at offset `from`, on the strength of "offsets and indices
   * coincide". They do not on a log that holds an abandoned branch (19085: batch 24,479 at offset ~25,007), where
   * it also announced BOTH batches of an index — which the quorum rightly calls equivocation — and a short read
   * there left the quorum waiting for a batch nobody would announce again. Then it was a second exact pass over the
   * whole log before the shard was ready, whose failure failed the boot: with nothing attested, every anchored
   * shard read its log twice at every restart to serve finality alone.
   */
  async function reannounce(impl, s, shadow, from, upto, info) {
    const topic = s.seq.topic, range = shadow.range;
    // One pass over the headers finds the chain AND keeps the batches to announce (chainOf keepFrom), so the log is
    // not read again for them. The chain is walked even when the boot saw only one: it started from a checkpoint and
    // never read what lies before it, which is exactly where an abandoned branch would be.
    const chain = await chainOf(impl, topic, s.shard, range, info, from, upto);
    if (s.replay && chain.abandoned > (s.replay.abandoned || 0)) {
      s.replay.abandoned = chain.abandoned;
      if (!s.replay.branched) { s.replay.branched = true; logFn(`[l3rig] ${s.shard}: THIS SHARD'S LOG HOLDS TWO CHAINS (${chain.abandoned} abandoned batch(es), before the checkpoint the boot started from) — it is sequenced but will NOT finalize with the miners as deployed (docs/L3-MINERS.md §7.2)`); }
    }
    const h = chain.from(from); if (!h) return 0;
    if (h.i > from) logFn(`[l3rig] ${s.shard}: finality has to resume at batch ${from}, but the log's chain begins at batch ${h.i} (offset ${h.o}): batches ${from}..${h.i - 1} are gone from the log and cannot be announced — nothing on this shard finalizes in order until that is settled`);
    let n = 0;
    for (const b of chain.announceable(from, upto)) { s.quorum.announce(b); n++; if ((n & 255) === 0) await new Promise((r) => setImmediate(r)); }
    return n;
  }
  /// the same resting orders, with the same remaining sizes
  function sameResting(a, b) {
    if (a.length !== b.length) return false;
    const m = new Map(a.map((o) => [lower(o.hash), BigInt(o.remaining)]));
    for (const o of b) { const r = m.get(lower(o.hash)); if (r === undefined || r !== BigInt(o.remaining)) return false; }
    return true;
  }
  /**
   * reconcile the engine's books of a shard with the log, at the shard's boot and before anything new is sequenced.
   *
   * The engine's book is rebuilt from its own journal at a restart; the miners' from the log. The two diverge
   * whenever the engine applied an op the log never got: a cancel recorded within batchMs of the process exiting
   * (the market maker's shutdown cancel-all, 2026-10-07: the batch timer never fired), an order the replay expired,
   * an op applied while the shard's log was still being resumed (deferred below), or — the other way — an add
   * whose batch was sealed but never appended. The epoch commitment then differs for good, and since the matcher's
   * sequence counter (part of every resting leaf AND every fill leaf) advances on cancels too, so would every
   * later fill's root: the fleet dissented on every epoch boundary of four shards after the deploys of 10-07.
   *
   * So: (1) an order the log holds that the engine no longer does is cancelled in the log (`by: 'reconcile'`) —
   * first, so that nothing the engine already dropped is still resting when (2) an order resting here that the log
   * never got is re-sequenced (an untouched one only — a partly filled order cannot be replayed; and a post-only
   * order re-sequenced over a stale orphan would be refused as crossing: the live dry run of 18104 showed it);
   * (3) the ops deferred during the resume follow, in their order; (4) the engine's matchers are REPLACED by the
   * log's replay plus those ops — the same resting orders, the miners' sequence numbers — and the commitment is
   * re-seeded from them. A book that still differs afterwards keeps its matcher and is reported: the shard will
   * dissent at epoch boundaries until that order leaves the book.
   *
   * ALL OF THAT ASSUMES THE REPLAY IS THE MINERS' BOOK. When it is not (`shadow.exact` false: the log's front is
   * gone and no checkpoint stands in for it — base 'trimmed' — or no replay reproduces the chain's last commitment —
   * 'unverified'), steps 1, 2 and 4 are not taken at all. A trimmed replay lacks every order that rested before the
   * trim and numbers its books from zero: "the log never got this order" was then true of every order older than
   * the trim, each was appended again as a new add — a duplicate for a miner that holds it — and wherever the
   * resting sets happened to agree the engine's matcher was replaced by one with the wrong counters, so the next
   * epoch commitment differed from every miner's and, finality being in order, the shard was sealed into dissent
   * for good. A healthy trimmed shard came out of its own boot damaged. So: the engine KEEPS its matchers, only the
   * ops deferred during the boot are sequenced (they are in the engine's book and in nobody else's), and the
   * difference is counted (`differs`) and reported, not acted on.
   */
  function reconcile(s, shadow) {
    const engineBooks = (booksOf ? booksOf() : [...s.books]).filter((b) => b && b.m && shardOf(b.market, b.outcome) === s.shard);
    for (const b of engineBooks) s.state.track(b);       // every book of the shard is in the commitment, resting since before this boot included
    const out = { at: Date.now(), logBatches: shadow.batches, logOps: shadow.ops, deferred: s.deferred.length, cancelled: 0, resequenced: 0, unreconciled: 0, rebuilt: 0, kept: 0, books: engineBooks.length, inexact: null, differs: 0 };
    // the deferred ops are in the engine's book already and will be sequenced below (step 3): what they added is
    // not "unlogged", what they cancelled is not "orphaned". The shadow gets every op in the order the miners will.
    const deferredAdds = new Set(), deferredCancels = new Set();
    for (const d of s.deferred) (d.op.t === 'cancel' ? deferredCancels : deferredAdds).add(lower(d.op.hash));
    const mine = new Map(); for (const b of engineBooks) for (const o of b.m.orders()) mine.set(lower(o.hash), { o, b });
    const theirs = new Map(); for (const [key, sb] of shadow.state.books) { const [market, outcome] = key.split(':').map(Number); for (const o of sb.orders()) theirs.set(lower(o.hash), { o, market, outcome }); }
    const sequence = (op, fills = []) => { s.state.ops++; stats.records++; try { shadow.state.apply(op); } catch {} return s.seq.record(op, fills); };
    if (shadow.exact === false) {
      for (const { o } of theirs.values()) if (!mine.has(lower(o.hash)) && !deferredCancels.has(lower(o.hash))) out.differs++;
      for (const { o } of mine.values()) if (!theirs.has(lower(o.hash)) && !deferredAdds.has(lower(o.hash))) out.differs++;
      for (const d of s.deferred.splice(0)) sequence(d.op, d.fills);
      try { shadow.state.close(); } catch { }                   // its books go nowhere
      out.inexact = shadow.base; out.kept = engineBooks.length;
      s.reconcile = out; stats.deferred += out.deferred; stats.inexact++;
      logFn(`[l3rig] ${s.shard}: NOT reconciled with the log — its replay is not exact (${shadow.base}): the engine keeps its ${engineBooks.length} matcher(s), nothing is cancelled or re-sequenced on the replay's word, ${out.deferred} op(s) deferred during the boot are sequenced; ${out.differs} resting order(s) differ between the engine's books and the replay, which says nothing about the miners'`);
      return out;
    }
    for (const { o, market, outcome } of theirs.values()) if (!mine.has(lower(o.hash)) && !deferredCancels.has(lower(o.hash))) { out.cancelled++; sequence({ t: 'cancel', hash: o.hash, market, outcome, user: lower(o.user), by: 'reconcile', at: Date.now() }); }
    const unlogged = [...mine.values()].filter(({ o }) => !theirs.has(lower(o.hash)) && !deferredAdds.has(lower(o.hash))).sort((a, b) => Number(a.o.seq) - Number(b.o.seq));
    for (const { o, b } of unlogged) {
      const rec = recOf ? recOf(o.hash) : null;
      if (rec && rec.o && rec.sig && BigInt(o.remaining) === BigInt(rec.o.size)) { out.resequenced++; sequence({ t: 'add', hash: rec.hash, market: Number(b.market), outcome: Number(b.outcome), order: serializeL3Order(rec.o), sig: rec.sig, signer: lower(rec.signer || rec.o.user), at: rec.at || Date.now() }); }
      else { out.unreconciled++; logFn(`[l3rig] ${s.shard}: resting order ${String(o.hash).slice(0, 12)}… is not in the log and cannot be re-sequenced (${rec ? 'partly filled' : 'no record'}); the miners will not hold it`); }
    }
    for (const d of s.deferred.splice(0)) sequence(d.op, d.fills);
    if (swapBook) for (const b of engineBooks) {
      const sb = shadow.state.books.get(`${Number(b.market)}:${Number(b.outcome)}`);
      if (!sb) continue;                                   // the log never saw this book: nothing to take the counter from
      if (!sameResting(b.m.orders(), sb.orders())) { out.kept++; logFn(`[l3rig] ${s.shard}: book ${b.key || `${b.market}:${b.outcome}`} still differs from the log after the reconcile; its matcher is kept`); continue; }
      const old = b.m.orders();
      swapBook(b, sb);
      for (const o of old) s.state.commit.cancelled(o.hash);   // the tree's leaves carry sequence numbers: re-seed (bookhash mode walks the books)
      s.state.commit.seed(b.m.orders());
      out.rebuilt++;
    }
    s.reconcile = out;
    stats.deferred += out.deferred; stats.reconciled += out.cancelled + out.resequenced; stats.unreconciled += out.unreconciled; stats.rebuilt += out.rebuilt;
    if (out.cancelled || out.resequenced || out.unreconciled || out.deferred || out.kept) logFn(`[l3rig] ${s.shard}: reconciled with the log (${shadow.batches} batch(es), ${shadow.ops} op(s)): ${out.cancelled} cancel(s) the log never got, ${out.resequenced} order(s) re-sequenced, ${out.deferred} op(s) deferred during the resume, ${out.unreconciled} not reconcilable, ${out.rebuilt} book(s) now numbered as the log${out.kept ? `, ${out.kept} kept` : ''}`);
    return out;
  }
  // the log down (a broker unreachable at boot, or gone): the first attempt pays kafkajs's bounded connect retry,
  // every call in the next L3_LOG_RETRY_MS fails at once with the same reason — an order never waits on a dead
  // broker twice — and a shard whose boot failed is re-armed on its next prepare() once that window has passed.
  // The engine keeps running either way: fills simply settle as they do without miners (null slots).
  const retryMs = Number(env.L3_LOG_RETRY_MS || 30000);
  const logDown = { at: 0, error: null, attempts: 0 };

  async function boot() {
    logDown.attempts++;
    // stable per rig, not per process: a pid in the group id is how the broker reached 20,230 consumer groups
    logImpl = logGiven || await createLog({ env, dir: logDir, clientId: `rolla-seq-${process.pid}`, groupPrefix: `seq-${lower(acct.address)}`, logger: logFn });
    logFn(`[l3rig] sequencing into ${logImpl.kind} log${logImpl.dir ? ' at ' + logImpl.dir : ''} · threshold ${threshold}${allow.length ? ` · ${allow.length} allowed miner(s)` : ' · any signed vote counts'}`);
    logDown.at = 0; logDown.error = null;
    await discover(logImpl);
    for (const base of gens.keys()) appendSeal(base).catch(() => { });   // a seal a crash (or a refusing log) left unwritten
    for (const m of layouts.keys()) appendSeal(m, layouts).catch(() => { });
    return logImpl;
  }
  /// the broker's word on generations: the highest `orders.<base>.g<N>` it holds is where each base lives. Once per
  /// opening of the log, before any shard resolves a name through it (prepare awaits ready()).
  const gstats = { discovered: 0, discoverError: null, sealsWritten: 0, sealRetries: 0, sealError: null, regenerated: 0, superseded: 0, genesis: 0 };
  async function discover(impl) {
    if (!impl || typeof impl.topics !== 'function') return;
    try {
      const top = new Map();
      for (const t of await impl.topics()) { const m = /^orders\.(.+)$/.exec(t); const p = m && parseShard(m[1]); if (p && p.gen > ((top.get(p.base) || {}).gen || 1)) top.set(p.base, { gen: p.gen, shard: m[1] }); }
      for (const [base, g] of top) if (g.gen > genOf(base) && noteGeneration(g.shard, 'broker')) gstats.discovered++;
      gstats.discoverError = null;
    } catch (e) { gstats.discoverError = e.message; logFn(`[l3rig] could not list the broker's topics to find shard generations (${e.message}); generations.json stands`); }
  }
  /// append a generation's SEAL to its parent's orders topic, once; a failure is retried in the background (the seal is
  /// the in-log fence, not the commit — generations.json and the successor's topic are)
  const SEAL_RETRY_MS = Math.max(100, Number(env.L3_SEAL_RETRY_MS || 30000));
  async function appendSeal(base, table = gens) {
    const e = table.get(base); if (!e || !e.seal || e.sealed) return false;
    try {
      const impl = await ready();
      await impl.append(ordersTopic(e.parent), e.seal);
      e.sealed = true; e.sealedAt = Date.now(); saveGens(); gstats.sealsWritten++; gstats.sealError = null;
      logFn(`[l3rig] ${e.parent}: sealed — the chain ends at batch ${e.parentIndex}; the market continues on ${e.successors ? e.successors.join(', ') : e.shard}`);
      return true;
    } catch (err) {
      gstats.sealRetries++; gstats.sealError = err.message;
      logFn(`[l3rig] ${e.parent}: the seal could not be appended (${err.message}) — retrying in ${Math.round(SEAL_RETRY_MS / 1000)} s`);
      if (!stopping) { const t = setTimeout(() => { appendSeal(base, table).catch(() => { }); }, SEAL_RETRY_MS); t.unref?.(); }
      return false;
    }
  }
  const ready = () => {
    if (started) return started;
    if (logDown.at && Date.now() - logDown.at < retryMs) return Promise.reject(new Error(`the L3 log is unavailable (${logDown.error}); next attempt in ${Math.ceil((retryMs - (Date.now() - logDown.at)) / 1000)} s`));
    return (started = boot().catch((e) => { logFn(`[l3rig] log unavailable: ${e.message} — the book keeps running, fills settle without miners; retry in ${Math.round(retryMs / 1000)} s`); started = null; logImpl = null; logDown.at = Date.now(); logDown.error = e.message; throw e; }));
  };

  /// Who is voting, as this quorum sees it: per shard, per miner, the newest vote the quorum ACCEPTED (its signature
  /// recovered to an allowed miner — a copied or forged record never lands here) with the time it was cast, the
  /// index, the build it names and whether it agreed. `at` is when it arrived — except while the boot re-reads the
  /// votes topic (the quorum is held), when it is the vote's own `at` (the miner's clock, unsigned) capped at the
  /// arrival, so a boot does not make a miner that went quiet an hour ago look as if it voted just now (and a live
  /// miner whose clock runs behind does not look silent). engine/l3/watch.js reads it to tell a silent miner and a
  /// mixed-build fleet from the votes alone, needing nothing from the miners' own endpoints.
  function noteVoter(s, v, r) {
    if (!r || r.ok !== true || !v || typeof v.miner !== 'string' || v.t === 'final') return;
    const miner = v.miner.toLowerCase(), t = now(), va = Number(v.at);
    const at = s.hold && Number.isFinite(va) && va > 0 ? Math.min(va, t) : t, index = Number(v.index);
    if (!(s.voters instanceof Map)) s.voters = new Map();
    let e = s.voters.get(miner);
    if (!e) { if (s.voters.size >= 256) return; e = { at: 0, index: -1, build: null, ok: true, votes: 0, dissents: 0 }; s.voters.set(miner, e); }
    e.votes++; if (v.ok === false) e.dissents++;
    if (at > e.at) e.at = at;
    if (index >= e.index) { e.index = index; e.build = typeof v.build === 'string' ? v.build.slice(0, 120) : null; e.ok = v.ok !== false; }
  }
  /// a status read never throws over a shard's shape (a test's stand-in shard carries no `voters`)
  const votersOf = (s) => (s && s.voters instanceof Map ? Object.fromEntries([...s.voters].map(([m, e]) => [m, { ...e }])) : {});
  // ---------------------------------------------------------------- generations: the switch itself
  const GENESIS_MAX = Math.max(1024, Number(env.L3_GENESIS_MAX_BYTES || 4 << 20));     // one batch; the broker takes 8 MiB a message
  const marketOutcomeOf = (shard) => { const p = parseShard(shard); return p ? [p.market, p.outcome ?? 0] : [NaN, 0]; };
  /// let a shard object go for good — its sequencer stopped, its votes unread, its quorum dropped — handing what it had
  /// deferred (ops the engine applied that its log never got) to `next`, the generation that is live now
  function handOver(s, next, why) {
    if (shards.get(s.shard) === s) shards.delete(s.shard);
    const n = next && next !== s.shard ? shardFor(next) : null;
    const moved = s.deferred.splice(0);
    // a market-wide chain whose market now has one shard per outcome: each deferred op goes to ITS book's shard (§7.8)
    const P = parseShard(s.shard), N = next ? parseShard(next) : null;
    if (n && moved.length && P && N && P.outcome == null && N.outcome != null) {
      for (const d of moved) { const t = d && d.op && Number.isFinite(Number(d.op.outcome)) ? shardFor(shardOf(d.op.market ?? P.market, d.op.outcome)) : n; (t || n).deferred.push(d); }
    } else if (n && moved.length) n.deferred.push(...moved);
    if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; }
    if (s.hold && s.hold.timer) { clearTimeout(s.hold.timer); s.hold.timer = null; }
    s.seq.stop().catch(() => { }); try { s.sub && s.sub.close(); } catch { } try { s.state.close(); } catch { }
    s.sealedBy = next || null; if (s.replay) { s.replay.state = s.replay.state === 'sealed' ? 'sealed' : 'superseded'; s.replay.error = null; }
    gstats.superseded++;
    logFn(`[l3rig] ${s.shard}: not sequenced — ${why}; the market continues on ${next}${moved.length ? ` (${moved.length} deferred op(s) go with it)` : ''}`);
  }
  /// a seal record that closes `shard` for a later generation of its base, signed by THIS sequencer — or null
  function verifiedSeal(v, shard) {
    if (!isSealOf(v, shard)) return null;
    const next = parseShard(v.shard), here = parseShard(shard);
    if (!next || !here || !((next.base === here.base && next.gen > here.gen) || isLayoutSuccessor(shard, v.shard))) return null;
    let who = null; try { who = recoverDigestSigner(sealDigestOf({ parent: shard, successor: v.shard, index: v.index, root: v.root }), v.sig); } catch { }
    return who === lower(acct.address) ? v : null;
  }
  /// The genesis of `base`'s next generation, built from the ENGINE's books of the base: every resting order, book by
  /// book in (market, outcome) order and in each book in ascending sequence — price-time priority survives — as the add
  /// the log already knows, plus `rem` where part of it has filled. Applied to a shadow of the miners' state machine,
  /// in the venue's commitment mode; every op must rest untouched at exactly what it claims. `exclude`: hashes about to be
  /// cancelled (a dry run). → { ops, shadow, books, partial, bytes, problems }. The caller closes the shadow.
  function genesisPlan(base, { exclude = null, select = null } = {}) {
    const pick = select || ((b) => baseOf(b.market, b.outcome) === base);
    const engineBooks = (booksOf ? booksOf() : []).filter((b) => b && b.m && pick(b))
      .sort((a, b) => Number(a.market) - Number(b.market) || Number(a.outcome) - Number(b.outcome));
    const items = [], problems = []; let partial = 0;
    if (!swapBook) problems.push('the engine\'s books cannot be swapped (L3_NATIVE=1): a genesis needs the JS matcher');
    for (const b of engineBooks) for (const o of b.m.orders()) {
      if (exclude && exclude.has(lower(o.hash))) continue;
      const rec = recOf ? recOf(o.hash) : null;
      if (!rec || !rec.o || !rec.sig) { problems.push(`resting order ${String(o.hash).slice(0, 14)}… has no signed record to re-sequence`); continue; }
      const op = { t: 'add', hash: rec.hash, market: Number(b.market), outcome: Number(b.outcome), order: serializeL3Order(rec.o), sig: rec.sig, signer: lower(rec.signer || rec.o.user), at: rec.at || Date.now() };
      if (BigInt(o.remaining) !== BigInt(rec.o.size)) { op.rem = String(BigInt(o.remaining)); partial++; }
      items.push({ op, want: BigInt(o.remaining) });
    }
    const shadow = createShardState({ env, logger: logFn, native: NATIVE_SEQ_BOOK });
    for (const b of engineBooks) shadow.bookFor(b.market, b.outcome);          // every book, empty ones too: its counter starts with the miners'
    items.forEach(({ op, want }, i) => {
      let r; try { r = shadow.apply(op); } catch (e) { problems.push(`op ${i} does not apply (${e.message})`); return; }
      if (r.reason || (r.fills && r.fills.length) || !r.rested || BigInt(r.remaining) !== want) problems.push(`op ${i} (${String(op.hash).slice(0, 14)}…) does not rest untouched: ${r.reason || (r.fills && r.fills.length ? `${r.fills.length} fill(s)` : `rests ${r.remaining} of ${want}`)}`);
    });
    shadow.flush();
    const ops = items.map((x) => x.op);
    const bytes = Buffer.byteLength(JSON.stringify(ops));
    if (bytes > GENESIS_MAX) problems.push(`the genesis would be ${bytes} bytes, over L3_GENESIS_MAX_BYTES (${GENESIS_MAX}): re-anchor with carry 'none'`);
    return { ops, shadow, books: engineBooks, partial, bytes, problems };
  }
  /// the genesis boot of `s` (a later generation whose topic is empty): build the plan from the engine's books NOW —
  /// synchronously up to the swap, so no op can land between the picture and the books that replace it — swap every
  /// engine book of the base for the shadow's (the miners' numbering from here on), and seal batch 0.
  async function runGenesis(s, P) {
    const plan = genesisPlan(P.base);
    if (plan.problems.length) { try { plan.shadow.close(); } catch { } const e = new Error(`${s.shard}: the genesis cannot be built — ${plan.problems.slice(0, 3).join('; ')}${plan.problems.length > 3 ? ` (+${plan.problems.length - 3})` : ''}`); e.code = 'L3_GENESIS'; throw e; }
    // the link: the base's own record for THIS shard — or, for an outcome shard its market's LAYOUT SWITCH started (§7.8)
    // and that has no record of its own (a book that had no orders at the switch), the switch's: same parent, same head
    const L0 = P.outcome != null && !byOutcome ? layouts.get(String(P.market)) : null, L = L0 && L0.layout === 'outcome' ? L0 : null;
    const own = gens.get(P.base);
    const ownHere = !!own && Number(own.gen) === P.gen && (typeof own.shard !== 'string' || own.shard === s.shard);
    const e0 = ownHere ? own : (L && Number(L.gen) === P.gen && L.from ? L : (own || {}));
    const parent = (ownHere && typeof own.parent === 'string' && own.parent) || (e0 === L ? L.from : null) || shardName(P.base, P.gen - 1);
    const g = { gen: P.gen, parent, parentIndex: Number.isInteger(e0.parentIndex) ? e0.parentIndex : -1, parentRoot: e0.parentRoot || ZERO32,
      parentFinal: Number.isInteger(e0.parentFinal) ? e0.parentFinal : -1, ops: plan.ops.length, bookHash: plan.shadow.bookHash(), reason: e0.reason || null, at: Date.now() };
    g.root = genesisRootOf(s.shard, g);
    // the swap: the commitment drops the old matchers' leaves and takes the new ones (bookhash mode walks the books anyway)
    const stale = s.deferred.splice(0);                    // already in the engine's book, so already in the picture
    for (const b of plan.books) {
      const old = s.books.has(b) ? b.m.orders() : null;
      const key = `${Number(b.market)}:${Number(b.outcome)}`;
      swapBook(b, plan.shadow.books.get(key));
      // HANDED OVER: out of the shadow before it is closed. Its close() closes every book it still holds, and an
      // in-process native book (L3_NATIVE_SEQ, native-core.js) is FREED by close() — the engine's book would be gone
      // (review r1: every later order on the market threw 'rollbook: no such book'). matcher.js has no close().
      plan.shadow.books.delete(key);
      if (old) { for (const o of old) s.state.commit.cancelled(o.hash); s.state.commit.seed(b.m.orders()); } else s.state.track(b);
    }
    try { plan.shadow.close(); } catch { }                 // only the books nobody took are closed
    s.state.ops = plan.ops.length;
    const { appended } = await s.seq.sealGenesis(plan.ops, g);
    const e = gens.get(P.base);
    if (e && e.shard === s.shard) { Object.assign(e, { state: appended ? 'live' : 'genesis-unlogged', genesisRoot: g.root, carried: plan.ops.length, partial: plan.partial, genesisAt: Date.now() }); saveGens(); }
    gstats.genesis++;
    s.genesis = { root: g.root, ops: plan.ops.length, partial: plan.partial, bytes: plan.bytes, appended, parent: g.parent, parentIndex: g.parentIndex };
    logFn(`[l3rig] ${s.shard}: GENESIS sealed — ${plan.ops.length} resting order(s) carried (${plan.partial} partly filled, with rem), ${plan.books.length} book(s) renumbered as the miners will, link ${g.root.slice(0, 12)}… to ${g.parent} at batch ${g.parentIndex}${stale.length ? `; ${stale.length} op(s) deferred before the picture are in it` : ''}${appended ? '' : ' — THE LOG HAS NOT TAKEN IT YET (it is retried ahead of everything after it)'}`);
  }
  /**
   * regenerate(market, { reason, by, fills, dry, exclude }) — RE-ANCHOR a market on a new shard generation. Per base of
   * the market: stop its sequencer (a bounded flush first), record the new generation in generations.json (the commit:
   * shardOf answers the new name from here), append the SEAL to the old orders topic (signed; retried in the background
   * when the log refuses), and boot the new shard — whose boot runs the genesis (runGenesis). The engine's books of the
   * base are carried as they stand: book.js has already cancelled what it will not carry and moved the old fills out of
   * the root path. `dry`: the plan only. → [{ base, from, to, gen, parentIndex, parentRoot, parentFinal, carried, partial,
   * bytes, problems, sealed, live, genesis, error }]
   */
  async function regenerate(market, { reason = '', by = 'admin', fills = null, dry = false, exclude = null, rules = null, layout = null, outcomes = null } = {}) {
    const m = Number(market); if (!Number.isInteger(m) || m < 0) throw new Error(`regenerate: market ${market}`);
    // RULE-SET (generation.js): a re-anchor keeps the base's rule-set unless `rules` raises it — never lowers it
    const wantRules = rules == null ? null : Number(rules);
    if (wantRules != null && (!Number.isInteger(wantRules) || wantRules < 1 || wantRules > RULES_MAX)) throw new Error(`regenerate: rule-set ${rules} (this build knows 1..${RULES_MAX})`);
    // LAYOUT (§7.8): a switch to one shard per outcome — which may opt the outcome shards into a later rule-set at once
    if (layout != null && layout !== 'market' && layout !== 'outcome') throw new Error(`regenerate: layout ${layout}`);
    if (layout === 'outcome' && !outcomeLayout(m)) return regenerateLayout(m, { reason, by, fills, dry, exclude, outcomes, rules: wantRules });
    if (layout === 'market' && outcomeLayout(m)) throw Object.assign(new Error(`market ${m} is sequenced as one shard per outcome: a market is never merged back into one shard`), { code: 'L3_REGEN_LAYOUT', status: 409 });
    let bases = [...new Set((booksOf ? booksOf() : []).filter((b) => b && Number(b.market) === m).map((b) => baseOf(b.market, b.outcome)))];
    if (!bases.length && !outcomeLayout(m)) bases = [String(m)];
    const out = [];
    for (const base of bases) {
      const from = curShard(base), gen = genOf(base) + 1, to = shardName(base, gen, Math.max(rulesNow(base), wantRules || 1));
      const s = shards.get(from) || null;
      const plan = genesisPlan(base, { exclude }); try { plan.shadow.close(); } catch { }
      const row = { base, from, to, gen, rules: parseShard(to).rules, parentIndex: s ? s.seq.index - 1 : -1, parentRoot: s && s.seq.index > 0 ? s.seq.prevRoot : ZERO32, parentFinal: s ? s.quorum.finalIndex : -1,
        carried: plan.ops.length, partial: plan.partial, bytes: plan.bytes, problems: plan.problems, loaded: !!s, booting: !!(s && s.booting), live: false, sealed: false, genesis: null, error: null };
      if (dry) { out.push(row); continue; }
      if (plan.problems.length) throw new Error(`${from}: the genesis cannot be built — ${plan.problems.slice(0, 3).join('; ')}`);
      if (s && s.booting) throw new Error(`${from} is booting (its log is being replayed): re-anchor it once the boot has finished or failed`);
      // 1. the old sequencer: everything it holds goes out (bounded), then it stops for good in this process
      if (s) {
        if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; }
        try { await Promise.race([s.seq.flush(), new Promise((r) => { const t = setTimeout(r, 10000); t.unref?.(); })]); } catch { }
        try { await s.seq.stop(); } catch { }
        row.parentIndex = s.seq.index - 1; row.parentRoot = s.seq.index > 0 ? s.seq.prevRoot : ZERO32; row.parentFinal = s.quorum.finalIndex;
        if (s.hold && s.hold.timer) { clearTimeout(s.hold.timer); s.hold.timer = null; }
        try { s.sub && (await s.sub.close()); } catch { }
        try { s.state.close(); } catch { }
        if (s.deferred.length) logFn(`[l3rig] ${from}: ${s.deferred.length} op(s) never reached its log; they are in the engine's book, and so in the genesis`);
        if (shards.get(from) === s) shards.delete(from);
        s.sealedBy = to;
      }
      // 2. the commit: generations.json says the base is on `to` (state 'pending' until its genesis is in the log)
      const prev = gens.get(base) || null, at = Date.now();
      const seal = { t: 'seal', shard: to, parent: from, gen, index: row.parentIndex, root: row.parentRoot, final: row.parentFinal, at, sequencer: acct.address, sig: '0x' };
      seal.sig = await signDigest(acct, sealDigestOf({ parent: from, successor: to, index: row.parentIndex, root: row.parentRoot }));
      gens.set(base, { gen, shard: to, parent: from, parentIndex: row.parentIndex, parentRoot: row.parentRoot, parentFinal: row.parentFinal, at, by, reason: String(reason || ''), fills,
        state: 'pending', genesisRoot: null, carried: null, partial: null, seal, sealed: false,
        history: prev ? [...(prev.history || []), { gen: prev.gen, shard: prev.shard, at: prev.at, reason: prev.reason, genesisRoot: prev.genesisRoot }] : [] });
      if (!saveGens()) { if (prev) gens.set(base, prev); else gens.delete(base); throw new Error(`${GEN_FILE} could not be written: nothing is re-anchored (${from} boots again on its next order)`); }
      gstats.regenerated++;
      logFn(`[l3rig] RE-ANCHOR ${from} → ${to} (${reason || 'no reason given'}): its chain ends at batch ${row.parentIndex} (final ${row.parentFinal}); ${plan.ops.length} resting order(s) to carry`);
      // 3. the fence in the log, then 4. the new chain
      row.sealed = await appendSeal(base);
      const ns = shardFor(to);
      if (ns) { try { await ns.ready; } catch { } }
      row.live = !!(ns && ns.seq.ready && ns.live); row.genesis = (ns && ns.genesis) || null; row.error = row.live ? null : (ns && ns.replay && ns.replay.error) || 'the new generation did not boot';
      out.push(row);
    }
    return out;
  }

  /**
   * regenerateLayout(market, { reason, by, fills, dry, exclude, outcomes }) — SWITCH a live market from one shard to ONE
   * SHARD PER OUTCOME BOOK (docs/L3-MINERS.md §7.8). The re-anchor of §7.4 with successors on other bases: the market-wide
   * chain `<m>(.gK)` is flushed, stopped and sealed (the seal names the first outcome shard and lists them all), and each
   * outcome o of the market — every book the engine holds, plus `outcomes` (the market's own outcome count, so a book
   * with no order yet starts on the new layout too) — continues on `<m>-<o>.g<N>` with N above every generation the
   * market or any of its outcome bases has had. Each successor's genesis carries ITS outcome's resting orders and names
   * the market-wide chain as its parent; generations.json records the layout (the commit: shardOf answers the outcome
   * shards from here) and one record per carried base. → rows as regenerate's, one per outcome, each with `outcome`.
   */
  async function regenerateLayout(m, { reason = '', by = 'admin', fills = null, dry = false, exclude = null, outcomes = null, rules = null } = {}) {
    const k = String(m);
    const fromGen = genOf(k), from = curShard(k);
    const held = new Set((booksOf ? booksOf() : []).filter((b) => b && Number(b.market) === m).map((b) => Number(b.outcome)));
    const outs = [...new Set([...held, ...(Array.isArray(outcomes) ? outcomes.map(Number) : [])])]
      .filter((o) => Number.isInteger(o) && o >= 0).sort((a, b) => a - b);
    if (!outs.length) outs.push(0, 1);                   // a market with no book at all: the binary pair
    const gen = Math.max(fromGen, ...outs.map((o) => genOf(`${k}-${o}`))) + 1;
    // RULE-SET (§7.7): the outcome shards keep the highest rule-set the market-wide chain or any outcome base has had, or
    // the one `rules` raises them to — a switch never lowers one (isLayoutParent refuses a parent above its successor)
    const R = Math.max(rulesNow(k), ...outs.map((o) => rulesNow(`${k}-${o}`)), Number(rules) || 1);
    const s = shards.get(from) || null;
    if (s && s.booting && !dry) throw new Error(`${from} is booting (its log is being replayed): switch its layout once the boot has finished or failed`);
    const head = () => ({ parentIndex: s ? s.seq.index - 1 : -1, parentRoot: s && s.seq.index > 0 ? s.seq.prevRoot : ZERO32, parentFinal: s ? s.quorum.finalIndex : -1 });
    const rows = outs.map((o) => {
      const base = `${k}-${o}`, to = shardName(base, gen, R);
      const plan = genesisPlan(base, { exclude, select: (b) => Number(b.market) === m && Number(b.outcome) === o }); try { plan.shadow.close(); } catch { }
      // `noBook`: the engine holds no book of this outcome — nothing to carry, and no /v1/l3/markets row a fleet could
      // follow — so its shard is recorded (generations.json: its genesis links to the switch) but not booted; its first
      // order boots it and runs that genesis then (runGenesis), as an outcome book of a market created with the layout does
      return { base, outcome: o, layout: 'outcome', noBook: !held.has(o), from, to, gen, rules: R, ...head(), carried: plan.ops.length, partial: plan.partial, bytes: plan.bytes, problems: plan.problems, loaded: !!s, booting: !!(s && s.booting), live: false, sealed: false, genesis: null, error: null };
    });
    if (dry) return rows;
    const problems = rows.flatMap((r) => r.problems.map((p) => `${r.to}: ${p}`));
    if (problems.length) throw new Error(`${from}: the genesis cannot be built — ${problems.slice(0, 3).join('; ')}`);
    // 1. the market-wide sequencer: everything it holds goes out (bounded), then it stops for good in this process
    if (s) {
      if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; }
      try { await Promise.race([s.seq.flush(), new Promise((r) => { const t = setTimeout(r, 10000); t.unref?.(); })]); } catch { }
      try { await s.seq.stop(); } catch { }
      if (s.hold && s.hold.timer) { clearTimeout(s.hold.timer); s.hold.timer = null; }
      try { s.sub && (await s.sub.close()); } catch { }
      try { s.state.close(); } catch { }
      if (s.deferred.length) logFn(`[l3rig] ${from}: ${s.deferred.length} op(s) never reached its log; they are in the engine's books, and so in the outcome geneses`);
      if (shards.get(from) === s) shards.delete(from);
      s.sealedBy = rows[0].to;
    }
    const h = head(); for (const r of rows) Object.assign(r, h);
    // 2. the commit: the layout record (with the seal) and one generation record per outcome base
    const at = Date.now(), successors = rows.map((r) => r.to);
    const seal = { t: 'seal', shard: successors[0], successors, layout: 'outcome', parent: from, gen, index: h.parentIndex, root: h.parentRoot, final: h.parentFinal, at, sequencer: acct.address, sig: '0x' };
    seal.sig = await signDigest(acct, sealDigestOf({ parent: from, successor: successors[0], index: h.parentIndex, root: h.parentRoot }));
    const prevL = layouts.get(k) || null, prevG = new Map(rows.map((r) => [r.base, gens.get(r.base) || null]));
    layouts.set(k, { layout: 'outcome', gen, rules: R, from, parent: from, ...h, at, by, reason: String(reason || ''), fills, outcomes: outs, successors, seal, sealed: false });
    for (const r of rows) {
      const prev = prevG.get(r.base);
      gens.set(r.base, { gen, shard: r.to, parent: from, ...h, at, by, reason: String(reason || ''), fills, layout: 'outcome', state: 'pending', genesisRoot: null, carried: null, partial: null, seal: null, sealed: null,
        history: prev ? [...(prev.history || []), { gen: prev.gen, shard: prev.shard, at: prev.at, reason: prev.reason, genesisRoot: prev.genesisRoot }] : [] });
    }
    decided.delete(k);
    if (!saveGens()) {
      if (prevL) layouts.set(k, prevL); else layouts.delete(k);
      for (const [b, prev] of prevG) { if (prev) gens.set(b, prev); else gens.delete(b); }
      throw new Error(`${GEN_FILE} could not be written: the layout is unchanged (${from} boots again on its next order)`);
    }
    gstats.regenerated += rows.length; gstats.layouts = (gstats.layouts || 0) + 1;
    logFn(`[l3rig] LAYOUT ${from} → ${successors.join(' + ')} (${reason || 'no reason given'}): the market-wide chain ends at batch ${h.parentIndex} (final ${h.parentFinal}); ${rows.map((r) => `${r.carried} resting order(s) to carry into ${r.to}`).join(', ')}`);
    // 3. the fence in the log, then 4. the outcome chains — each boot runs its own genesis
    const sealed = await appendSeal(k, layouts);
    for (const r of rows) {
      r.sealed = sealed;
      if (r.noBook) { r.error = null; continue; }
      const ns = shardFor(r.to);
      if (ns) { try { await ns.ready; } catch { } }
      r.live = !!(ns && ns.seq.ready && ns.live); r.genesis = (ns && ns.genesis) || null; r.error = r.live ? null : (ns && ns.replay && ns.replay.error) || 'the new generation did not boot';
    }
    return rows;
  }

  function shardFor(shard) {
    let s = shards.get(shard);
    if (s) return s;
    if (superseded(shard)) return null;           // a sealed generation is never brought back by this rig
    // its rule-set, from the string (generation.js): rule-set 1 is today's quorum exactly; one this build does not know
    // is not booted at all
    const RULES = rulesOf(shard);
    if (!RULES) { logFn(`[l3rig] ${shard}: rule-set ${parseShard(shard)?.rules} is not one this build knows — not booted`); return null; }
    const qThreshold = thresholdFor(RULES, { configured: threshold, n: quorumN() });
    if (RULES.version >= 2 && !quorumN()) logFn(`[l3rig] ${shard}: rule-set 2 wants the BFT threshold of the n miners that may vote, and neither L3_MINERS_ALLOW nor L3_QUORUM_N says n — the configured threshold ${threshold} is used`);
    const rewards = rewardsFromEnv(env);
    const s0 = { closedEpoch: -1 };
    const quorum = createQuorum({
      threshold: qThreshold, rules: RULES.version, miners: allow.length ? allow : null, logger: logFn, rewards, finalDomain: FINAL_DOMAIN,
      onFinal: (f) => {
        stats.finalized++;
        // an epoch's µROLLA can only be closed once every batch in it is final: epoch E covers indices
        // [E·epochBatches, (E+1)·epochBatches − 1], so this index closes everything up to here
        const doneEpoch = epochBatches > 0 ? Math.floor((f.index + 1) / epochBatches) - 1 : -1;
        while (s0.closedEpoch < doneEpoch) {
          const e = ++s0.closedEpoch; const rec = rewards.closeEpoch(e); stats.epochsClosed++;
          logFn(`[l3rig] ${shard} epoch ${e} rewards closed: ${rec.miners} miner(s), ${rec.total} µROLLA, root ${rec.rewardsRoot.slice(0, 12)}…`);
        }
        onFinal && onFinal({ slot: `${shard}#${f.index}`, shard, index: f.index, epoch: f.epoch, fills: f.fills, batch: f.batch, batchRoot: f.batchRoot, votes: f.votes, miners: f.miners, finalSigs: f.finalSigs || [], credit: f.credit, stamps: f.stamps || null });
      },
      onFork: (f) => { stats.forks++; onFork && onFork({ shard, ...f }); },
    });
    // the state the batch commits to is the ENGINE's books, not a shadow of them: the engine did the matching,
    // and a commitment to anything else would be a commitment to a book nobody traded on. `ops` is the shard's
    // op counter, defined exactly as createShardState defines it, so every miner's counter agrees.
    //
    // The commitment is commit-state.js's, in the mode L3_COMMIT names, and in tree mode it is fed by the SAME
    // events a miner's createShardState feeds its tree with — the engine's add result and its cancel — so the
    // sequencer's root is the root a miner replaying the log arrives at. A book joining the shard seeds the tree
    // with its resting orders as they are at that moment (after a restart the engine's replay rebuilt them before
    // anything was sequenced); from then on every mutation of the engine's book is mirrored, sequenced or not.
    const books = new Set();
    const cs = createCommitState({ env, resting: () => [...books].flatMap((b) => b.m.orders()), logger: logFn });
    // THE CHECKPOINT IS TAKEN WHERE THE COMMITMENT IS TAKEN. The sequencer asks for the book commitment at exactly
    // one moment per epoch — synchronously, when the boundary batch closes (closeOpen, or seal for the open batch) —
    // and that is the only moment the engine's books ARE the book the batch commits to: ops keep being applied while
    // the batch waits for its signature and its append. The checkpoint used to be a picture of the books taken in
    // onSealed, after the append had answered (260–300 ms later with the broker in another region). An order that
    // rested in that window failed the file's own check; an add and its cancel, or a post-only order refused as
    // crossing, left the resting set (and so the bookHash) alone while the per-book sequence COUNTERS had moved on —
    // a file that passes every check a miner can make and restores a book whose next order takes the wrong sequence
    // number, i.e. a permanent fillsRoot and bookHash dissent for that miner. 9079b4b made the engine refuse such a
    // file as its own replay base (`opsAt` ≠ `seq`), which on a busy shard was most of them. So the rows and the
    // counters are copied HERE, inside the call that returns the commitment, and onSealed writes that copy.
    const captures = [];          // { bookHash, seq, snap }: taken, not yet written (the batch is being signed and appended)
    function capture(bookHash) {
      if (!cpDir) return;
      captures.push({ bookHash, seq: state.ops, snap: checkpoint.snapshotOfBooks(books, { shard, index: -1, epoch: -1, prevRoot: ZERO32, offset: -1, seq: state.ops, bookHash, commit: cs.mode }) });
      cpStats.captured++;
      if (captures.length > 8) captures.shift();          // boundaries whose batches never reached the log (it is refusing): the newest are the ones a miner wants
    }
    /// the copy taken for this batch: the same commitment at the same op count
    function captured(batch) {
      const i = captures.findIndex((c) => c.bookHash === batch.bookHash && c.seq === Number(batch.seqTo));
      if (i < 0) return null;
      const [c] = captures.splice(i, 1); captures.splice(0, i);      // and anything older than it is behind the log now
      return c.snap;
    }
    const state = {
      ops: 0, get seq() { return this.ops; }, bookHash: () => { const h = cs.root(); capture(h); return h; }, commit: cs,
      /// true when the book was new to the shard (its resting orders were just seeded, this op included)
      track(book) { if (books.has(book)) return false; books.add(book); cs.seed(book.m.orders()); return true; },
      /// one order the engine matched: `result` is the book's add result; without it the taker is looked up
      applied(book, rec, fills, result) {
        if (state.track(book)) return;
        const o = rec.o, user = lower(o.user), me = { hash: rec.hash, user, buy: o.buy, price: o.price };
        if (result) return cs.applied({ fills, rested: result.rested, remaining: result.remaining, seq: result.seq }, me);
        for (const f of fills) cs.filled(f);
        const live = book.m.get(rec.hash); if (live) cs.rested({ ...me, remaining: live.remaining, seq: live.seq });
      },
      /// one cancel: `o` is what the book's cancel() returned (null: it hit nothing); unknown → let the tree say
      cancelled(book, rec, o) { if (state.track(book)) return; if (o !== null) cs.cancelled(rec.hash); },
      close() { cs.close(); },
    };
    const seq = createSequencer({
      shard, state,
      log: { kind: 'deferred', append: async (t, v, o) => (await ready()).append(t, v, o), appendMany: async (t, vs, o) => (await ready()).appendMany(t, vs, o), offset: async (t) => (await ready()).offset(t), range: async (t) => rangeOf(await ready(), t), read: async (t, f, l, o) => (await ready()).read(t, f, l, o) },
      appendBytes: Number(env.L3_APPEND_BYTES || 6 << 20),
      account: acct, batchMs, batchMax, epochBatches, sealMode, lingerMs, logger: logFn, newBook, native: NATIVE_SEQ, nativeBook: NATIVE_SEQ_BOOK,
      onSealed: (batch, _fills, at) => {
        // with the fill count: this rig recorded the batch's fills, and a vote's own `fills` field is not signed —
        // the count is what a vote's finality signature is held to before it can reach attest (quorum.js judgeFinal)
        quorum.announce(batch, { fills: Array.isArray(_fills) ? _fills.length : null });
        // At an epoch boundary the batch carries the book commitment, which makes this the one moment where the
        // engine's books, the index, the epoch, the chain root and the log offset all describe each other. A
        // checkpoint written here is one a joining miner can CHECK rather than trust: the batch is signed by this
        // sequencer and the miners vote on it, so `checkpoint.verifyAgainstLog` can confirm the book from the log
        // alone (see checkpoint.js). Without it a brand-new miner has to re-verify every signature the shard ever
        // took — 19,098 orders on one live shard, hours once a shard has seen millions.
        if (cpDir && batch.bookHash && batch.bookHash !== ZERO32) {
          try {
            // `offset` is where the log SAYS the batch sits (the append's own answer), and failing that the index
            // plus the drift the boot replay measured — never the bare index: 19085's batch 24,479 sits at ~25,007.
            const offset = at && Number.isInteger(at.offset) ? at.offset : Number(batch.index) + (s.drift || 0);
            // `prevRoot` is the root the NEXT batch has to name — this batch's own batchRoot — because that is what a
            // miner does with it: it restores `prevRoot = snap.prevRoot` (miner.js) and checks batch index + 1 against
            // that, exactly as its own checkpoints (written after the batch was applied) let it. This wrote
            // `batch.prevRoot`, the root of index − 1, so EVERY miner that bootstrapped from the venue voted ok:false
            // ("prevRoot … does not follow …") on the very next batch while holding the right book; two of three
            // doing so is a batch that can never reach the threshold. The existing test could not see it: its
            // checkpoint sat on the log's last batch.
            // the books as they stood when the commitment was taken (capture(), above) — not as they stand now. No copy
            // for this batch (nothing takes a commitment without one; a batch sealed by other code might): the live
            // books will do only if no op has been applied since the batch closed, and otherwise nothing is written —
            // the last file stays, which is right and merely older.
            let snap = captured(batch);
            if (!snap) {
              cpStats.uncaptured++;
              if (state.ops !== Number(batch.seqTo)) throw new Error(`no copy of the books was taken at batch ${batch.index}'s commitment and ${state.ops - Number(batch.seqTo)} op(s) have been applied since`);
              snap = checkpoint.snapshotOfBooks(books, { shard, index: -1, epoch: -1, prevRoot: ZERO32, offset: -1, seq: Number(batch.seqTo), bookHash: batch.bookHash, commit: cs.mode });
            }
            Object.assign(snap, { index: Number(batch.index), epoch: Number(batch.epoch), prevRoot: batch.batchRoot, offset, at: Date.now() });
            // what the boot replay checks before it stands on this file (baseFromCheckpoint): the batch it was written
            // at, and the op count the books were at when they were copied — the batch's own seqTo, now, by
            // construction. Extra fields — a miner's checkpoint.read ignores them (checkpoint.verifyAgainstLog uses
            // `batchRoot` to find the right batch of an index on a log that holds two).
            snap.batchRoot = batch.batchRoot; snap.opsAt = Number(snap.seq);
            checkpoint.write(cpDir, shard, snap);
            if (s) s.cpHold = false;                                // a fresh one, written by the code that is running
            cpStats.written++; cpStats.lastIndex = Number(batch.index);
          } catch (e) { cpStats.lastWhy = e.message; logFn(`[l3rig] ${shard}: could not write a checkpoint (${e.message})`); }
        }
      },
      rewardsRoot: () => ({ root: rewards.epochRootOf(s0.closedEpoch), epoch: s0.closedEpoch }),
      onEpoch,
    });
    s = { shard, seq, quorum, sub: null, books, state, rewards, ready: null, failedAt: 0, failures: 0, retryIn: 0, rearm: null, booting: false, live: false, deferred: [], reconcile: null, replay: null, drift: 0, cpHold: false, reannouncing: null, hold: null, voters: new Map(), get closedEpoch() { return s0.closedEpoch; } };
    // THE QUORUM IS HELD THROUGH THE REPLAY. Outside one, a quorum tracks only the newest L3_QUORUM_PENDING batches
    // above finalIndex (quorum.js bound()) — a halted shard used to hold every batch since its halt, 233,712 slots
    // on this engine. But a boot announces the shard's history since the last attestation FIRST and reads the votes
    // topic only then, so for a while all of it is legitimately pending: bounded, the batches the votes are about to
    // finalize would be dropped before their votes were read. The hold ends when both are done — the votes topic has
    // been read up to where it stood at boot, and the batches from before the replay's base (reannounceLater) are
    // in — and what is STILL pending then is a backlog no vote in the log completes; that is bounded.
    const releaseHold = (why) => {
      const h = s.hold; if (!h || !(h.votes && h.announced) && why !== 'timeout') return;
      if (h.timer) clearTimeout(h.timer);
      s.hold = null; quorum.hold(false);
      const q = quorum.status();
      if (why === 'timeout' || q.hole) logFn(`[l3rig] ${shard}: the quorum's replay hold is over (${why})${q.hole ? ` — finality is at ${q.finalIndex} and batches ${q.hole.from}..${q.hole.to} are no longer tracked: what the log's votes could not finalize is not held` : ''}`);
    };
    shards.set(shard, s);
    // resume the chain from the log — the tail fixes index, epoch and prevRoot — then listen for the miners'
    // votes. The promise is kept so a caller can await the first order of a new market instead of having it
    // settle unsequenced: a batch index cannot be handed out before the log says where the chain is. A boot that
    // fails marks the shard; prepare() re-arms it once its wait has passed, and so does a timer (see the catch).
    s.boot = async () => {
      s.booting = true;
      if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; }
      let release = null, down = false;                   // down: the log itself could not be opened (not a fault of this shard's log)
      try {
        let impl;
        try { impl = await ready(); } catch (e) { down = true; throw e; }
        release = await bootSlot(s, impl);                // at most L3_BOOT_CONCURRENCY logs are replayed at once, the best-ranked first
        if (stopping || shards.get(shard) !== s) { down = true; throw new Error('the rig is stopping'); }
        // SHARD GENERATIONS (docs/L3-MINERS.md §7.4). A base that has moved on (generations.json, or the broker's topics
        // read when the log opened) is not booted here: what was deferred goes to the generation that is live.
        if (superseded(shard)) { handOver(s, shardOf(...marketOutcomeOf(shard)), 'a later generation is live'); return s; }
        const SHARD = parseShard(shard);
        let genesis = false;
        if (SHARD && SHARD.gen > 1) { const r0 = await rangeOf(impl, seq.topic); genesis = r0.high === 0 && r0.low === 0; }
        // the log's own replay of the shard: the chain's tail, and the book the miners hold — the engine's books are
        // reconciled with it, and renumbered as it, before the first new op is sequenced (see reconcile). EXACT, or
        // it throws and the shard stays down (see replayLog): `s.replay` says how it went either way.
        s.replay = { attempts: (s.replay ? s.replay.attempts : 0) + 1 };
        // Where finality has to resume, when the caller still needs batches from before the log's tail (see
        // resumeFrom). Asked BEFORE the replay, so that the replay's own pass keeps those batches for the quorum
        // (without their ops) instead of the log being read a second time for them.
        let want = null, shadow, tail, from;
        if (genesis) {
          // A LATER GENERATION WHOSE TOPIC IS EMPTY: its batch 0 is the genesis. This is the re-anchor's own boot, and
          // also the heal of a crash between generations.json and the genesis append (the engine's book, replayed from
          // its journal, is what is carried). Nothing is read from the parent's log: a poisoned or trimmed parent
          // cannot block its successor.
          s.replay.base = 'genesis'; s.replay.exact = true;
          await impl.ensureTopic(seq.topic); await impl.ensureTopic(votesTopic(shard));
          await seq.resume(null, { retries: REPLAY_RETRIES, retryMs: REPLAY_RETRY_MS });
          if (stopping || shards.get(shard) !== s) { down = true; throw new Error('the shard was let go while it booted'); }
          shadow = { announce: [], covered: 0, last: null }; tail = 0; from = 0;
          if (s.hold && s.hold.timer) clearTimeout(s.hold.timer);
          s.hold = { votes: false, announced: true, target: null, timer: null }; quorum.hold(true);
          quorum.start(0);
          s.drift = 0;
          await runGenesis(s, SHARD);
          s.live = true;
          // what arrived while the genesis was being signed and appended was applied to the carried book: it follows
          for (const d of s.deferred.splice(0)) { s.state.ops++; stats.records++; seq.record(d.op, d.fills); }
        } else {
        if (resumeFrom) { try { const r = await resumeFrom(shard); if (r != null && Number.isFinite(Number(r))) want = Math.max(0, Number(r)); } catch (e) { logFn(`[l3rig] resumeFrom(${shard}) failed: ${e.message}`); } }
        shadow = await replayLog(impl, seq.topic, shard, s.replay, { want, mode: state.commit.mode });
        // A chain that was SEALED — a seal record in its log, signed by this sequencer (the replay's own pass sees it) —
        // is not resumed: an index handed out after the seal would be a second chain beside the successor. The base
        // adopts the successor (generations.json was lost, or is older than the log).
        const seal = shadow.sealed ? verifiedSeal(shadow.sealed, shard) : null;
        if (seal) { try { shadow.state.close(); } catch { } s.replay.state = 'sealed'; noteGeneration(seal.shard, 'seal'); handOver(s, seal.shard, `its log holds a seal naming ${seal.shard}`); return s; }
        tail = shadow.last ? Number(shadow.last.index) + 1 : 0;
        if (stopping || shards.get(shard) !== s) { down = true; throw new Error('the shard was let go while it replayed (re-anchored)'); }
        // resume() reads the log's tail itself and refuses to continue from anything else (a tail that moved while
        // this replay ran: the old machine of a rolling deploy still sealing). It has the replay's retry budget: one
        // record read after a whole log must not be what throws the whole log away.
        await seq.resume(shadow.last, { retries: REPLAY_RETRIES, retryMs: REPLAY_RETRY_MS,
          onRetry: (e, k) => { stats.replayRetries++; s.replay.retries = (s.replay.retries || 0) + 1; if (e && e.code === 'L3_SHORT_READ') stats.shortReads++; logFn(`[l3rig] ${seq.topic}: ${e.message} — reading the tail again (${k} of ${REPLAY_RETRIES})`); } });
        // ---- FROM HERE TO `s.live = true` NOTHING AWAITS. ----
        // The quorum's floor is set only now, when the sequencer has ACCEPTED the tail: it used to be set before
        // resume(), which can throw (L3_TAIL_MOVED), and start() moves a floor once — the retry then found "the
        // quorum already ran", announced nothing below the new tail, and in-order finality waited for good on the
        // batches that had landed between the two attempts. And it is still set before anything can be sealed: the
        // sequencer is ready as of the line above, but record() defers every op until `s.live` (below), so the
        // reconcile's own batch cannot be announced ahead of the floor (deploy 83: finality waited for batch 0).
        // The miner side does the same (quorum.start(index + 1) after its replay).
        if (stopping || shards.get(shard) !== s) { down = true; throw new Error('the shard was let go while it resumed (re-anchored)'); }
        from = want == null ? tail : Math.min(tail, want);
        if (s.hold && s.hold.timer) clearTimeout(s.hold.timer);
        s.hold = { votes: false, announced: true, target: null, timer: null }; quorum.hold(true);
        const floor = quorum.start(from);
        if (floor !== from - 1) logFn(`[l3rig] ${shard}: the quorum already ran (finalIndex ${floor}); its floor is not moved to ${from - 1}`);
        // a new batch lands one record after the tail, so its offset is its index plus this — measured, not assumed
        s.drift = shadow.last ? shadow.lastOffset - Number(shadow.last.index) : 0;
        // the shard's op counter continues the log's: every miner counts the same ops. A replay that is not exact
        // cannot say what the log's count is; the sequencer's own last label is then the only number there is
        s.state.ops = shadow.exact === false && shadow.last ? Number(shadow.last.seqTo) : shadow.state.seq;
        reconcile(s, shadow);
        s.live = true;
        settleCheckpoint(s, shadow);
        // The batches finality still needs, from the replay's own pass: canonical, in order, already chain-checked.
        // Told to the quorum a slice at a time — with nothing attested that is a shard's whole history, and the
        // event loop is every other shard's too. The shard is live meanwhile: a batch sealed now is announced by
        // onSealed ahead of some of these, which the quorum takes in any order (finality itself is in order).
        let announced = 0; const hist = shadow.announce || []; shadow.announce = null;
        for (let i = 0; i < hist.length && !stopping; i++) {
          if (Number(hist[i].index) >= from) { quorum.announce(hist[i]); announced++; }
          if ((i & 255) === 255) await new Promise((r) => setImmediate(r));
        }
        s.replay.announced = announced;
        if (from < tail) logFn(`[l3rig] ${shard}: re-announced ${announced} batch(es) from index ${Math.max(from, shadow.covered)} (log at ${tail}) for finality after restart${from < shadow.covered ? ` — batches ${from}..${shadow.covered - 1} lie before what the replay read and follow in the background` : ''}`);
        if (s.replay.branched) logFn(`[l3rig] ${shard}: THIS SHARD'S LOG HOLDS TWO CHAINS (${s.replay.abandoned} abandoned batch(es)). The engine continues the chain that ends at the log's last record; a miner as deployed keeps the FIRST batch it saw of every index (miner.js: index <= held is skipped), so it holds the other chain and will not vote for these batches. The shard is sequenced but will NOT finalize, and under a root nothing on it settles from an attested batch, until the miners are changed or the market is moved to a fresh shard (docs/L3-MINERS.md §7.2)`);
        }
        // This shard OWNS its two topics, so it is the only thing that may create them: log.js made every reader
        // pure, because a reader that creates on subscribe resurrects a topic that was deleted when its market
        // resolved — empty, and still holding the broker's per-topic floor. The votes topic has no writer until a
        // miner votes, so without this explicit create the subscribe below would find nothing on a fresh shard.
        await impl.ensureTopic(seq.topic);
        await impl.ensureTopic(votesTopic(shard));
        // where the votes topic ends NOW: the hold is released when the subscription has delivered up to there. A
        // topic that cannot say is given L3_QUORUM_HOLD_MS — a hold that never ends is the unbounded tracker again.
        const hold = s.hold;
        try { const vr = await rangeOf(impl, votesTopic(shard)); hold.target = vr.high; if (vr.high <= vr.low) hold.votes = true; }
        catch (e) { logFn(`[l3rig] ${shard}: cannot tell where the votes topic ends (${e.message}); the quorum's replay hold ends in ${Math.round(HOLD_MS / 1000)} s`); }
        if (hold.target == null) { hold.timer = setTimeout(() => { if (s.hold === hold) releaseHold('timeout'); }, HOLD_MS); hold.timer.unref?.(); }
        s.sub = await impl.subscribe(votesTopic(shard), 0, async ({ offset, value }) => {
          let r = null;
          try { r = await quorum.vote(value); } catch (e) { logFn(`[l3rig] vote rejected: ${e.message}`); }
          noteVoter(s, value, r);
          try { noteCaps(value, shard); } catch { }
          if (s.hold === hold && !hold.votes && hold.target != null && Number(offset) >= hold.target - 1) { hold.votes = true; releaseHold('the votes topic is read'); }
        }, { create: true });
        s.failedAt = 0; s.failures = 0; s.retryIn = 0;
        // what finality needs from BEFORE the replay's base (a checkpoint): read in the background, with its own
        // retries. The shard is ready without it and a failure there is not a failed boot — it serves finality alone.
        if (from < tail && from < shadow.covered) { hold.announced = false; s.reannouncing = reannounceLater(s, shadow, from, shadow.covered).then((info) => { hold.announced = true; if (s.hold === hold) releaseHold('the earlier batches are announced'); return info; }); }
        if (s.hold === hold) releaseHold('the votes topic is read');
      } catch (e) {
        // How long until it is tried again. The log itself down: L3_LOG_RETRY_MS, as ever (ready() has its own gate).
        // A read that came back short, a tail that moved: the wait doubles from there, so a broker that cannot
        // deliver is not asked for the same log every thirty seconds by every shard at once. A fault no retry cures
        // — a chain with a link missing, a log retention emptied — waits the maximum: it needs an operator, and
        // until one comes each attempt costs a read of the log up to the fault.
        const settled = !down && e && (e.code === 'L3_CHAIN' || e.code === 'L3_LOG_EMPTIED');
        // A log that is GONE while this rig knows it existed is a fault on a live market — and the ordinary state of
        // a RETIRED one: its market finished, its quorum finalised every index, and the sweep dropped both topics
        // (before 2026-11-29 it left the checkpoint behind; under a root the chain's nextIndex says the same for
        // good). book.js prepares every book it has a journal for whenever fills are staged, finished markets
        // included, so those shards come through here at every engine start. The chain decides which it is: finished
        // → the shard is let go, quietly, with nothing re-armed and nothing sealed (it used to boot at index 0 and
        // bring its topics back empty); not finished, or not known yet → it is down, and tried again like any other.
        if (!down && e && e.code === 'L3_LOG_VANISHED' && typeof retirableOf === 'function') {
          let finished = null; try { finished = await retirableOf(marketOfShard(shard)); } catch { }
          if (finished === true) {
            if (s.replay) { s.replay.state = 'retired'; s.replay.error = null; s.replay.code = null; }
            stats.replayFailures = Math.max(0, stats.replayFailures - 1); rstats.gone = (rstats.gone || 0) + 1;
            if (cpDir) { try { checkpoint.remove(cpDir, shard); } catch { } }
            if (shards.get(shard) === s) shards.delete(shard);
            try { await seq.stop(); } catch { } try { state.close(); } catch { }
            return s;
          }
        }
        if (!down) { s.failures++; stats.bootFailures++; }
        s.failedAt = Date.now();
        s.retryIn = down ? retryMs : settled ? Math.max(retryMs, BOOT_RETRY_MAX) : Math.min(Math.max(retryMs, BOOT_RETRY_MAX), retryMs * 2 ** Math.min(20, Math.max(0, s.failures - 1)));
        logFn(`[l3rig] shard ${shard} not ready: ${e.message} — next attempt in ${Math.ceil(s.retryIn / 1000)} s${settled ? ' (this is not a fault a retry cures: it needs an operator)' : ''}`);
        if (s.replay) { if (!s.replay.error) s.replay.error = e.message; s.replay.code = (e && e.code) || null; s.replay.failures = s.failures; s.replay.retryInMs = s.retryIn; if (settled && !s.replay.state) s.replay.state = 'broken'; }
        // Re-armed by a TIMER as well as by the next order: under a root an order on a shard that is down is refused,
        // and a shard nobody can trade on receives no order to re-arm it.
        // (a moment AFTER the wait, so that it does not arrive a millisecond before ready()'s own gate opens and be turned away)
        if (BOOT_REARM && !stopping) { s.rearm = setTimeout(() => { s.rearm = null; if (!stopping && shards.get(shard) === s && !(s.seq.ready && s.live) && !s.booting) s.ready = s.boot(); }, s.retryIn + 25); s.rearm.unref?.(); }
      }
      finally { if (release) release(); s.booting = false; }
      return s;
    };
    s.ready = s.boot();
    return s;
  }
  /// The rig's checkpoint for a shard, judged by the boot replay that has just passed its batch.
  ///   the replay holds that book  → the file is right, and is brought up to date if it predates 2026-11-29: the
  ///                                 offset the batch really sits at, the batch's own root as `batchRoot` and as
  ///                                 `prevRoot` (see onSealed) — so the venue stops serving a file whose next batch
  ///                                 every miner would dissent on, without waiting for the next epoch boundary;
  ///   the replay holds another    → the file is NOT the book of that batch (its counters had moved on when it was
  ///                                 taken, or it was written on another numbering of the log) and it is WITHHELD:
  ///                                 checkpointOf() answers null until this rig writes the next one. A miner that
  ///                                 asks then replays the log, which is what it does without a checkpoint.
  ///   the replay did not pass it  → nothing is known; the file is served as before.
  function settleCheckpoint(s, shadow) {
    if (!cpDir || !shadow.cp) return;
    try {
      const snap = checkpoint.read(cpDir, s.shard);
      if (!snap || Number(snap.index) !== shadow.cp.index) return;
      if (shadow.cp.agrees) {
        s.cpHold = false;
        if (snap.batchRoot !== shadow.cp.batchRoot || snap.prevRoot !== shadow.cp.batchRoot || Number(snap.offset) !== shadow.cp.offset) {
          checkpoint.write(cpDir, s.shard, { ...snap, prevRoot: shadow.cp.batchRoot, batchRoot: shadow.cp.batchRoot, offset: shadow.cp.offset });
          cpStats.upgraded++;
          logFn(`[l3rig] ${s.shard}: the checkpoint at batch ${snap.index} is the book the replay holds there — brought up to date (offset ${shadow.cp.offset}, the batch's own root)`);
        }
      } else {
        s.cpHold = true; cpStats.withheld++;
        logFn(`[l3rig] ${s.shard}: the checkpoint at batch ${snap.index} is NOT the book the replay holds at that batch — it is withheld from miners until the next one is written`);
      }
    } catch (e) { logFn(`[l3rig] ${s.shard}: could not settle the checkpoint (${e.message})`); }
  }
  /// reannounce() until it succeeds, backing off; never fails the boot. Its counters are `replay.reannounce`.
  function reannounceLater(s, shadow, from, upto) {
    const info = { from, upto, announced: 0, attempts: 0, retries: 0, state: 'pending', error: null };
    s.replay.reannounce = info;
    return (async () => {
      for (let wait = Math.max(1, retryMs); ; wait = Math.min(Math.max(retryMs, BOOT_RETRY_MAX), wait * 2)) {
        if (stopping || shards.get(s.shard) !== s) { info.state = 'stopped'; return info; }
        info.attempts++; info.retries = 0;
        let release = null;
        try {
          const impl = await ready();
          release = await bootSlot();
          if (stopping || shards.get(s.shard) !== s) { info.state = 'stopped'; return info; }
          info.announced = await reannounce(impl, s, shadow, from, upto, info);
          info.state = 'done'; info.error = null;
          logFn(`[l3rig] ${s.shard}: re-announced ${info.announced} batch(es) of ${from}..${upto - 1} from before the replay's base, for finality after restart`);
          return info;
        } catch (e) { info.error = e.message; logFn(`[l3rig] ${s.shard}: could not re-announce batches ${from}..${upto - 1} (${e.message}) — finality on this shard waits for them; trying again in ${Math.ceil(wait / 1000)} s`); }
        finally { if (release) release(); }
        await new Promise((r) => { const t = setTimeout(r, wait); t.unref?.(); });
      }
    })();
  }

  // Armed at construction, NOT on the first order. It used to wait for prepare(), and that dependency is backwards:
  // the sweep exists to clear a broker so crowded that shards cannot boot, and a shard that cannot boot is exactly
  // the state in which no order gets far enough to arm anything. Cleanup must not depend on the traffic the mess is
  // preventing. sweepRetired() opens the log itself, so it needs nothing from a shard.
  let rtimer = null;
  const armRetirement = () => {
    if (rtimer || !RETIRE || typeof retirableOf !== 'function') return;
    rtimer = setInterval(() => { sweepRetired().catch(() => { }); }, RETIRE_MS); rtimer.unref?.();
    setTimeout(() => { sweepRetired().catch(() => { }); }, 60000).unref?.();
  };

  armRetirement();   // see the note above: not on the first order
  return {
    get log() { return logImpl; },
    threshold, ready,
    /// run the retirement sweep now; its counters are in status().retirement
    retire: () => sweepRetired(),
    /// the live shard map, so a test can pin each clause of the retirement proof against a shard it controls
    shardsForTest: () => shards,
    /// arm the retirement timer (the constructor does this; exposed so a test can keep it off)
    armRetirement,
    /// make the shard for this book exist and be resumed. The engine awaits this once per market, before its
    /// first order is matched, so no fill is ever matched into a shard that cannot tell it which batch it is in.
    async prepare(book, opts = null) {
      if (stopping) return null;
      const urgent = !!(opts && opts.order);              // an order is waiting on this shard: its boot goes first (THE BOOT ORDER)
      // the log's first opening reads the broker's topics for shard generations (discover): a name is resolved after it
      try { await ready(); } catch { }
      // twice at most: a boot that meets a seal hands the market to the generation that is live, and the order waits for that
      for (let k = 0; k < 2; k++) {
        const name = shardOf(book.market, book.outcome);
        const s = shardFor(name); if (!s) return null;
        s.state.track(book);
        if (urgent && !(s.seq.ready && s.live) && !s.urgentAt) { s.urgentAt = Date.now(); scheduleGrant(); }
        if (!(s.seq.ready && s.live) && !s.booting && s.failedAt && Date.now() - s.failedAt >= (s.retryIn || retryMs)) s.ready = s.boot();   // the log may be back
        // An order waits for a boot that is about to finish — a new market's is one range() of an empty log — and NOT
        // for one that is replaying a long log or queued behind others: this is an HTTP request held open, and under
        // a root it is refused either way ("not ready, try again"). Without a root it is taken and its op deferred.
        if (!(s.seq.ready && s.live)) {
          let t = null;
          try { await Promise.race([s.ready, new Promise((r) => { t = setTimeout(r, PREPARE_WAIT_MS); })]); } catch {}
          if (t) clearTimeout(t);
        }
        if (s.seq.ready && s.live && shards.get(name) === s) return s.shard;
        if (shardOf(book.market, book.outcome) === name) return null;
      }
      return null;
    },
    /// the engine's hooks: one matched order, or one cancel, goes into the log. `rec` is book.js's order record,
    /// `fills` are the fills the engine's own book produced and `result` its add result (what rested, and under
    /// which sequence number — the commitment needs it; without it the book is asked). Returns the slot the fills
    /// belong to, or null when the log is not up yet (the caller then settles them as it does today).
    record(book, rec, fills = [], result = undefined) {
      if (stopping) { stats.skipped++; return null; }
      const s = shardFor(shardOf(book.market, book.outcome));
      if (!s) { stats.skipped++; return null; }
      s.state.applied(book, rec, fills, result);                 // the commitment mirrors the engine's book, sequenced or not
      const op = { t: 'add', hash: rec.hash, market: book.market, outcome: book.outcome, order: serializeL3Order(rec.o), sig: rec.sig, signer: lower(rec.signer || rec.o.user), at: rec.at || Date.now() };
      // the log not resumed yet: the op is already in the engine's book, so it is kept and sequenced — in order —
      // the moment the shard is up (reconcile); its fills settle as today (null slot). An op dropped here used to
      // leave the engine's book and the miners' apart for good.
      s.lastOpAt = op.at;
      if (!s.seq.ready || !s.live || s.deferred.length) { s.deferred.push({ op, fills }); return null; }
      s.state.ops++;
      stats.records++;
      return s.seq.record(op, fills);
    },
    recordCancel(book, rec, by = 'user', cancelled = undefined) {
      if (stopping) { stats.skipped++; return null; }
      const s = shardFor(shardOf(book.market, book.outcome));
      if (!s) { stats.skipped++; return null; }
      s.state.cancelled(book, rec, cancelled);
      const op = { t: 'cancel', hash: rec.hash, market: book.market, outcome: book.outcome, user: lower(rec.o.user), by, at: Date.now() };
      s.lastOpAt = op.at;
      if (!s.seq.ready || !s.live || s.deferred.length) { s.deferred.push({ op, fills: [] }); return null; }
      s.state.ops++;
      stats.records++;
      return s.seq.record(op, []);
    },
    /// force a seal on every shard (used by tests and by a graceful shutdown)
    async flush() { for (const s of shards.values()) await s.seq.flush(); },
    shard(shard) { return shards.get(shard) || null; },
    /// the sorted finality signatures a finalized batch has now (quorum.js finalSigsOf), or null
    finalSigsOf(shard, index) { const s = shards.get(String(shard)); return s ? s.quorum.finalSigsOf(index) : null; },
    /// The latest checkpoint this rig wrote for a shard — the book at a finalised epoch boundary, which a joining
    /// miner can check against the log instead of taking anyone's word for it (checkpoint.verifyAgainstLog).
    /// null too for a shard whose boot replay found the file is NOT the book of its batch (settleCheckpoint).
    checkpointOf(shard) { if (!cpDir) return null; const s = shards.get(String(shard)); return s && s.cpHold ? null : checkpoint.read(cpDir, String(shard)); },
    get checkpointDir() { return cpDir; },
    /// The miners whose votes count for this venue (L3_MINERS_ALLOW). Published on /v1/l3/markets so a fleet can
    /// divide the shards between them at a FIXED replication factor instead of every miner running every shard —
    /// which is what makes a new miner add throughput rather than another copy of the same work (assign.js).
    minersAllow() { return allow.map((a) => String(a).toLowerCase()); },
    /// every op this rig has sequenced, across every shard. Sampled over time it is the venue's order rate, which
    /// is what decides how many replicas the fleet can afford (assign.js replicasFor).
    opsTotal() { let n = 0; for (const [, sh] of shards) { try { n += Number(sh.seq.status().ops) || 0; } catch { } } return n; },
    shardCount() { return shards.size; },
    /// per shard, per miner: the newest vote the quorum accepted (see noteVoter) — { at, index, build, ok, votes, dissents }
    voters() { const out = {}; for (const [k, s] of shards) out[k] = votersOf(s); return out; },
    /// SHARD GENERATIONS (docs/L3-MINERS.md §7.4): the shard a book is sequenced in NOW, the base it belongs to, the
    /// generation record of a shard's base (or null at generation 1), the re-anchor itself, a generation learnt from
    /// elsewhere (the engine's journal), and who of the miners follows generations
    shardOf, baseOf, regenerate,
    generationOf(shard) { const p = parseShard(shard); return p ? gens.get(p.base) || null : null; },
    /// PER-MARKET LAYOUT (docs/L3-MINERS.md §7.8): 'outcome' when the market is sequenced as one shard per outcome book,
    /// 'market' otherwise; the switch record (null for the global switch or a market-wide market)
    layoutOf: (market) => (outcomeLayout(market) ? 'outcome' : 'market'),
    layoutRecord: (market) => layouts.get(String(Number(market))) || null,
    /// how the miners took a new generation's genesis (batch 0) so far: 'final' (the threshold agreed), 'refused' (so
    /// many dissented that the threshold can no longer be reached, or the quorum halted on it — `dissent` carries each
    /// miner's own why and cause), 'waiting' (not decided yet; `agree`/`dissent` are what has arrived), or 'unknown'
    /// (the shard is not loaded here). POST /v1/l3/regenerate waits on this: its `ok` is the genesis finalizing, not
    /// the genesis being appended.
    genesisVerdict(shard) {
      const s = shards.get(String(shard));
      if (!s) return { state: 'unknown', agree: 0, dissent: [], need: threshold, why: `${shard} is not loaded in this rig` };
      const q = s.quorum, at = q.at(0) || { agree: [], dissent: [] };
      const seen = new Map();
      for (const d of [...q.forks(), ...q.dissents()]) if (Number(d.index) === 0 && d.miner && !seen.has(lower(d.miner))) seen.set(lower(d.miner), { miner: lower(d.miner), why: d.minerWhy || d.why || null, cause: d.cause || null, build: d.build || null });
      const dissent = at.dissent.map((m) => seen.get(lower(m)) || { miner: lower(m), why: null, cause: null, build: null });
      const need = Number(q.threshold) || threshold;   // the shard's own (rule-set 2: the BFT size)
      const out = { agree: at.agree.length, dissent, need, rules: q.rules || 1 };
      if (Number(q.finalIndex) >= 0) return { state: 'final', ...out, why: null };
      const left = allow.length ? allow.length - dissent.length : Infinity;
      if (q.halted || left < need) return { state: 'refused', ...out, why: dissent.length ? `${dissent.length} miner(s) refused the genesis: ${[...new Set(dissent.map((d) => d.why || d.cause || 'roots differ'))].slice(0, 3).join('; ')}` : 'the quorum halted on the genesis' };
      return { state: 'waiting', ...out, why: null };
    },
    noteGeneration: (shard, how = 'journal') => noteGeneration(shard, how),
    capsReport() {
      const miners = [...caps.entries()].map(([miner, c]) => ({ miner, gen: c.gen, rules2: !!c.rules2, at: c.at, build: c.build, shard: c.shard }));
      const roster = allow.length ? allow.map(lower) : miners.map((x) => x.miner);
      const aware = roster.filter((a) => caps.get(a) && caps.get(a).gen);
      const rules2 = roster.filter((a) => caps.get(a) && caps.get(a).rules2);
      const layoutAware = roster.filter((a) => caps.get(a) && caps.get(a).layout);
      return { threshold, aware: aware.length, awareMiners: aware, rules2: rules2.length, rules2Miners: rules2, rules2Threshold: thresholdFor(rulesOf('0.g2.r2'), { configured: threshold, n: quorumN() }), layout: layoutAware.length, layoutMiners: layoutAware, unknown: roster.filter((a) => !caps.has(a)), miners };
    },
    status() {
      const out = { log: logImpl ? logImpl.kind : logDown.at ? 'unavailable' : 'starting', logError: logDown.error, logAttempts: logDown.attempts, dir: logImpl?.dir || null, threshold, ...stats, shards: {} };
      let branched = 0, inexact = 0, down = 0;
      for (const [k, s] of shards) {
        out.shards[k] = { sequencer: s.seq.status(), quorum: s.quorum.status(), rewardsEpochClosed: s.closedEpoch, deferred: s.deferred.length, reconcile: s.reconcile, replay: s.replay, voters: votersOf(s),
          boot: { live: s.live, booting: s.booting, failures: s.failures, retryInMs: s.retryIn, nextAttemptAt: s.failedAt && s.retryIn ? new Date(s.failedAt + s.retryIn).toISOString() : null, checkpointWithheld: s.cpHold, quorumHeld: !!s.hold } };
        if (s.replay && s.replay.branched) branched++; if (s.replay && s.replay.exact === false) inexact++; if (!s.live && !s.booting) down++;
      }
      // shards whose log holds two chains (they are sequenced and will not finalize with the miners as deployed),
      // shards whose replay was not exact (their matchers were kept), shards that are down
      out.branchedShards = branched; out.inexactShards = inexact; out.downShards = down;
      out.boots = { concurrency: BOOT_CONCURRENCY, urgentExtra: URGENT_EXTRA, running: bootQ.running, queued: bootQ.waiting.length, peak: bootQ.peak, queuedPeak: bootQ.queuedPeak, urgentGranted: bootQ.urgent, sizeProbes: bootQ.probes, order: bootQ.order.slice(-20), hints: hints.size, hintsAt, prepareWaitMs: PREPARE_WAIT_MS, retryMaxMs: BOOT_RETRY_MAX, rearm: BOOT_REARM };
      out.retirement = { enabled: RETIRE && typeof retirableOf === 'function', everyMs: RETIRE_MS, perRun: RETIRE_PER_RUN, ...rstats };
      out.checkpoints = { dir: cpDir, ...cpStats };
      // the bases on a later generation (the seal record's signature left out: it is in the parent's log)
      out.generations = { file: GEN_FILE, ...gstats, shards: Object.fromEntries([...gens].map(([b, e]) => [b, { ...e, seal: e.seal ? { index: e.seal.index, root: e.seal.root, at: e.seal.at } : null }])),
        layouts: Object.fromEntries([...layouts].map(([m, e]) => [m, { ...e, seal: e.seal ? { index: e.seal.index, root: e.seal.root, at: e.seal.at } : null }])) };
      out.caps = (() => { const vs = [...caps.values()]; return { aware: vs.filter((c) => c.gen).length, layout: vs.filter((c) => c.layout).length, seen: caps.size }; })();
      return out;
    },
    async stop() {
      stopping = true;
      if (rtimer) { clearInterval(rtimer); rtimer = null; }
      for (const s of shards.values()) { if (s.rearm) { clearTimeout(s.rearm); s.rearm = null; } if (s.hold && s.hold.timer) { clearTimeout(s.hold.timer); s.hold.timer = null; } }
      // the next boot's order (THE BOOT ORDER), from what this run saw — before the shards are let go
      if (htimer) clearInterval(htimer);
      if (shards.size) saveHints();
      if (grantArmed) { clearImmediate(grantArmed); grantArmed = null; }
      // boots still waiting for a slot are let through: each sees `stopping` and ends
      for (const w of bootQ.waiting.splice(0)) { bootQ.running++; let done = false; w.resolve(() => { if (done) return; done = true; bootQ.running--; }); }
      for (const s of shards.values()) { try { await s.seq.stop(); } catch {} try { s.sub && (await s.sub.close()); } catch {} try { s.state.close(); } catch {} }
      shards.clear();
      if (logImpl) { try { await logImpl.close(); } catch {} }
    },
  };
}
