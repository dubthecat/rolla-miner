// engine/l3/miner/quorum.js — votes in, finality out, and the fork detector that stops settlement.
//
// A batch is FINAL when at least `threshold` distinct miners have published a vote whose batchRoot equals the
// sequencer's. Because batchRoot commits to shard, epoch, index, the sequence range, prevRoot, ordersRoot,
// fillsRoot and bookHash (merkle.js), that one comparison means they agree about every order, every fill and —
// at epoch boundaries — the book those fills left behind.
//
// Finality is IN ORDER: `finalIndex` advances only through contiguous finalized batches. The batch chain is a
// hash chain, so settling batch n while n−1 is disputed would settle fills whose preconditions are in doubt.
// One stuck batch stalls settlement behind it, by design.
//
// Five fork conditions, all detected without asking anyone (docs/L3-MINERS.md §3):
//   * a vote's batchRoot differs from the sequencer's                       → dissent (absorbed while the quorum
//     can still reach `threshold` without it: that is what a quorum IS)
//   * a dissent that leaves too few miners to reach the threshold           → fork
//   * two miners disagree with each other                                  → fork
//   * one miner votes twice for one index with different roots              → equivocation; its votes stop counting
//   * a batch's prevRoot is not the previous batch's batchRoot              → the log was spliced or rewritten
//   * forks reach `haltAfter` (default 1)                                   → HALT: finality stops, nothing settles
//
// Halting, not slashing, is the first response: nothing is lost by stopping (funds are in the desk, the AMM book
// keeps quoting), everything is lost by settling a disputed fill. The slashing evidence is kept here — both
// signed claims — for the on-chain arbiter that does not exist yet (§9.2).
//
// WHAT IT HOLDS IS BOUNDED (2026-11-29). A quorum that cannot advance used to keep one slot — the header and every
// miner's vote, ~4.6 KB — for every batch sealed after the one it was stuck on, for the life of the process: prune()
// only ever dropped slots at or below finalIndex. With 14 shards halted the engine held 233,712 such slots (≈1 GB,
// +56,000 a day) and each miner tens of thousands; all three miners aborted with exit 134. Now, above finalIndex, a
// quorum tracks the FIRST BLOCKING SLOT (finalIndex + 1 — the batch finality is waiting on) and the NEWEST `pending`
// indices, and nothing in between (see bound()). A shard whose finality lags by less than `pending` batches never
// reaches that code, and decides exactly what the tracker before it decided: quorum.test.mjs runs both, side by
// side, over random vote orders (the old tracker is kept as quorum.ref.js for that).
//
// AND IT CHECKS WHAT A VOTE CARRIES BESIDES ITS SIGNATURE. A vote's signature covers its roots; it does not cover
// `fills` or `finalSig`, and `finalSig` is what goes on chain. With a `finalDomain` (the engine's rig) the finality
// signature must recover to the voter over the L3Final the BATCH implies — see judgeFinal().
import { voteDigestOf, batchRootOf, shardId, merkleRoot, AbiWords, keccak, hex, ZERO32, shardRulesOf } from './merkle.js';
import { recoverDigestSigner, recoverSigner, eip191Digest, domainSeparator, keccak256 } from './verify.js';

const lower = (a) => String(a || '').toLowerCase();
/// this host's wall clock in integer microseconds — the clock miner.js stamps a vote's T6/T7 on (performance.now()
/// anchored at process start). The quorum stamps each vote's ARRIVAL on it (`rx`), so a reader holding the hosts'
/// measured clock offsets can split T5→T8 along the deciding vote across machines (engine/l3/scorecard/hops.js).
const wallUs = () => Math.round((performance.timeOrigin + performance.now()) * 1000);
/// a hop stamp as a vote carries it: a positive safe integer of microseconds, or nothing. Unsigned and untrusted —
/// it is a measurement a miner volunteers, never an input to anything the quorum decides.
const stampOf = (x) => (Number.isSafeInteger(x) && x > 0 ? x : null);
const SIG = /^0x[0-9a-fA-F]{130}$/;
const hasSig = (v) => !!v && typeof v.finalSig === 'string' && SIG.test(v.finalSig);
/// the fillsRoot of a batch with no fills: the one fill count a root gives away (merkle.js binds the count into the
/// root, but only the empty tree can be recognised from the root alone)
export const NO_FILLS_ROOT = merkleRoot([]);

/// RollaBookL3.finalDigest(a), by hand: keccak256(0x1901 ‖ domainSeparator ‖ keccak256(abi.encode(FINAL_TYPEHASH,
/// shardId, index, batchRoot, prevRoot, fillsRoot, fills))). Two keccaks beside viem's generic typed-data path
/// (~600 µs) — this runs once per vote on the engine. quorum.test.mjs pins it against hashTypedData(L3_FINAL_TYPES).
const FINAL_TYPEHASH = keccak(new TextEncoder().encode('L3Final(bytes32 shardId,uint64 index,bytes32 batchRoot,bytes32 prevRoot,bytes32 fillsRoot,uint32 fills)'));
export function finalDigestOf(domain, a) {
  const w = new AbiWords(7).bytes32(FINAL_TYPEHASH).bytes32(a.shardId).uint(Number(a.index), 8).bytes32(a.batchRoot).bytes32(a.prevRoot || ZERO32).bytes32(a.fillsRoot).uint(Number(a.fills), 4);
  const d = new Uint8Array(66); d[0] = 0x19; d[1] = 0x01; d.set(domainSeparator(domain), 2); d.set(keccak256(w.done()), 34);
  return hex(keccak256(d));
}

/**
 * dissentCause(vote, batch) → 'signature' | 'malformed' | 'prevRoot' | 'ordersRoot' | 'fillsRoot' | 'bookHash' | 'header' | 'flagged'
 *
 * WHY a miner did not agree, as one word, from the two sides of the disagreement: the roots the miner computed and
 * the header the sequencer signed. "Roots differ" has four causes that want four different remedies — other op
 * bytes or another build (ordersRoot), a book or a counter that drifted (fillsRoot), the resting set or the
 * commitment mode at an epoch boundary (bookHash only), a checkpoint or a spliced log (prevRoot) — and until
 * 2026-11-29 telling them apart meant reading the votes topic by hand: the live ~3 % of dissenting batches went
 * unclassified for a week. The miner calls this where both sides are in hand (miner.js) and publishes the word in
 * its vote (`cause`, unsigned); the engine's quorum calls it again on the vote it received, so a vote from a build
 * that predates the field is classified all the same.
 */
export function dissentCause(v, b) {
  const why = String((v && v.why) || '');
  if (/^op \d+/.test(why)) return 'signature';                      // an order the miner refuses: its signature, its hash, its session grant
  if (/^malformed/.test(why)) return 'malformed';                   // an op the miner could not apply at all
  if (/^genesis/.test(why)) return 'genesis';                       // batch 0 of a later generation that does not carry the book it links (generation.js)
  if (/^prevRoot /.test(why)) return 'prevRoot';                    // the batch does not follow the one this miner holds
  if (b) {
    if (v.ordersRoot && b.ordersRoot && v.ordersRoot !== b.ordersRoot) return 'ordersRoot';
    if (v.fillsRoot && b.fillsRoot && v.fillsRoot !== b.fillsRoot) return 'fillsRoot';
    if ((v.bookHash || ZERO32) !== (b.bookHash || ZERO32)) return 'bookHash';
    if (v.batchRoot && b.batchRoot && v.batchRoot !== b.batchRoot) return 'header';   // every root agrees and the header still hashes differently
  }
  return 'flagged';                                                 // roots equal, ok:false, and a reason this build does not know
}

/// miners: an allowlist (array/Set of addresses) or null for "anyone who signs". threshold: distinct agreeing
/// miners needed. verify: (vote) => Promise<address|null>, overridable for tests and for a registry check.
/// What a slot keeps of a batch. A sealed batch carries its OPS — up to `L3_BATCH_MAX` (500) signed orders, which
/// is a few hundred KB — and after `announce` has checked that it hashes to the root it claims, nothing reads them
/// again: `batchRootOf` covers only the header, quorum.js itself reads `epoch`, and the one thing downstream does
/// with the batch is `finalOf(batch, fills)`, which takes shard, index, batchRoot, prevRoot and fillsRoot.
/// Keeping the ops cost the live engine its heap a second time: 368,014 slots across 95 shards, RSS back to 2.79 GB
/// two days after the order map was fixed.
const headerOf = (b) => ({ shard: b.shard, epoch: b.epoch, index: b.index, seqFrom: b.seqFrom, seqTo: b.seqTo,
  prevRoot: b.prevRoot || ZERO32, ordersRoot: b.ordersRoot, fillsRoot: b.fillsRoot, bookHash: b.bookHash || ZERO32,
  batchRoot: b.batchRoot, sig: b.sig });
/// the same signed statement? voteDigestOf's fields, compared directly (shard and index are the slot's own)
const sameSigned = (a, b) => a.batchRoot === b.batchRoot && (a.ok !== false) === (b.ok !== false) && (a.claimed || ZERO32) === (b.claimed || ZERO32)
  && a.fillsRoot === b.fillsRoot && (a.bookHash || ZERO32) === (b.bookHash || ZERO32) && (a.epoch == null ? b.epoch == null : Number(a.epoch) === Number(b.epoch));

const DISAGREE = 'miners disagree with each other';
const FORK_KEEP = 256, FORK_HEAD = 32;     // forks held: the first FORK_HEAD (how the halt began) and the newest; the rest are counted
const EQUIVOCATORS_MAX = 4096;

/**
 * createQuorum({ threshold, miners, haltAfter, keep, pending, verify, verifier, finalDomain, maxVoters, rewards, onFinal, onFork, logger })
 *   keep         FINALIZED slots held behind finalIndex (L3_QUORUM_KEEP, 512): a late vote for one still lands
 *   pending      the newest window of slots ABOVE finalIndex that is tracked (L3_QUORUM_PENDING, 4096; never below
 *                `keep`). Beyond it only the first blocking slot is kept — see bound()
 *   finalDomain  the EIP-712 domain of RollaBookL3 (BOOK_DOMAIN(chainId, bookL3)): with it a vote's finalSig is
 *                CHECKED before it can reach attest (judgeFinal). null: finalSigs are passed through unchecked, as
 *                before — right for a miner's own quorum, which attests nothing
 *   verifier     a verify.js pool: both recoveries of a vote go there, off this thread. null: verify.js's
 *                recoverSigner in this thread (libsecp256k1 when it is built, ~160 µs)
 *   maxVoters    without an allowlist, how many distinct signers one batch may collect (64): "anyone who signs" must
 *                not also mean "as many as anyone likes"
 */
export function createQuorum({ threshold = 2, miners = null, haltAfter = 1, keep = Math.max(16, Number(process.env.L3_QUORUM_KEEP || 512)), pending = null,
  verify = null, verifier = null, finalDomain = null, maxVoters = 64, rewards = null, onFinal = null, onFork = null, logger = null, rules = 1 } = {}) {
  // RULE-SET (generation.js RULESETS; docs/L3-MINERS.md §7.7). 1: today's — an agreeing vote's own finalSig is what goes
  // to attest. 2: a vote carries NO finality signature (one that does is stripped and counted: a rule-set-2 miner signs
  // L3Final only once the batch is final); finality signatures arrive as { t: 'final' } records from miners that AGREED,
  // each judged exactly as a vote's finalSig was (judgeFinal); a vote must be for a rule-set-2 shard string (its digest
  // then signs its caps — merkle.js voteDigestOf). The threshold is the caller's (generation.js thresholdFor).
  const R2 = Number(rules && typeof rules === 'object' ? rules.version : rules) >= 2;
  const allow = miners ? new Set([...miners].map((a) => String(a).toLowerCase())) : null;
  const pendingKeep = Math.max(keep, 1, Number(pending != null ? pending : (process.env.L3_QUORUM_PENDING || 4096)) || 0);
  const batches = new Map();        // index → { batch, root, votes: Map<miner, vote>, agree: Set, dissent: Map, finals: Map, fills, final }
  const equivocators = new Set();
  const forks = [];
  // What DECIDES the halt is the count of open forks, not the list: the list holds evidence (FORK_KEEP of them, ~2 KB
  // each) and the counts hold the decision. A fork whose evidence was let go is still open until its own batch
  // reaches the threshold, and is then resolved like any other — the list used to be the count as well, so a fork
  // dropped from it could never be resolved and kept the shard halted after every batch had its two agreeing votes.
  let openForks = 0;                // forks raised and not resolved: held or not, sticky or not — this is the halt
  const openAt = new Map();         // index → open NON-sticky forks at it (what reaching the threshold there resolves)
  const disagreeAt = new Set();     // indices with an open 'miners disagree with each other' fork (it is raised once per index)
  let forksDropped = 0;             // forks whose EVIDENCE is no longer held (FORK_KEEP); they are still counted in openForks
  // Absorbed dissents: a dissent the quorum outvoted raises no fork, but its evidence is exactly what an arbiter
  // needs later and what a human reads to tell a lying miner from a broken book (`minerWhy: null` is the signature
  // of a state divergence rather than a batch anyone believes is invalid). Newest last, bounded.
  const dissentLog = [];
  const resolved = [];              // forks a later quorum settled, newest last, bounded
  const stats = { batches: 0, votes: 0, dissents: 0, dissentsAbsorbed: 0, stale: 0, unknown: 0, bad: 0, finalized: 0, forksResolved: 0,
    dropped: 0, ahead: 0, untracked: 0, crowded: 0, badFinalSig: 0, badFills: 0, stamped: 0, dissentsBy: {},
    finalRecords: 0, finalRecordsRefused: 0, finalRecordsParked: 0, finalSigAtVote: 0 };
  let finalIndex = -1, head = -1, halted = false, prevRoot = ZERO32, prevIndex = -1;
  let held = false;                 // hold(): nothing above finalIndex is dropped or refused (a replay in progress)
  let dropCursor = 0;               // every index below this and above finalIndex + 1 has been through bound()
  let holeFrom = null, holeTo = -1; // the indices bound() dropped: finality cannot pass them in this process
  let sid = null, sidOf = null;     // shardId of the shard this quorum has seen (one quorum, one shard)
  const names = new Map();          // a miner's address (or a book's) → the one string every stored vote points at
  const sidFor = (shard) => { if (sidOf !== shard) { sidOf = shard; sid = shardId(shard); } return sid; };

  const slotOf = (index) => {
    let s = batches.get(index);
    if (!s) { s = { index, batch: null, root: null, votes: new Map(), agree: new Set(), dissent: new Map(), finals: new Map(), fills: null, final: false, at: Date.now(), rx: null, recs: null }; batches.set(index, s); }
    return s;
  };
  function fork(index, why, extra = {}) {
    const f = { ...extra, index, why, at: Date.now() };   // `why` is the CONDITION; extras never shadow it
    forks.push(f);
    // On a shard whose miners hold another book every epoch boundary raises one, for as long as it is sequenced:
    // 14,417 on the live venue by 2026-11-29. How it began and how it stands now are what is read; the middle is counted.
    if (forks.length > FORK_KEEP) { forks.splice(FORK_HEAD, 1); forksDropped++; }
    openForks++;
    if (!f.sticky) openAt.set(Number(index), (openAt.get(Number(index)) || 0) + 1);
    if (why === DISAGREE) disagreeAt.add(Number(index));
    logger && logger(`[l3quorum] FORK at ${index}: ${why}`);
    onFork && onFork(f);
    if (openForks >= haltAfter) halted = true;
    return f;
  }
  /// A fork at a batch that LATER reaches the threshold is RESOLVED: the quorum itself has decided it, and holding
  /// finality behind a dispute the miners have settled is worse than useless.
  ///
  /// This is what a restart needs. A miner whose journal is gone re-reads the orders log from the beginning and its
  /// quorum re-reads the votes topic from offset 0, so an outage's historical dissents all arrive again — in
  /// arbitrary order. The dissent for index i can land before the two agreements that make i final, so the fork is
  /// raised, and being sticky it halted the shard for good: on 2026-11-19, four of miner-1's six shards sat halted
  /// with `finalIndex -1` while 7,709 of their 8,116 votes agreed and no miner was currently disagreeing.
  ///
  /// Equivocation is never resolved this way (`sticky`): a miner that signed two different roots for one index has
  /// provably misbehaved whatever the rest of the set decides, and that evidence is the arbiter's.
  /// Resolved by COUNT (openAt), so a fork whose evidence the list let go resolves exactly as one it still holds.
  function resolveForks(index) {
    const at = Number(index), moved = openAt.get(at) || 0;
    if (!moved) return;
    // newest first, the order the tracker before this pushed them in, so `resolvedForks()` reads the same
    const mine = [];
    for (let i = forks.length - 1; i >= 0; i--) { const f = forks[i]; if (Number(f.index) === at && !f.sticky) { mine.push(f); forks.splice(i, 1); } }
    for (const f of mine) { resolved.push({ ...f, resolvedAt: Date.now() }); if (resolved.length > 64) resolved.shift(); }
    openAt.delete(at); disagreeAt.delete(at); openForks -= moved;
    stats.forksResolved += moved;
    const was = halted;
    halted = openForks >= haltAfter;
    logger && logger(`[l3quorum] batch ${index} reached the threshold: ${moved} fork(s) resolved, ${openForks} left${was && !halted ? ' — no longer halted' : ''}`);
  }
  /// drop finalized history we no longer need, oldest first (a miner's late vote for a pruned batch is 'stale')
  ///
  /// Only a batch at or below finalIndex may go HERE (what lies above it is bound()'s), so a scan that left the map
  /// above `keep` has nothing more to find until finalIndex moves (or an index at or below it is announced again):
  /// it is not repeated until then. It used to run on EVERY announce past `keep` — a copy and a sort of every key, to
  /// delete nothing — which made announcing a history quadratic: 20,000 unfinalised batches cost 31 s of one core,
  /// and with nothing attested on chain the engine re-announces every shard's whole log at every boot
  /// (sequencer.js). That was a large part of the "busy boot" during which the boot replay's reads came back short
  /// (2026-11-28). The result is the same map either way.
  let prunedAt = null;     // finalIndex as it was at the last scan that could not get the map down to `keep`
  function prune() {
    bound();
    if (batches.size <= keep) return;
    if (prunedAt === finalIndex) return;
    const idx = [...batches.keys()].sort((a, b) => a - b);
    for (const i of idx) { if (batches.size <= keep) break; if (i <= finalIndex) batches.delete(i); }
    prunedAt = batches.size > keep ? finalIndex : null;
  }
  /**
   * bound() — what is tracked ABOVE finalIndex: the first blocking slot, and the newest `pending` indices.
   *
   * prune() never touches a slot above finalIndex, so a quorum that could not advance — halted on a fork, or
   * waiting on a batch no vote will ever complete — grew by one slot per sealed batch for as long as the shard was
   * sequenced (the header of this file has the numbers). Whether those slots had reached the threshold themselves
   * made no difference: finality is in order, so a `final` slot above a frozen finalIndex waits like any other.
   *
   * What a stuck quorum is still read for decides what stays. The slot finality is waiting on (finalIndex + 1):
   * its votes ARE the diagnosis ("agree 0 / dissent 3"), and it is where a late vote or a resolved fork would let
   * finality move again. And the newest window: whether the miners agree on what is sealed NOW is the first thing a
   * runbook asks, and equivocation on a current batch must still be caught. Everything between the two is dropped —
   * `final` or not — one index per announce, so the cost is O(1) where prune()'s scan had to be gated.
   *
   * WHAT THAT COSTS, PLAINLY. The dropped range is a HOLE (`status().hole`): finality cannot pass it in this
   * process, because the slots that held those batches' votes are gone and nothing delivers a vote twice. A vote for
   * an index in the hole is refused before its signature is recovered (`untracked`), so the hole cannot grow back.
   * Recovery is a re-read — the votes are in the log: an engine restart re-announces from the chain's nextIndex
   * and replays the votes topic under hold(), a miner restart starts its view at its own index. That is the trade:
   * a shard `pending` batches behind was not going to finalize from memory anyway in the cases this was written for
   * (a halt needs an operator; 0 agreeing votes of 3 needs a new book), and a process that aborts for want of heap
   * finalizes nothing on ANY shard.
   *
   * hold(true) suspends all of it: the rig's boot re-announces a shard's history and only THEN reads the votes, so
   * for a while every batch since the last attestation is legitimately pending. Bounding that would drop the very
   * batches the replay is about to finalize.
   */
  function bound() {
    if (held) return;
    if (holeFrom != null && holeTo <= finalIndex) holeFrom = null;       // finality is past it (a re-announce filled it)
    if (dropCursor < finalIndex + 2) dropCursor = finalIndex + 2;         // ≤ finalIndex is prune()'s; finalIndex + 1 is the first blocking slot
    const floor = Math.max(head, finalIndex) - pendingKeep;               // the newest window begins above this
    if (dropCursor > floor) return;
    const first = dropCursor; let n = 0;
    for (; dropCursor <= floor; dropCursor++) if (batches.delete(dropCursor)) n++;
    stats.dropped += n; holeTo = floor;
    if (holeFrom == null) {
      holeFrom = first;
      logger && logger(`[l3quorum] finality is at ${finalIndex} and the head at ${head}: more than ${pendingKeep} batch(es) are pending (L3_QUORUM_PENDING). From batch ${first} on, what is older than the newest ${pendingKeep} is NO LONGER TRACKED — finality cannot pass batch ${first} in this process${halted ? ' (it is halted on a fork as it is)' : ''}; a restart re-reads the batches and their votes from the log`);
    }
  }
  const inHole = (index) => holeFrom != null && index >= holeFrom && index <= holeTo;

  /// the sequencer's batch, as read back from the log. Returns { ok, slot } — ok false means a fork was raised.
  /// `fills`: how many fills the batch produced, when the caller KNOWS (the rig sealed it; a miner matched it). The
  /// batch does not carry the number (it carries no fills, by design) and a vote's `fills` field is unsigned, so
  /// this is what a vote's count is checked against before its finalSig is handed to attest.
  function announce(batch, { fills = null } = {}) {
    const index = Number(batch.index);
    const root = batch.batchRoot || batchRootOf(batch);
    if (batch.batchRoot && batchRootOf(batch) !== batch.batchRoot) {
      fork(index, 'the batch does not hash to the batchRoot it carries', { claimed: batch.batchRoot, computed: batchRootOf(batch) });
      return { ok: false, slot: slotOf(index) };
    }
    // A batch inside the hole is not brought back one at a time: its votes were refused, so the slot could only sit
    // there. The exception is the front — the next `pending` indices finality would reach — which is how a caller
    // that re-reads the log refills it (batches first, then their votes).
    if (!held && inHole(index) && !batches.has(index) && index > finalIndex + pendingKeep) { stats.untracked++; return { ok: true, slot: null, untracked: true }; }
    const s = slotOf(index);
    if (index <= finalIndex) prunedAt = null;               // a batch below the floor, announced again: the next prune may take it
    if (s.batch && s.root !== root) { fork(index, 'two different batches at the same index (sequencer equivocation)', { had: s.root, got: root }); return { ok: false, slot: s }; }
    // the header only: the ops have done their job (the root above is checked against them) and nothing reads them
    // again. `keep` slots per shard x 95 shards is a lot of batches to be holding whole.
    s.batch = headerOf(batch); s.root = root;
    if (fills != null && Number.isInteger(Number(fills)) && Number(fills) >= 0 && s.fills == null) {
      s.fills = Number(fills);
      // a finality signature accepted while the count was unknown is held to it now
      for (const [m, f] of s.finals) if (f && !f.bad && f.fills !== s.fills) { s.finals.set(m, { bad: f.sig }); stats.badFills++; }
    }
    stats.batches++;
    if (index > head) head = index;
    // the hash chain: this batch must follow the previous one we saw
    if (prevIndex >= 0 && index === prevIndex + 1 && (batch.prevRoot || ZERO32) !== prevRoot) {
      fork(index, 'prevRoot does not chain to the previous batch', { expected: prevRoot, got: batch.prevRoot });
      return { ok: false, slot: s };
    }
    if (index > prevIndex) { prevRoot = root; prevIndex = index; }
    // votes may have arrived before the batch did (and, rule-set 2, finality records)
    for (const v of s.votes.values()) { if (finalDomain) judgeFinal(s, v, null); classify(s, v); }
    // rule-set 2: the final records that arrived before the batch, kept only from miners whose vote AGREED
    if (R2 && s.early) { for (const [m, r] of s.early) if (s.agree.has(m)) { if (!s.recs) s.recs = new Map(); if (!s.recs.has(m)) s.recs.set(m, r); } else stats.finalRecordsRefused++; s.early = null; }
    if (R2 && finalDomain && s.recs) for (const r of s.recs.values()) judgeFinal(s, r, null);
    settleFinality(s);
    prune();
    return { ok: true, slot: s };
  }

  /// An agreeing vote is, word for word, the batch's own roots — and off the wire it is its own COPY of them: five
  /// 66-character strings a vote, three votes a slot, on every slot held. They are the same values, so the stored
  /// vote is pointed at the header's strings and its copies are let go — and so is its `final` block, which repeats
  /// the batch a second time (shardId, batchRoot, prevRoot, fillsRoot) and the book once per vote. A slot with three
  /// realistic votes went from ~5.5 KB to ~3.3 KB; nothing a reader can see has changed.
  function share(v, s) {
    const b = s.batch;
    v.batchRoot = s.root; if (v.claimed === s.root) v.claimed = s.root;
    if (v.ordersRoot === b.ordersRoot) v.ordersRoot = b.ordersRoot;
    if (v.fillsRoot === b.fillsRoot) v.fillsRoot = b.fillsRoot;
    if (v.bookHash === b.bookHash) v.bookHash = b.bookHash;
    const f = v.final;
    if (f && typeof f === 'object') {
      if (f.batchRoot === s.root) f.batchRoot = s.root;
      if (f.prevRoot === b.prevRoot) f.prevRoot = b.prevRoot;
      if (f.fillsRoot === b.fillsRoot) f.fillsRoot = b.fillsRoot;
      if (f.shardId === sidFor(b.shard)) f.shardId = sid;
      if (typeof f.book === 'string') { let k = names.get(f.book); if (!k) { k = f.book; if (names.size < 4096) names.set(k, k); } f.book = k; }
    }
  }
  function classify(s, v) {
    if (!s.batch) return;                                   // cannot judge a vote without the batch
    const miner = v.miner;
    if (equivocators.has(miner)) return;
    // A vote counts as agreement only if the roots match AND the miner did not flag the batch. The second half
    // matters: a batch whose order signature is forged hashes to the SAME roots (the ops are what they are), so
    // a miner that caught it would otherwise be counted towards finality for the batch it just refused.
    if (v.batchRoot === s.root && v.ok !== false) { s.dissent.delete(miner); s.agree.add(miner); share(v, s); }
    else if (!s.dissent.has(miner)) {
      s.agree.delete(miner); s.dissent.set(miner, v); stats.dissents++;
      // A single dissent is a DISSENT, not a fork. The header above has always drawn that line and the code did not:
      // it called fork() on the first one, and with haltAfter 1 that halted the shard — over a vote the quorum was
      // built to absorb. With threshold 2 of 3 miners, one miner disagreeing is exactly the case a quorum exists for.
      // It is also what kept 9 shards halted after the fleet's volumes filled on 2026-11-11. A miner that lost its
      // journal re-reads the log from the beginning, and its quorum re-reads the votes topic from offset 0 (it always
      // does — votes are keyed by miner, so re-reading one is harmless), so every historical dissent arrived again as
      // a fresh fork and stopped finality on batches that HAD reached the threshold months of batches ago.
      // A dissent becomes a halt only when too few miners are left for the batch to reach the threshold at all. The
      // miners contradicting EACH OTHER is the separate, worse condition checked below, and it still halts at once.
      // `cause`: which side of the batch the miner disagrees about (dissentCause), `bookHash` and `build`: what it
      // takes to tell a drifted book from a mixed-build fleet without reading the votes topic by hand.
      const cause = dissentCause(v, s.batch);
      stats.dissentsBy[cause] = (stats.dissentsBy[cause] || 0) + 1;
      const ev = { miner, claimed: s.root, got: v.batchRoot, minerWhy: v.why || null, fillsRoot: v.fillsRoot, ordersRoot: v.ordersRoot, bookHash: v.bookHash || null, cause, build: v.build || null };
      const left = allow ? allow.size - s.dissent.size : Infinity;   // with no allowlist, "nobody else will vote" is unknowable
      if (s.agree.size < threshold && left < threshold) fork(s.index, `only ${Math.max(0, left)} miner(s) left to reach the threshold of ${threshold}`, ev);
      else { stats.dissentsAbsorbed++; dissentLog.push({ ...ev, index: s.index, at: Date.now() }); if (dissentLog.length > 64) dissentLog.shift(); logger && logger(`[l3quorum] dissent at ${s.index} from ${String(miner).slice(0, 10)}…: ${v.why || 'roots differ from the sequencer'} [${cause}] — ${s.agree.size >= threshold ? 'the batch is final anyway' : `the quorum can still reach ${threshold}`}`); }
    }
    // Two miners that disagree with EACH OTHER, which is a different and worse story than one disagreeing with the
    // sequencer: at least two books are wrong, or two miners are lying, and no amount of waiting fixes either.
    // The set is the DISSENTERS' roots. It used to be every vote's root — and an agreeing miner's root is the
    // sequencer's by definition, so a single dissent always made this set two values and always raised a fork. That
    // is how one miner could halt any shard it liked, and how a historical dissent re-read from the votes topic
    // halted a shard whose batches had reached the threshold long before. A dissent whose root matches the
    // sequencer's — the forged-signature case, where the miner flagged the batch rather than computing it
    // differently — leaves this set at one value, as it always did.
    const roots = new Set([...s.dissent.values()].filter((x) => !equivocators.has(x.miner)).map((x) => x.batchRoot));
    // and not on a batch the quorum has ALREADY decided: `threshold` miners holding the sequencer's root is finality,
    // whatever the dissenters hold between them. Raising it anyway is how a restart halted shards whose miners agree.
    if (roots.size > 1 && s.agree.size < threshold && !disagreeAt.has(Number(s.index))) fork(s.index, DISAGREE, { roots: [...roots] });
  }

  // ------------------------------------------------------------------------------- the finality signature
  /// the fill count the BATCH implies, where that is known without asking a vote: told at announce, or the empty root
  const knownFills = (s) => (s.fills != null ? s.fills : s.batch && s.batch.fillsRoot === NO_FILLS_ROOT ? 0 : null);
  /// the L3Final digest an agreeing vote's finalSig has to be over: the BATCH's fields, the vote's own count
  function finalDigestFor(s, v) {
    const n = Number(v.fills);
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) return null;
    try { return finalDigestOf(finalDomain, { shardId: sidFor(s.batch.shard), index: s.index, batchRoot: s.root, prevRoot: s.batch.prevRoot || ZERO32, fillsRoot: s.batch.fillsRoot, fills: n }); } catch { return null; }
  }
  let saidBad = 0;
  /**
   * judgeFinal(slot, vote, pre) — is this vote's finalSig one RollaBookL3.attest would accept from this miner?
   *
   * attest(Final, sigs) recovers every signature over ONE digest — the Final the engine builds from the batch
   * (root.js finalOf) with the fill count it reads from the votes — and reverts unless each recovers to a distinct
   * registered miner. A vote's own signature covers neither `finalSig` nor `fills`, and until 2026-11-29 `finalSig`
   * was checked against a regex and nothing else. So ONE agreeing vote whose finalSig was made for another book (a
   * miner left on a stale PREDICT_BOOK_L3 after a version change), or for another fill count, or simply mangled,
   * went into every attest of that batch and reverted it — and attest is in chain order per shard, so into every
   * attest after it: settlement stopped with no fork, no dissent and no evidence. And because a later copy of a vote
   * REPLACED the stored one, anyone who could write to the votes topic could do that to a good vote after the fact.
   *
   * Now a finalSig is handed on only if it recovers to the voter over the L3Final the BATCH implies under the
   * configured book — shardId, index, batchRoot, prevRoot and fillsRoot from the header, `fills` from the vote —
   * and the count is the batch's where that is known (knownFills; otherwise the count most verified signatures
   * agree on decides, in fillsOf). A vote that fails is still a VOTE: its own signature over the batchRoot stands,
   * so it counts towards finality exactly as a vote from a miner without PREDICT_BOOK_L3 does. Its finalSig is
   * counted (`badFinalSig` / `badFills`) and never leaves this file. A verdict of "good" is kept for the miner and
   * the batch: nothing that arrives later replaces it.
   * `pre`: { digest, signer } when vote() has already recovered it (in the pool, off this thread).
   */
  function judgeFinal(s, v, pre) {
    if (!s.batch || v.ok === false || v.batchRoot !== s.root || !hasSig(v)) return;   // nothing to judge (yet): announce() comes back
    const miner = v.miner, cur = s.finals.get(miner);
    if (cur && !cur.bad) return;                                   // a good one is held
    if (cur && cur.bad === v.finalSig) return;                     // this very signature was judged already
    const digest = finalDigestFor(s, v), known = knownFills(s);
    let why = null;
    if (!digest) why = `fills ${v.fills} is not a count`;
    else if (known != null && Number(v.fills) !== known) why = `it says ${v.fills} fill(s), the batch has ${known}`;
    if (why) { stats.badFills++; s.finals.set(miner, { bad: v.finalSig }); }
    else {
      const who = pre && pre.digest === digest ? pre.signer : recoverSigner(digest, v.finalSig);
      if (who === miner) { s.finals.set(miner, { sig: v.finalSig, fills: Number(v.fills), final: v.final || null }); return; }
      why = `its finalSig recovers to ${who || 'nobody'} over this batch's L3Final for ${finalDomain.verifyingContract}${v.final && v.final.book && lower(v.final.book) !== lower(finalDomain.verifyingContract) ? ` (the vote says it signed for ${v.final.book})` : ''}`;
      stats.badFinalSig++; s.finals.set(miner, { bad: v.finalSig });
    }
    // one misconfigured miner says this once per batch: the first few, then every hundredth
    if (logger && (saidBad++ < 5 || saidBad % 100 === 0)) logger(`[l3quorum] vote of ${String(miner).slice(0, 10)}… on ${s.index}: ${why} — it counts towards finality, its finality signature is NOT used for attest (${stats.badFinalSig} bad finalSig, ${stats.badFills} bad fills so far)`);
  }
  /// both recoveries of one vote: [the voter, the finalSig's signer or null]. In the pool when there is one — a
  /// trusted `hash` makes verify.js's unit of work a bare recovery — and a pool that answers nothing (a dead worker)
  /// is not allowed to turn a good vote into a bad signature.
  async function recoverBoth(v, finalDigest) {
    if (verify) return [await verify(v), finalDigest ? recoverSigner(finalDigest, v.finalSig) : null];
    let digest; try { digest = voteDigestOf(v); } catch { return [null, null]; }
    if (verifier) {
      try {
        const items = [{ hash: eip191Digest(digest), signature: v.sig, trusted: true }];
        if (finalDigest) items.push({ hash: finalDigest, signature: v.finalSig, trusted: true });
        const out = await verifier.verifyOrders(items);
        if (out && out[0]) return [out[0].signer, finalDigest ? (out[1] ? out[1].signer : recoverSigner(finalDigest, v.finalSig)) : null];
      } catch { }
    }
    return [recoverDigestSigner(digest, v.sig), finalDigest ? recoverSigner(finalDigest, v.finalSig) : null];
  }

  /// RULE-SET 2: a miner's finality signature, published once the batch is final in its view — { t: 'final', shard,
  /// index, miner, batchRoot, fills, final, finalSig }. Taken only from a miner whose vote for that batch AGREED (it
  /// comes after that vote on the same topic), over the batch's own L3Final (judgeFinal); with no finalDomain, held as
  /// sent (a miner's own quorum attests nothing). → { ok, why?, record: 'final' }
  async function finalRecord(r) {
    const out = (ok, why) => { if (ok) stats.finalRecords++; else stats.finalRecordsRefused++; return { ok, why, record: 'final' }; };
    if (!R2) return out(false, 'finality records belong to rule-set-2 shards; on this one a vote carries its own');
    const index = Number(r.index);
    if (!Number.isInteger(index) || index < 0 || typeof r.miner !== 'string' || !hasSig(r)) return out(false, 'malformed finality record');
    if (shardRulesOf(r.shard) < 2) return out(false, 'a finality record for a rule-set-1 shard string');
    const s = batches.get(index); if (!s) return out(false, 'no such batch held (stale, or ahead of its votes)');
    const miner = r.miner.toLowerCase(); const name = names.get(miner) || miner;
    const v = { miner: name, ok: true, batchRoot: String(r.batchRoot), finalSig: r.finalSig, fills: r.fills, final: r.final || null };
    // THE BATCH IS NOT HERE YET (the review of 2026-11-30): a restarted engine re-reads the votes topic from offset 0
    // while it re-announces the batches below its checkpoint a little later, so a batch's votes AND its final records
    // can both arrive before the batch. Refused, a record was gone for good — miners never re-send one — the batch
    // finalized on its votes with no finality signature, and attest stopped at it for every later batch of the shard.
    // So a record for a batch not yet announced is PARKED with its slot (one per miner, from a miner that has a vote
    // stored there, bounded like the votes) and judged when announce() classifies the votes.
    if (!s.batch) {
      if (allow && !allow.has(miner)) return out(false, 'not a known miner');
      if (!s.votes.has(name)) return out(false, 'a finality record before its miner\'s vote for that batch');
      if (!s.early) s.early = new Map();
      s.early.set(name, v); stats.finalRecordsParked++;
      return out(true, null);
    }
    if (!s.agree.has(name)) return out(false, 'only a miner whose vote agreed with the batch may finalize it');
    if (!s.recs) s.recs = new Map();
    const had = s.recs.get(name); if (had && had.finalSig === v.finalSig) return out(true, null);
    s.recs.set(name, v);
    if (finalDomain) judgeFinal(s, v, null);
    return out(true, null);
  }

  /// one signed vote. Returns { ok, why?, final?, agree?, dissent? }.
  async function vote(v) {
    const rx = wallUs();                                     // the vote's arrival, before any of the work below (hop stamps)
    if (v && typeof v === 'object' && v.t === 'final') return finalRecord(v);
    if (!v || typeof v !== 'object' || !Number.isFinite(Number(v.index))) { stats.bad++; return { ok: false, why: 'malformed' }; }
    if (R2) {
      if (shardRulesOf(v.shard) < 2) { stats.bad++; return { ok: false, why: 'a vote for a rule-set-1 shard string, on a rule-set-2 chain' }; }
      // a finality signature at vote time is what rule-set 2 forbids: never used — the vote itself still counts
      if (v.finalSig != null || v.final != null) { stats.finalSigAtVote++; const { finalSig: _fs, final: _f, ...rest } = v; v = rest; }
    }
    const index = Number(v.index);
    // The stale test comes FIRST because recovering the signer is the single most expensive thing this process does
    // — 254 µs of secp256k1 per vote — and a vote for a batch already finalized and pruned is discarded whatever it
    // says. Every miner's votes topic is re-read from offset 0 at every start (the quorum keys votes by miner, so
    // re-reading one is harmless and a restart needs it), which on the live engine means ~95 shards x thousands of
    // historical votes: it was 51 % of ALL the engine's CPU in the profile of 2026-11-19, blocking the event loop in
    // ~100 ms bursts, so a 21 KB page took 1.2 s to serve while a route with no body took 20 ms. Checking an integer
    // before a signature costs nothing and skips the recovery entirely for the part of the log that is history.
    if (index <= finalIndex && !batches.has(index)) { stats.stale++; return { ok: false, why: 'stale (that batch is pruned)' }; }
    if (!held) {
      // Two more integers before a signature, and for the same reason plus one: what they refuse would be STORED.
      // A vote far above anything announced opens a slot nothing may ever close — a stalled miner's quorum kept
      // every vote the others cast after its stall, and any allowed signer could park votes at index 10^9.
      // `ahead` tells the caller, which can come back to this offset once its batches have caught up (miner.js).
      if (index > Math.max(head, finalIndex) + pendingKeep) { stats.ahead++; return { ok: false, why: `ahead (batch ${index} is more than ${pendingKeep} past the head at ${Math.max(head, finalIndex)})`, ahead: true }; }
      if (inHole(index) && !batches.has(index)) { stats.untracked++; return { ok: false, why: 'untracked (that batch was dropped while finality was stuck)', untracked: true }; }
    }
    // the finality signature is recovered alongside the vote's own when the batch is already here (the usual order
    // on the engine: it announces what it seals) and no good one is held for this miner
    const s0 = batches.get(index);
    let pre = null;
    if (finalDomain && s0 && s0.batch && v.ok !== false && v.batchRoot === s0.root && hasSig(v)) {
      const cur = typeof v.miner === 'string' ? s0.finals.get(v.miner.toLowerCase()) : null;
      if (!(cur && (!cur.bad || cur.bad === v.finalSig))) { const digest = finalDigestFor(s0, v); if (digest) pre = { digest, signer: null }; }
    }
    const [signer, finalSigner] = await recoverBoth(v, pre ? pre.digest : null);
    if (pre) pre.signer = finalSigner;
    if (!signer) { stats.bad++; return { ok: false, why: 'bad signature' }; }
    if (v.miner && String(v.miner).toLowerCase() !== signer) { stats.bad++; return { ok: false, why: 'signature is not the miner it claims' }; }
    if (allow && !allow.has(signer)) { stats.unknown++; return { ok: false, why: 'not a known miner' }; }
    // the miner's address as one shared string: three votes a slot each carried their own copy (see share())
    let name = names.get(signer); if (!name) { name = signer; if (names.size < 4096) names.set(signer, name); }
    const vv = { ...v, miner: name };
    const s = slotOf(index);
    const had = s.votes.get(signer);
    if (had && had.batchRoot !== vv.batchRoot) {
      if (equivocators.size < EQUIVOCATORS_MAX) equivocators.add(signer);
      s.agree.delete(signer);
      fork(index, 'a miner signed two different roots for one batch (equivocation)', { miner: signer, a: had, b: vv, sticky: true });
      return { ok: false, why: 'equivocation', evidence: [had, vv] };
    }
    if (!allow && !had && s.votes.size >= maxVoters) { stats.crowded++; return { ok: false, why: `too many voters for one batch (${maxVoters}, and this quorum has no allowlist)` }; }
    // A vote this miner has ALREADY cast for this batch — the same signed statement, published again (a miner
    // resends what it signed after every restart; anyone can copy a record). The stored one stays. A copy used to
    // replace it, unsigned fields and all, which is how a vote with a good finalSig could be swapped for the same
    // vote with a bad one. The one thing a copy may still bring is a finality signature where none is held: with a
    // finalDomain it has to prove itself (judgeFinal, which also lets a GOOD one stand in for a stored bad one);
    // without one it is taken only where the stored vote carries none at all.
    const again = !!had && sameSigned(had, vv);
    const cur = again ? had : vv;
    if (!again) s.votes.set(signer, vv);
    else if (!hasSig(had) && hasSig(vv)) { had.finalSig = vv.finalSig; had.final = vv.final; had.fills = vv.fills; }
    // HOP STAMPS (docs/L3-SCORECARD.md, the multi-host section): when this miner's first copy of the vote arrived, on
    // this host's clock. Kept beside the vote, never on it — a field a miner could also send is not a measurement.
    if (!again && (stampOf(vv.t6) || stampOf(vv.t7) || stampOf(vv.tq))) { if (!s.rx) s.rx = new Map(); s.rx.set(name, rx); stats.stamped++; }
    stats.votes++;
    if (finalDomain) judgeFinal(s, again ? { ...had, finalSig: vv.finalSig, fills: vv.fills, final: vv.final } : vv, pre);
    classify(s, cur);
    settleFinality(s);
    return { ok: true, final: s.final, agree: s.agree.size, dissent: s.dissent.size, halted };
  }

  /// how many fills that batch produced. The batch itself does not carry it (a batch carries no fills, by design):
  /// the caller's own count when it gave one (announce), zero for the empty fillsRoot; otherwise the votes are where
  /// it lives — with a finalDomain, the count the most VERIFIED finality signatures were made over (a miner signs
  /// its count into its L3Final, so one miner with a wrong number cannot pick the Final the others' signatures then
  /// fail against); without one, the first agreeing vote's, as before.
  function fillsOf(s) {
    const known = knownFills(s); if (known != null) return known;
    if (finalDomain) {
      const tally = new Map(); let best = null;
      for (const m of s.agree) { const f = s.finals.get(m); if (f && !f.bad) tally.set(f.fills, (tally.get(f.fills) || 0) + 1); }
      for (const [n, c] of tally) if (!best || c > best[1] || (c === best[1] && n < best[0])) best = [n, c];
      if (best) return best[0];
    }
    for (const m of s.agree) { const v = s.votes.get(m); if (v && Number.isFinite(Number(v.fills))) return Number(v.fills); }
    return 0;
  }
  /// the agreeing miners' finality signatures (miner.js signs the EIP-712 L3Final with an `ok` vote when it knows the
  /// RollaBookL3 address), sorted by signer address ascending — the order RollaBookL3.attest requires, which is also
  /// how it proves they are distinct. A miner that voted without one is simply absent here; the engine checks the
  /// count against the on-chain threshold before it attests, and asks again later when more votes have arrived.
  /// With a finalDomain these are the VERIFIED ones made over the batch's fill count, and no other (judgeFinal).
  function finalSigsOf(s) {
    const out = [];
    if (finalDomain) { const n = fillsOf(s); for (const m of s.agree) { const f = s.finals.get(m); if (f && !f.bad && f.fills === n) out.push({ miner: m, sig: f.sig, final: f.final }); } }
    else for (const m of s.agree) { const v = R2 ? (s.recs ? s.recs.get(m) : null) : s.votes.get(m); if (hasSig(v)) out.push({ miner: m, sig: v.finalSig, final: v.final || null }); }
    return out.sort((a, b) => (a.miner < b.miner ? -1 : a.miner > b.miner ? 1 : 0));
  }

  /// the agreeing votes' hop stamps, in the order they ARRIVED here: [{ miner, t6, tq, t7, rx }] — t6/tq/t7 on the miner's
  /// clock as it sent them, rx on this host's. The threshold-th entry is the deciding vote. null when no agreeing
  /// vote carried a stamp (a fleet that predates them), so onFinal's payload is unchanged for it.
  function stampsOf(s) {
    if (!s.rx) return null;
    const out = [];
    for (const m of s.agree) { const v = s.votes.get(m), rx = s.rx.get(m); if (v && rx) out.push({ miner: m, t6: stampOf(v.t6), tq: stampOf(v.tq), t7: stampOf(v.t7), rx }); }
    return out.length ? out.sort((a, b) => a.rx - b.rx) : null;
  }

  /// advance finality through contiguous finalized batches, firing onFinal in order.
  /// `only`: the one slot that has just changed (a batch announced into it, a vote counted in it). A slot's agreeing
  /// set and its batch change nowhere else, so no other slot can have become final since the last call — and looking
  /// at every slot on every announce and every vote was the other half of the quadratic history (see prune).
  function settleFinality(only = null) {
    const ripe = (s) => { if (!s.final && s.batch && s.agree.size >= threshold) { s.final = true; stats.finalized++; resolveForks(s.index); } };
    if (only) ripe(only); else for (const s of batches.values()) ripe(s);
    if (halted) return;
    for (;;) {
      const next = batches.get(finalIndex + 1);
      if (!next || !next.final) break;
      finalIndex++;
      const epoch = Number(next.batch.epoch), fills = fillsOf(next);
      // the batch is final: every miner that agreed earns its µROLLA for it (rewards.js). Paying only the agreeing
      // set is the whole incentive — a miner that did not replay, or replayed differently, is not paid for it.
      const credit = rewards ? rewards.creditBatch({ epoch, index: next.index, fills, miners: [...next.agree] }) : null;
      try { onFinal && onFinal({ index: next.index, epoch, fills, batch: next.batch, batchRoot: next.root, votes: next.agree.size, miners: [...next.agree], finalSigs: finalSigsOf(next), credit, stamps: stampsOf(next) }); }
      catch (e) { logger && logger(`[l3quorum] onFinal failed at ${next.index}: ${e.message}`); }
    }
  }

  return {
    announce, vote,
    get finalIndex() { return finalIndex; },
    get head() { return head; },
    get halted() { return halted; },
    get held() { return held; },
    /// the sorted finality signatures a batch has NOW (more may have arrived since onFinal fired), with the fill
    /// count the agreeing miners signed; null until the batch is known
    finalSigsOf(index) { const s = batches.get(Number(index)); return s ? { index: s.index, root: s.root, final: s.final, fills: fillsOf(s), sigs: finalSigsOf(s) } : null; },
    /// resume finality at `from` (the first index this quorum is expected to finalize): a restarted rig re-announces
    /// the batches from there and replays the votes, and the chain continues instead of waiting forever for batches
    /// nobody will announce again. Only before anything was announced; a quorum that already runs keeps its state.
    start(from) { if (batches.size || finalIndex >= 0) return finalIndex; const f = Math.max(0, Number(from) || 0); finalIndex = f - 1; return finalIndex; },
    /// hold(true): a replay is in progress — track everything above finalIndex and refuse no vote for being far from
    /// the head, exactly as before the bound existed. hold(false): the replay has caught up; bound what is left.
    /// The rig holds from a shard's boot until the votes topic has been read up to where it stood at boot.
    hold(on = true) { held = !!on; if (!held) prune(); return held; },
    /// a batch's standing, for /v1/l3/status and the miner's /metrics
    at(index) { const s = batches.get(Number(index)); return s ? { index: s.index, root: s.root, final: s.final, agree: [...s.agree], dissent: [...s.dissent.keys()], votes: s.votes.size } : null; },
    forks: () => forks.slice(-32),
    /// dissents the quorum absorbed (no fork raised): the same evidence shape as a fork
    dissents: () => dissentLog.slice(-32),
    /// forks a later quorum settled: the batch reached the threshold after the dispute was raised
    resolvedForks: () => resolved.slice(-32),
    rewards,
    /**
     * judge a fork, off chain for now (docs/L3-MINERS.md §9.2 wants an on-chain arbiter). The evidence is already
     * here: the sequencer's signed batch and every miner's signed vote. `dissenterWasRight` decides who pays.
     */
    judge(index, { dissenterWasRight = false } = {}) {
      const s = batches.get(Number(index)); if (!s || !rewards) return null;
      const r = rewards.judge({ epoch: Number(s.batch?.epoch || 0), index: Number(index), fills: fillsOf(s),
                                agreers: [...s.agree], dissenters: [...s.dissent.keys()], dissenterWasRight });
      logger && logger(`[l3quorum] fork ${index} judged: ${dissenterWasRight ? 'the dissenter was right' : 'the dissenter was wrong'}`);
      return r;
    },
    equivocators: () => [...equivocators],
    threshold, pendingKeep, rules: R2 ? 2 : 1,
    /// resume after a fork has been judged off chain. Deliberately explicit: nothing clears a halt by itself.
    resume({ forget = false } = {}) { if (forget) { forks.length = 0; forksDropped = 0; openForks = 0; openAt.clear(); disagreeAt.clear(); } halted = false; settleFinality(); return { halted, forks: openForks }; },
    status() {
      const pending = [];
      for (const s of batches.values()) if (!s.final) pending.push({ index: s.index, agree: s.agree.size, dissent: s.dissent.size, has: !!s.batch });
      pending.sort((a, b) => a.index - b.index);
      // the dropped range finality has not passed; `reached`: finality is standing at it, and only a re-read moves it
      const hole = holeFrom != null && holeTo > finalIndex ? { from: Math.max(holeFrom, finalIndex + 1), to: holeTo, reached: finalIndex + 1 >= holeFrom && !batches.has(finalIndex + 1) } : null;
      return { threshold, rules: R2 ? 2 : 1, finalIndex, head, halted, forks: openForks, forksEvidenceDropped: forksDropped, resolvedForks: resolved.length, lastFork: forks.length ? forks[forks.length - 1] : null,
               equivocators: [...equivocators], tracked: batches.size, pending: pending.slice(0, 16), ...stats, dissentsBy: { ...stats.dissentsBy },
               pendingKeep, held, hole, finalityChecked: !!finalDomain,
               rewards: rewards ? rewards.state() : null };
    },
  };
}
