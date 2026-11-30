// engine/l3/miner/miner.js — an L3 miner: it consumes a shard's sequenced batches, replays them into ITS OWN
// book, recomputes the roots, and publishes a signed vote or a signed dissent.
//
// The miner is the decentralisation (L3-SIDECHAIN.md §4). It trusts nothing it is told:
//   * it recomputes every order's EIP-712 hash from the order's own fields, so a batch that merely CLAIMS a
//     hash proves nothing;
//   * it recovers every signature itself (verify.js's worker pool — docs/L3-MINERS.md §6: this is the whole
//     per-order cost of the venue), and refuses an order whose signer is neither the user nor an authorised
//     session key;
//   * it recomputes ordersRoot from the ops in the order the batch lists them, so a reordering is visible;
//   * it MATCHES — the batch does not contain the fills, by design, so the only way to produce a fillsRoot is
//     to run a book. A miner that did not match cannot vote;
//   * it recomputes batchRoot and compares with the sequencer's. Equal → a vote. Different → a dissent that
//     carries the miner's own roots, so the disagreement is localisable (different ordersRoot = different
//     orders; same ordersRoot, different fillsRoot = the books disagree about matching).
//
// Its book is the JS matcher by default and the native book with L3_NATIVE=1 (one bookd process per market and
// outcome, its own journal) — the two agree fill for fill and produce the same transcript hash
// (native/book/diff.mjs), so a disagreement between the two IMPLEMENTATIONS would show up as a dissent instead
// of hiding inside one of them. That is the strongest argument for the native backend being available here.
//
// Durability: the miner keeps its own copy of the log (`<shard>.batches.jsonl`) and of everything it signed
// (`<shard>.votes.jsonl`). That is data availability — every validator holds the log (§3 of the sidechain doc)
// — and it is how a restart catches up without asking the sequencer for anything: replay the local journal,
// then resume the subscription at lastOffset+1.
//
// Sign once, resend always (signed.js): what the miner signed for an index is written down before it is sent, and
// a batch it meets again — after a checkpoint restore, a journal that would not replay, a venue checkpoint — gets the
// vote it already has, never a second signature. A miner whose recomputed root differs from the one it signed
// publishes NOTHING new for that index and reports `selfContradiction`.
//
// A stall is not terminal and cannot be ordered from outside: a record in the orders topic that is not a batch
// signed by an allowed sequencer is ignored and counted; a batch the miner cannot apply draws a signed DISSENT that
// says why; only a gap in the index chain (or a book that broke mid-batch) stalls, and fleet.js re-arms that.
//
// Observability: /healthz and /metrics in the shape engine/rolla-node.mjs established.
import fs from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import http from 'node:http';
import path from 'node:path';
import { createBook } from '../matcher.js';
import { parseL3Order, BOOK_DOMAIN } from '../desk.js';
import { fillsRootOf, ordersRootOf, batchRootOf, voteDigestOf, merkleProof, fillLeaf, shardId, ZERO32 } from './merkle.js';
import { createVerifier, recoverDigestSigner } from './verify.js';
import { signDigest, signFinal } from './sign.js';
import { createQuorum, dissentCause } from './quorum.js';
import { createSigned } from './signed.js';
import * as checkpoint from './checkpoint.js';
import { rewardsFromEnv } from './rewards.js';
import { ordersTopic, votesTopic } from './log.js';
import { createCommitState } from './commit-state.js';
import { parseShard, genesisRootOf, sealDigestOf, isSealOf, GEN_CAP, RULES_CAP, LAYOUT_CAP, rulesOf, thresholdFor, isParentOf, isLayoutParent, isLayoutSuccessor } from './generation.js';
import { coreBookFactory, coreRoots, coreStats } from './native-core.js';
import { createDiskProbe, floorOf, below, mbOf } from './disk.js';

const lower = (a) => String(a || '').toLowerCase();
const RULESET_1 = Object.freeze({ version: 1, finalAt: 'vote', capsSigned: false, threshold: 'configured' });
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const hex32 = (x) => (typeof x === 'string' && HEX32.test(x) ? x : ZERO32);
const safeInt = (x) => Number.isSafeInteger(Number(x)) && Number(x) >= 0 && x !== null && x !== '' && typeof x !== 'boolean';
/// this host's wall clock in integer MICROSECONDS since the epoch: the clock T6 and T7 are stamped on. Date.now() is a
/// millisecond, and a miner's dwell at low load is a few of them; performance.now() is monotonic and sub-microsecond,
/// anchored to the wall clock once at process start (timeOrigin). A cross-host reader corrects it with the host's
/// measured clock offset (engine/l3/scorecard/clock.js) before subtracting another host's stamp.
const wallUs = () => Math.round((performance.timeOrigin + performance.now()) * 1000);

/**
 * buildId(env) — which build this is, for the vote and the status: `L3_BUILD` when the image sets it (the image's
 * commit is the useful answer), else `<name>@<version>` of the nearest package.json above this file — the miner
 * repo's in the public image, the app's in the monorepo. On 2026-11-29 the fleet ran two images (96d2dc6 on two
 * machines, 9358df9 on one) that differed in exactly one restore rule, and telling which machine ran which meant
 * matching image build times against deploy times by hand. Read once.
 */
let BUILD_ID;
export function buildId(env = process.env) {
  if (env && env.L3_BUILD) return String(env.L3_BUILD).slice(0, 64);
  if (BUILD_ID !== undefined) return BUILD_ID;
  BUILD_ID = null;
  try {
    let d = path.dirname(new URL(import.meta.url).pathname);
    for (let k = 0; k < 6 && !BUILD_ID; k++, d = path.dirname(d)) {
      try { const j = JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8')); if (j && j.version) BUILD_ID = `${j.name || 'l3-miner'}@${j.version}`; } catch { }
    }
  } catch { }
  return BUILD_ID;
}

// ---------------------------------------------------------------------------------------- the shard's books
/// The deterministic state machine a batch is applied to — the SAME code in the sequencer and in every miner,
/// which is the only way two processes can be expected to agree. A shard holds one book per (market, outcome):
/// books never share state, so a shard with many markets needs no coordination inside itself.
///
/// `seq` is the shard's op counter, not a book's matcher sequence: each book numbers its own sequence, so the
/// shard needs a counter of its own for the batch's seqFrom/seqTo. It counts applied ops, nothing else, so it is
/// identical on every replica.
///
/// The epoch book commitment (`bookHash()`) is commit-state.js's: `L3_COMMIT=bookhash` (default) rebuilds a root
/// over every resting order, `L3_COMMIT=tree` keeps the incremental Merkle-treap fed from the book's own events
/// — an order that rests, a maker partially filled or filled out, a cancel that hits — right here in apply(), so
/// the boundary is a read. `commit` is a mode string or createCommitState's options; unset, the environment decides.
/// Read a JSONL file a line at a time without materialising it. `fs.readFileSync(f,'utf8').split('\n')` on a
/// journal capped at L3_JOURNAL_MAX_BYTES (16 MB) costs a 16 MB buffer, a ~32 MB V8 string, an array of tens of
/// thousands of strings and then a filtered copy of that array — about 100 MB of transient allocation, twice per
/// shard (batches and votes). A fleet member starts ~80 shards one after another, and with 6 shards up a miner was
/// already holding 386 MB of a 964 MB machine. `onLine` returning false stops the read.
const MAX_LINE = 8 << 20;          // a journal line is a batch; 8 MB is past the broker's own message limit
export function eachLine(file, onLine, chunkBytes = 1 << 20) {
  let fd;
  try { fd = fs.openSync(file, 'r'); } catch { return; }
  try {
    const buf = Buffer.allocUnsafe(chunkBytes);
    // A StringDecoder, not buf.toString(): a chunk boundary falls wherever the file says, and a plain decode of a
    // chunk that ends mid-code-point yields U+FFFD and corrupts that line's JSON. A market question carries
    // arbitrary UTF-8, so this is not theoretical — the test writes '€', '¥' and 日本語 across every boundary.
    const dec = new StringDecoder('utf8');
    let tail = '';
    for (;;) {
      const read = fs.readSync(fd, buf, 0, chunkBytes, null);
      if (read <= 0) break;
      const text = tail + dec.write(buf.subarray(0, read));
      let from = 0;
      for (;;) {
        const nl = text.indexOf('\n', from);
        if (nl < 0) break;
        const line = text.slice(from, nl); from = nl + 1;
        if (line && onLine(line) === false) return;
      }
      tail = text.slice(from);
      // a line longer than this is not one of ours. The bound is absolute: as a multiple of the chunk it threw away
      // every ordinary line whenever the chunk was small, which is exactly how the tests read the file.
      if (tail.length > MAX_LINE) tail = '';
    }
    tail += dec.end();
    if (tail && onLine(tail) === false) return;
  } finally { try { fs.closeSync(fd); } catch { } }
}

export function createShardState({ newBook = null, logger = null, commit = null, env = process.env, native = false } = {}) {
  // `native`: the in-process C++ book (native-core.js) for every book of this shard — L3_NATIVE_SEQ / L3_NATIVE_REPLAY
  // decide it in the callers, never here (one process can hold a sequencer's state and a miner's). Without the addon it
  // is matcher.js, after one log line.
  const make = newBook || (native && coreBookFactory({ env, logger, what: 'the shard state' })) || (() => createBook());
  const books = new Map();     // `${market}:${outcome}` → book
  let seq = 0, applied = 0, fills = 0, cancels = 0, rejects = 0;
  const resting = () => { const out = []; for (const b of books.values()) for (const o of b.orders()) out.push(o); return out; };
  const cs = createCommitState({ ...(typeof commit === 'string' ? { mode: commit } : (commit || {})), resting, env, logger });
  const keyOf = (market, outcome) => `${Number(market)}:${Number(outcome)}`;
  function bookFor(market, outcome) {
    const key = keyOf(market, outcome); let b = books.get(key);
    if (!b) { b = make(key); books.set(key, b); }
    return b;
  }
  /// apply one op. Returns the matcher's result for an add, { fills: [] } for a cancel.
  /// `parsed`: the op's order, already through parseL3Order — a miner parses every order BEFORE it applies the first
  /// (handleBatch), so that an order that does not parse costs a dissent and not a half-applied batch.
  function apply(op, parsed = null) {
    seq++; applied++;
    if (op.t === 'cancel') {
      const b = books.get(keyOf(op.market, op.outcome));
      const o = b ? b.cancel(op.hash) : null;
      if (o) { cancels++; cs.cancelled(o.hash); } else rejects++;
      return { fills: [], cancelled: !!o, remaining: o ? o.remaining : 0n, reason: o ? null : 'unknown order' };
    }
    const o = parsed || parseL3Order(op.order);
    // `rem`: what is left of a partly filled order a GENESIS batch carries over from the sealed generation (docs/L3-MINERS.md
    // §7.4). The sequencer's claim, bounded here by the signed size and on chain by the order's cumulative fill. A value
    // outside (0, size] is a reject. A miner refuses `rem` anywhere but a genesis batch BEFORE it gets here (handleBatch).
    let remaining;
    if (op.rem != null) {
      try { remaining = BigInt(op.rem); } catch { remaining = -1n; }
      if (!(remaining > 0n) || remaining > o.size) { rejects++; return { fills: [], rested: false, remaining: 0n, reason: 'bad rem', seq: 0 }; }
    }
    const b = bookFor(o.marketId, o.outcome);
    const user = lower(o.user);
    const r = b.add({ hash: op.hash, user, buy: o.buy, price: o.price, size: o.size, ...(remaining != null ? { remaining } : {}), postOnly: o.postOnly, ioc: o.ioc, ts: op.at || 0 });
    fills += r.fills.length; if (r.reason) rejects++;
    cs.applied(r, { hash: op.hash, user, buy: o.buy, price: o.price });   // the makers it hit, and itself if it rests
    return r;
  }
  return {
    apply, bookFor, books, resting, commit: cs,
    /// Put the shard's op counter back where a checkpoint left it. The batch's seqFrom/seqTo are this counter, so
    /// a restored shard that started it over would describe ranges the sequencer never sealed.
    restoreSeq(n) { const v = Number(n); if (!Number.isInteger(v) || v < 0) throw new Error(`restoreSeq: ${n}`); seq = v; return seq; },
    /// seed the commitment from the books as they stand — what a checkpoint restore needs once the books are back
    /// (a no-op in bookhash mode, where root() walks the books anyway)
    seedCommit() { cs.seed(resting()); cs.flush(); },
    /// the epoch-boundary book commitment: bookHashOf(resting()) or the tree's root, by L3_COMMIT
    bookHash: () => cs.root(),
    /// push the buffered commitment updates to the tree (a batch boundary; a no-op for bookhash)
    flush: () => cs.flush(),
    get seq() { return seq; },
    get size() { let n = 0; for (const b of books.values()) n += b.size; return n; },
    stat: () => ({ seq, applied, fills, cancels, rejects, books: books.size, resting: (() => { let n = 0; for (const b of books.values()) n += b.size; return n; })(), commit: cs.stats(),
                   ...(native ? { native: { core: [...books.values()].filter((b) => b.native === 'core' && !b.migrated).length, migrated: [...books.values()].filter((b) => b.migrated).length } } : {}) }),
    close() { for (const b of books.values()) { try { b.close?.(); } catch (e) { logger && logger(`[l3miner] book close failed: ${e.message}`); } } books.clear(); cs.close(); },
  };
}

/// the book factory the environment asks for. L3_NATIVE=1 uses native/book/bookd (one process per market and
/// outcome, journalled beside the miner's own); the client is imported lazily because it spawns a process and
/// needs the built binary, which a JS-only miner must not require. Note the one deliberate semantic difference
/// (L3-NATIVE-BOOK.md §3.7): the native book is a tick grid and REFUSES off-tick prices instead of rounding
/// them, so a miner may only run it for a shard whose prices are multiples of L3_TICK_SIZE. Running it for any
/// other market would produce honest dissents on every batch.
export async function bookFactory({ env = process.env, dir = null, logger = null } = {}) {
  if (env.L3_NATIVE !== '1') return () => createBook();
  const { createNativeBook } = await import('../native.js');
  const tickSize = BigInt(env.L3_TICK_SIZE || 10n ** 14n);
  return (key) => createNativeBook({ journal: dir ? path.join(dir, `${key.replace(':', '-')}.book`) : null, tickSize, log: logger });
}

// ------------------------------------------------------------------------------------------------ the miner
/**
 * createMiner({ shard, log, account, ... })
 *   shard       the shard id, e.g. the market id as a string
 *   log         a Log (log.js) — the replicated log, NOT a printer (`logger` is the printer)
 *   account     a viem account (its key never leaves the process; only the address is ever printed)
 *   domain      the RollaBook EIP-712 domain the orders were signed under (BOOK_DOMAIN(chainId, book))
 *   dir         where the journal lives
 *   newBook     book factory (default the JS matcher)
 *   verifier    a verifier (default one of its own, L3_VERIFY_WORKERS workers)
 *   sequencers  allowlist of sequencer addresses, or null for "any signature"
 *   grantOf     optional async (user, key) => { expiry, used, max } — without it, an order signed by a key
 *               other than the user is accepted on the sequencer's word and counted in `unchecked`
 *   watchVotes  also track every miner's votes (its own included), so the miner knows what is final — and what
 *               it has earned in µROLLA (rewards.js) — without asking the engine or the operator
 *   commit      the epoch book commitment: 'bookhash' | 'tree' or createCommitState's options (default L3_COMMIT)
 *   bookL3      the RollaBookL3 address (default PREDICT_BOOK_L3 / L3_BOOK_L3). With it, every `ok` vote also carries
 *               `finalSig`: the EIP-712 `L3Final(shardId, index, batchRoot, prevRoot, fillsRoot, fills)` under
 *               BOOK_DOMAIN(domain.chainId, bookL3) — exactly RollaBookL3.finalDigest — which is what the engine
 *               brings on chain in attest() (docs/L3-MINERS.md §4, L3_SETTLE=root). Unset: votes carry no finality
 *               signature, and the batch can be final off chain but never attested.
 *   build       the build id carried in every vote and in status (default buildId(env): L3_BUILD, else the package version)
 *   tamper      TEST HOOK: (batch, fills) => fills — a Byzantine miner. Never set in production.
 */
export function createMiner({
  shard, log, account, domain = null, dir = null, newBook = null, verifier = null, workers = null,
  sequencers = null, grantOf = null, watchVotes = true, threshold = 2, staleMs = 30000, commit = null,
  bookL3 = null, tamper = null, onBatch = null, onVote = null, logger: logFn = console.log, env = process.env, build = undefined, disk = null,
} = {}) {
  if (!shard) throw new Error('a miner needs a shard');
  if (!log) throw new Error('a miner needs a log');
  if (!account?.address) throw new Error('a miner needs an account');
  const address = lower(account.address);
  const BUILD = build === undefined ? buildId(env) : build;
  // HOP STAMPS (docs/L3-SCORECARD.md, the multi-host section): every vote this miner publishes carries `t6`, the
  // moment its handler was handed the batch, `tq`, the moment the signed vote joined the append pipeline (the end of
  // this miner's work on the batch — what follows is waiting behind the previous vote's produce round trip), and `t7`,
  // the moment the vote was handed to the log client — all in integer microseconds of this host's wall clock (wallUs). UNSIGNED, like `build` and `caps`: outside voteDigestOf,
  // the vote signature and the L3Final, never written to the signing record or the journal (a resent vote is stamped
  // afresh at its send, or not at all), so an engine that predates them ignores them. L3_VOTE_STAMPS=0 turns them off.
  const STAMPS = String(env.L3_VOTE_STAMPS ?? '1') !== '0';
  const dom = domain || BOOK_DOMAIN(Number(env.CHAIN_ID || 46630), env.PREDICT_BOOK || '0x' + '00'.repeat(20));
  // An EMPTY allowlist means "any signer", not "nobody": run.mjs always passes an array (`L3_SEQUENCERS.split(',')`)
  // and says so in its own warning, but `[]` is truthy, so an unset L3_SEQUENCERS built a Set that matches no
  // address and every batch would stall its shard with "not signed by a known sequencer". Production sets the
  // variable, so this never fired there — it was waiting for the first deployment that did not.
  const allowSeq = sequencers && [...sequencers].length ? new Set([...sequencers].map(lower)) : null;
  // the finality domain: the same EIP-712 domain shape as the orders, on the RollaBookL3 address
  const finalBook = (() => { const b = bookL3 || env.PREDICT_BOOK_L3 || env.L3_BOOK_L3 || ''; return /^0x[0-9a-fA-F]{40}$/.test(b) ? b : null; })();
  const finalDomain = finalBook ? BOOK_DOMAIN(Number(dom.chainId), finalBook) : null;
  const sid = shardId(shard);
  // SHARD GENERATIONS (generation.js, docs/L3-MINERS.md §7.4). A generation-1 shard (today's string) runs none of the
  // genesis rules below; a `<base>.g<N>` shard begins at a GENESIS batch that carries the sealed parent's resting orders.
  const SHARD = parseShard(shard), GEN = SHARD ? SHARD.gen : 1, PARENT = GEN > 1 ? `${SHARD.base}${GEN > 2 ? `.g${GEN - 1}` : ''}` : null;
  // THE RULE-SET (generation.js RULESETS, docs/L3-MINERS.md §7.7), from the shard string alone. Rule-set 1 — every shard
  // that exists — runs exactly as before. Rule-set 2 (a `.r2` re-anchor): L3Final signed once the batch is FINAL, the
  // vote's caps inside its signed digest, the BFT threshold. A rule-set this build does not know is not run at all.
  const RULES = SHARD ? rulesOf(shard) : RULESET_1;
  if (!RULES) throw new Error(`shard ${shard}: rule-set ${SHARD && SHARD.rules} is not one this build knows — run a build that does`);
  const FINAL_AT_FINALITY = RULES.finalAt === 'final';
  const allowMiners = (env.L3_MINERS_ALLOW || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  const THRESHOLD = thresholdFor(RULES, { configured: threshold, n: allowMiners.length || Number(env.L3_QUORUM_N) || 0 });
  let sealed = null;                                   // { successor, index, root, offset, at }: this chain is closed (a seal record)
  // L3_NATIVE_REPLAY=1 (native-core.js): replay in the in-process C++ book and compute the three roots natively — the
  // same fills, the same roots, so the same votes as a JS miner; without the addon, one log line and matcher.js. It
  // wins over L3_NATIVE (bookd, a process per book) when both are set. A Byzantine test hook (`tamper`) keeps the JS
  // roots so the fills it rewrites are the ones hashed.
  const NATIVE_REPLAY = env.L3_NATIVE_REPLAY === '1';
  // L3_NATIVE_BOOK=0: the native roots with matcher.js's book (from JavaScript the C++ book is not faster per op)
  let make = newBook || (NATIVE_REPLAY && env.L3_NATIVE_BOOK !== '0' && coreBookFactory({ env, logger: logFn, what: 'L3_NATIVE_REPLAY' })) || (() => createBook());   // bookd replaces it in start() when asked
  const NR = NATIVE_REPLAY ? coreRoots({ env, logger: logFn, what: 'L3_NATIVE_REPLAY' }) : null;
  const rootsOf = {
    orders: NR ? NR.orders : ordersRootOf,
    fills: NR && !tamper ? NR.fills : fillsRootOf,
    batch: NR ? NR.batch : batchRootOf,
  };
  const newState = () => createShardState({ newBook: make, logger: logFn, commit, env });
  let state = newState();
  const v = verifier || createVerifier({ domain: dom, workers: workers == null ? (env.L3_VERIFY_WORKERS != null ? Number(env.L3_VERIFY_WORKERS) : null) : workers, logger: logFn });
  const ownVerifier = !verifier;
  const orders = ordersTopic(shard), votes = votesTopic(shard);
  const rewards = watchVotes ? rewardsFromEnv(env) : null;
  // The miner's OWN view of finality: what it has earned, whether it sees a fork. It decides nothing — the engine's
  // quorum does — so its window is small (L3_QUORUM_PENDING, 1024 here against the engine's 4096): a fleet member
  // holds one of these per shard on a 1 GB machine, and on 2026-11-29 the ones on halted shards held 7,000 to 54,000
  // slots each and took the process down with them (exit 134, four times in three days).
  // Rule-set 2: this view is also what DECIDES when this miner signs L3Final (onOwnFinal) — so it takes the allowlist
  // when one is configured (L3_MINERS_ALLOW) and the BFT threshold; it only ever signs a batch this miner itself agreed
  // with, so a view fooled into "final" can make it sign nothing it would not have signed at vote time under rule-set 1.
  const quorum = watchVotes ? createQuorum(FINAL_AT_FINALITY
    ? { threshold: THRESHOLD, rules: RULES.version, miners: allowMiners.length ? allowMiners : null, rewards, logger: logFn, pending: Math.max(64, Number(env.L3_QUORUM_PENDING || 1024)), onFinal: (f) => onOwnFinal(f) }
    : { threshold, rewards, logger: logFn, pending: Math.max(64, Number(env.L3_QUORUM_PENDING || 1024)) }) : null;
  if (FINAL_AT_FINALITY && !watchVotes && finalDomain) logFn(`[l3miner] ${shard}: rule-set 2 signs L3Final only once a batch is final in this miner's view of the votes — with watchVotes off it signs none`);
  // what this miner has signed, per index (signed.js): consulted before every signature, written before every send
  const signed = createSigned({ dir, shard, address, keep: Number(env.L3_SIGNED_KEEP || 128), fsync: env.L3_SIGNED_FSYNC === '1', logger: logFn });

  // THE DISK GUARD (disk.js). A full miner disk once forked shards for good (2026-11-11: journals and signing records
  // could not be written, and the miners came back replaying truncated journals). Below L3_MINER_DISK_FLOOR_MB (128;
  // 0 turns it off) on this miner's volume a batch is not applied and nothing is signed: the miner STALLS with the
  // reason on /healthz (stalledDisk) instead of writing a journal line or a signing record it might lose — a stalled
  // miner is one vote short, a miner with a torn record can equivocate. The fleet re-arms it once space is freed.
  // `disk`: a probe shared by the fleet's miners (else one on `dir`, cached 5 s).
  const DISK_FLOOR = floorOf(env, 'L3_MINER_DISK_FLOOR_MB', 128);
  const diskProbe = DISK_FLOOR ? (disk || (dir ? createDiskProbe({ dir, ttlMs: 5000 }) : null)) : null;
  let stalledDisk = false;
  let jBatches = null, jVotes = null;
  if (dir) { fs.mkdirSync(dir, { recursive: true }); jBatches = path.join(dir, `${shard}.batches.jsonl`); jVotes = path.join(dir, `${shard}.votes.jsonl`); }
  // A journal grew without bound, and a hot shard shows what that costs: 19092's pair reached 78 MB and was still
  // growing, while the fleet's 3 GB volumes sat at 100 % — after which every append failed with ENOSPC and the
  // miners came back replaying truncated journals (2,811 forks across 8 halted shards).
  // The cap is checked at a BATCH BOUNDARY, before the batch/vote pair is written, so the journal always ends on a
  // complete pair; when it trips the journal is CLOSED FOR GOOD rather than rotated. That keeps its head, which is
  // what makes it worth anything: replayJournal() refuses a journal that does not start at batch 0, so rotating
  // would throw the whole thing away, while a frozen journal still rebuilds the book up to its last batch and
  // `from = offset + 1` has the log supply the rest — the ordinary restart path, not a special one.
  const JOURNAL_MAX = Number(env.L3_JOURNAL_MAX_BYTES || 16 * 1024 * 1024);
  let jBytes = 0, jCapped = false;
  if (jBatches) for (const f of [jBatches, jVotes]) { try { jBytes += fs.statSync(f).size; } catch { } }
  const append = (file, rec) => { if (file) try { const line = JSON.stringify(rec) + '\n'; fs.appendFileSync(file, line); jBytes += Buffer.byteLength(line); } catch (e) { logFn(`[l3miner] journal append failed: ${e.message}`); } };
  /// Set a journal aside after a failed replay, keeping ONE copy for forensics. Both halves move together: the
  /// votes file is only a fallback for batch lines written before 2026-10-07 (they carry `root` themselves now), so
  /// leaving it behind meant a shard that discarded its journal kept appending to a votes file nothing would read
  /// again — 349 MB across 45 orphaned copies on one machine, two for each of the hot shards.
  function discardJournal() {
    if (!jBatches) return;
    const stamp = Date.now();
    for (const f of [jBatches, jVotes]) {
      try { for (const old of fs.readdirSync(dir)) if (old.startsWith(`${path.basename(f)}.corrupt.`)) fs.unlinkSync(path.join(dir, old)); } catch { }
      try { fs.renameSync(f, `${f}.corrupt.${stamp}`); } catch { }
    }
    jBytes = 0; jCapped = false;
  }
  // The checkpoint (checkpoint.js): the book as of a known batch, so a restart does not re-verify the log. Written
  // every L3_CHECKPOINT_BATCHES applied batches; 0 turns it off. A miner that has one starts from it instead of
  // replaying, which is the difference between seconds and the ~6.9 minutes of secp256k1 this fleet pays per
  // restart today — and the difference between possible and not once a shard's log holds millions of orders.
  const CHECKPOINT_EVERY = Math.max(0, Number(env.L3_CHECKPOINT_BATCHES ?? 200));
  const cpStats = { written: 0, loaded: 0, refused: 0, fetched: 0, fetchRefused: 0, fetchMs: 0, lastAt: null, lastIndex: -1, lastWhy: null, ms: 0 };
  // where to ask for one when this miner has none of its own (the engine's /v1/l3/checkpoint). L3_ENGINE_URL by
  // default on a fleet member, so joining is cheap without being configured for.
  const CHECKPOINT_URL = env.L3_CHECKPOINT_URL || env.L3_ENGINE_URL || '';
  const CHECKPOINT_BOOTSTRAP = String(env.L3_CHECKPOINT_BOOTSTRAP ?? '1') !== '0';
  const CHECKPOINT_FETCH_MS = Math.max(1000, Number(env.L3_CHECKPOINT_FETCH_MS || 15000));
  const cpStatsMore = { source: null, ownVerdict: null, skippedDisagreeing: 0 };
  let sinceCp = 0, sinceBoundary = 0;   // batches applied since the last checkpoint was written or restored / since the last epoch boundary

  /// Write this miner's checkpoint. `bookHash`: the commitment this miner computed for the batch it has just
  /// applied, when that batch is an epoch boundary it AGREES with — the only kind written in the ordinary course
  /// (see where it is called) — or null for a checkpoint of the book as it stands (not checkable against the log).
  function writeCheckpoint(bookHash) {
    if (!dir || !CHECKPOINT_EVERY) return;
    const t0 = Date.now();
    try {
      const snap = checkpoint.snapshot(state, { shard, index, epoch, prevRoot, offset, bookHash: bookHash && bookHash !== ZERO32 ? bookHash : null });
      // `dissents` is what builds before 2026-11-29 read to decide whether to trust this file (0: use it, anything
      // else: ask the venue first). This build does not read it — start() asks the LOG — but a fleet is rolled one
      // machine at a time and rolled back the same way, so the label is still written, and still honest.
      snap.dissents = m.dissents;
      // the batch it was written at, and whether that batch commits to this book: what start() checks against the log
      snap.batchRoot = prevRoot; snap.boundary = !!(bookHash && bookHash !== ZERO32); if (BUILD) snap.build = BUILD;
      checkpoint.write(dir, shard, snap);
      sinceCp = 0;
      cpStats.written++; cpStats.lastAt = new Date(t0).toISOString(); cpStats.lastIndex = index; cpStats.ms += Date.now() - t0;
    } catch (e) { cpStats.lastWhy = e.message; logFn(`[l3miner] ${shard}: could not write a checkpoint (${e.message})`); }
  }
  /**
   * ownCheckpoint(cp) → { verdict: 'clean' | 'differs' | 'unknown', why, offset, batchRoot }
   *
   * Is this miner's own checkpoint the book the VENUE committed to at that batch? Asked of the log, not of the file.
   *
   * A checkpoint is self-checking — it carries the bookHash its restored book must reproduce — and that proves the
   * file is intact, not that the book is right: a miner whose book had drifted wrote a checkpoint of the drifted
   * book, restored it at every restart because it passed its own check, and never asked the venue for a better one
   * (miner-1, three halted shards). The first answer to that was a LABEL: the file said how many dissents the miner
   * had on record when it wrote it, and anything but 0 was "tainted". The label judges the wrong thing. One dissent
   * a month ago taints every checkpoint for the life of the process, however right the book is today; a file from a
   * build that wrote no label (two of the three machines, 2026-11-29) is tainted wholesale; and a book that
   * drifted WITHOUT a dissent yet — the counters a restored checkpoint got wrong show up only at the next boundary
   * — is labelled clean.
   *
   * The evidence is in the log. An epoch-boundary batch carries the sequencer's bookHash for the book as of that
   * batch; a checkpoint written AT such a batch carries this miner's. Equal: this is the venue's book, whatever
   * happened before or since. Different: it is not. No boundary there (a file from before this rule, or the one a
   * boot writes of the book as it stands), no such batch in the log, or a log that cannot be read: unknown — and
   * unknown is not clean, exactly as an unlabelled file was not. The file still RESTORES in every case (it is the
   * fallback when the venue has nothing better); this only decides whether the venue is asked first.
   */
  async function ownCheckpoint(cp) {
    let found = null;
    try { found = await checkpoint.locateBatch(log, orders, Number(cp.index), { at: Number(cp.offset), root: HEX32.test(String(cp.batchRoot || '')) ? cp.batchRoot : null }); }
    catch (e) { return { verdict: 'unknown', why: `the log could not be read (${e.message})` }; }
    const b = found && String(found.batch.shard) === String(shard) ? found.batch : null;
    if (!b) return { verdict: 'unknown', why: `the log holds no batch ${cp.index}${cp.batchRoot ? ' with the root it was written at' : ''}` };
    if (!b.bookHash || b.bookHash === ZERO32) return { verdict: 'unknown', why: `batch ${cp.index} is not an epoch boundary, so the log does not say which book it left` };
    if (b.bookHash !== cp.bookHash) return { verdict: 'differs', why: `batch ${cp.index} commits to ${String(b.bookHash).slice(0, 12)}…, this file holds ${String(cp.bookHash).slice(0, 12)}…` };
    return { verdict: 'clean', why: null, offset: Number(found.offset), batchRoot: b.batchRoot };
  }

  /// may batch `next`'s pair be journalled? False once the shard's journal is full (or there is no journal at all).
  const size = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${n} B`);
  const journalRoom = (next) => {
    if (!jBatches || jCapped) return false;
    if (JOURNAL_MAX > 0 && jBytes >= JOURNAL_MAX) {
      jCapped = true;
      logFn(`[l3miner] ${shard}: journal is ${size(jBytes)} (L3_JOURNAL_MAX_BYTES ${size(JOURNAL_MAX)}) — closing it before batch ${next}; a restart replays what it holds and reads the rest from the log`);
      return false;
    }
    return true;
  };

  const m = { batches: 0, votes: 0, dissents: 0, badSigs: 0, unchecked: 0, gaps: 0, replayed: 0, verifyMs: 0, applyMs: 0, commitMs: 0, rootMs: 0, orders: 0, fills: 0, lastAt: 0, lastOffset: -1, errors: 0, voteFailures: 0, voteRetried: 0, waitingForLog: false,
    ignored: 0, malformed: 0, resent: 0, resentAtBoot: 0, alreadyInLog: 0, resigned: 0, selfContradictions: 0, votesPaused: 0 };
  const dissentsBy = {};                               // cause → count (quorum.js dissentCause), this process
  let index = -1, epoch = 0, prevRoot = ZERO32, offset = -1, stalled = null, subOrders = null, subVotes = null, started = false, stopping = false;
  let preparing = null, prepared = false;     // prepare(): the signing record caught up with the votes topic
  let lastVote = null, lastBookHash = ZERO32, inflight = Promise.resolve(), warnedDomain = false;
  let lastIgnored = null, lastDissent = null, contradiction = null, bootUnsent = null;
  const recent = new Map();                            // index → { batch, fills }, for challenge proofs
  const keepFills = Number(env.L3_KEEP_FILLS || 64);

  // ------------------------------------------------------------- the work, for one batch
  /// verify a batch's order signatures. Returns { ok, why, signers } — `ok` false means the batch itself is
  /// invalid (the sequencer admitted something the chain would refuse), which is a dissent, not a crash.
  async function verifyOps(ops) {
    const items = [], at = [];
    for (let i = 0; i < ops.length; i++) if (ops[i].t !== 'cancel') { items.push({ order: ops[i].order, signature: ops[i].sig }); at.push(i); }
    if (!items.length) return { ok: true, why: null };
    const t0 = process.hrtime.bigint();
    const out = await v.verifyOrders(items);
    m.verifyMs += Number(process.hrtime.bigint() - t0) / 1e6; m.orders += items.length;
    for (let k = 0; k < out.length; k++) {
      const op = ops[at[k]], r = out[k];
      if (!r) { m.badSigs++; return { ok: false, why: `op ${at[k]}: signature does not recover` }; }
      if (r.hash !== op.hash) { m.badSigs++; return { ok: false, why: `op ${at[k]}: the batch's order hash is not the EIP-712 hash of the order` }; }
      const user = lower(op.order?.user);
      if (r.signer !== user) {
        // a session key: the desk's grant decides, and only an RPC can read it
        if (op.signer && lower(op.signer) !== r.signer) { m.badSigs++; return { ok: false, why: `op ${at[k]}: the batch names a different signer` }; }
        if (grantOf) {
          let g = null; try { g = await grantOf(user, r.signer); } catch { g = null; }
          if (!g || Number(g.expiry) * 1000 <= (op.at || Date.now())) { m.badSigs++; return { ok: false, why: `op ${at[k]}: no live session grant for ${r.signer}` }; }
        } else m.unchecked++;
      }
    }
    return { ok: true, why: null };
  }

  /// A record in the orders topic that is NOT A BATCH — not an object, no index and root, or (with an allowlist)
  /// not signed by a sequencer this miner follows — is passed over and counted. It used to STALL the shard, and a
  /// stall was for good: `stalled` was never cleared, the fleet never restarted a shard, and a restart read the same
  /// record again. So one record written to `orders.<shard>` by anyone who could reach the broker stopped every
  /// miner on that shard, silently — no vote, no dissent, nothing for the engine's quorum to count.
  /// Passing over it is safe because of what a batch IS: the sequencer's signature over a root. A record without one
  /// commits nobody to anything; the chain goes on at the next real batch, and if a real batch is MISSING the index
  /// gap below still stops the miner. (With no allowlist a miner cannot tell — run.mjs warns — and nothing changes.)
  function ignore(off, why) {
    m.ignored++; lastIgnored = { offset: Number(off), why, at: Date.now() };
    if (m.ignored <= 5 || m.ignored % 100 === 0) logFn(`[l3miner] ${shard}: ignoring the record at offset ${off} — ${why} (${m.ignored} ignored so far; it is not a batch, so it is not applied and not voted on)`);
  }
  /// What would make apply() throw, found BEFORE the first op touches the book: `op N: why`, or null. A book is a
  /// state machine with no undo, so an exception at op 7 used to leave ops 0..6 applied, the batch unvoted and the
  /// shard stalled for good — on a half-applied book. `parsed[i]` is filled with each add's parsed order on the way.
  function malformedOp(ops, parsed) {
    for (let i = 0; i < ops.length; i++) {
      const op = ops[i];
      if (!op || typeof op !== 'object') return `op ${i} is not an op`;
      if (op.t === 'cancel') continue;
      if (!op.order || typeof op.order !== 'object') return `op ${i} carries no order`;
      try { parsed[i] = parseL3Order(op.order); } catch (e) { return `op ${i}: its order does not parse (${e.message})`; }
    }
    return null;
  }

  /// A SEAL record on this shard's orders topic: the sequencer has closed this chain and the market continues on
  /// `v.shard` (a later generation of the same base). Honoured only when it is signed by a sequencer this miner follows
  /// (any signature that recovers, without an allowlist — as for a batch); from then on nothing in this topic is applied
  /// or voted on, so a stale sequencer appending after the seal can never reach a threshold here. Not a stall.
  function judgeSeal(off, v) {
    const next = parseShard(v.shard);
    // a later generation of this base — or, on a market-wide chain whose market switched to one shard per outcome
    // (docs/L3-MINERS.md §7.8), one of that market's outcome shards at a later generation
    const later = !!SHARD && !!next && ((next.base === SHARD.base && next.gen > GEN) || isLayoutSuccessor(shard, v.shard));
    if (!later) { ignore(off, `a seal naming ${JSON.stringify(v.shard)}, which is not a later generation of ${shard}`); return; }
    let who = null;
    try { who = recoverDigestSigner(sealDigestOf({ parent: shard, successor: v.shard, index: v.index, root: v.root }), v.sig); } catch { who = null; }
    if (!who || (allowSeq && !allowSeq.has(who))) { ignore(off, `a seal not signed by a known sequencer (${who || 'no signature that recovers'})`); return; }
    sealed = { successor: String(v.shard), index: Number(v.index), root: v.root || null, offset: Number(off), at: Date.now() };
    logFn(`[l3miner] ${shard}: SEALED at offset ${off} — the chain ends at batch ${v.index} and the market continues on ${v.shard}; nothing after the seal is applied or voted on here (docs/L3-MINERS.md §7.4)`);
  }

  /// what a genesis batch must be before a single op of it is applied (refused → a signed dissent, the book untouched):
  /// it carries its descriptor, the descriptor names the generation and the parent the shard string itself implies, it
  /// counts its own ops, and it holds nothing but adds numbered from 1. → why, or null.
  function genesisShape(batch, ops) {
    const g = batch.genesis;
    if (!g || typeof g !== 'object') return 'genesis: batch 0 of a later generation carries no genesis descriptor';
    if (Number(g.gen) !== GEN) return `genesis: it says generation ${JSON.stringify(g.gen)}, the shard is generation ${GEN}`;
    // the parent the shard string implies (rule-set 1: exactly it; rule-set 2: the generation before at a rule-set no
    // higher) — or, for an outcome shard, an earlier generation of its MARKET's chain: the market was switched to one
    // shard per outcome (docs/L3-MINERS.md §7.8), possibly opting into rule-set 2 at the same time. Either way it is
    // inside the link below.
    const ownParent = RULES.version === 1 ? String(g.parent) === PARENT : isParentOf(String(g.parent), String(shard));
    if (!ownParent && !isLayoutParent(shard, g.parent)) return `genesis: it names parent ${JSON.stringify(g.parent)}, the shard continues ${RULES.version === 1 ? PARENT : `the generation before it (${PARENT} or a lower rule-set of it)`}`;
    if (Number(g.ops) !== ops.length) return `genesis: it counts ${JSON.stringify(g.ops)} op(s) and carries ${ops.length}`;
    const i = ops.findIndex((op) => op.t !== 'add'); if (i >= 0) return `genesis: op ${i} is ${JSON.stringify(ops[i].t)} — a genesis holds adds only`;
    if (Number(batch.seqFrom) !== 1 || Number(batch.seqTo) !== ops.length) return `genesis: it is numbered ${batch.seqFrom}..${batch.seqTo}, not 1..${ops.length}`;
    return null;
  }

  async function handleBatch({ offset: off, value: batch }) {
    if (stopping) return;
    if (sealed) return;                                                      // a closed chain: nothing after its seal counts
    const t6 = STAMPS ? wallUs() : 0;                                        // T6: the handler was handed the batch (a stamp, unsigned)
    if (!batch || typeof batch !== 'object') { if (!stalled) ignore(off, 'it is not a batch at all'); return; }
    if (isSealOf(batch, shard)) { judgeSeal(off, batch); return; }
    if (String(batch.shard) !== String(shard)) return;                       // not ours (a shared topic)
    const bi = Number(batch.index);
    if (Number.isInteger(bi) && bi <= index) return;                         // already applied: at-least-once
    if (stalled) return;
    if (diskProbe) {
      const d = diskProbe.check();
      if (below(d, DISK_FLOOR)) { m.diskStalls = (m.diskStalls || 0) + 1; stalledDisk = true; stalled = `disk nearly full: ${mbOf(d.free)} free (${d.usedPct}% used), under the floor of ${mbOf(DISK_FLOOR)} (L3_MINER_DISK_FLOOR_MB) — batch ${bi} is not applied and nothing is signed until space is freed (a full miner disk forks shards for good); the fleet re-arms this shard once it is`; logFn(`[l3miner] ${shard}: ${stalled}`); return; }
    }
    if (!Number.isInteger(bi) || bi < 0 || !HEX32.test(String(batch.batchRoot))) { ignore(off, `it carries no batch index and root (index ${JSON.stringify(batch.index)})`); return; }
    // the sequencer's own signature over the root it claims: without it this is not a batch (see ignore())
    if (allowSeq) {
      const who = recoverDigestSigner(batch.batchRoot, batch.sig);
      if (!who || !allowSeq.has(who)) { ignore(off, `batch ${bi} is not signed by a known sequencer (${who || 'no signature that recovers'})`); return; }
    }
    if (bootUnsent) sendBootUnsent();                                         // the log is there: what was signed and never sent goes first
    try {
      // A GAP is the one thing that still stops a miner on the spot: the batch between is not in what the log
      // delivered, so the book cannot be carried across it and every root from here on would be a guess. It is no
      // longer for good — fleet.js re-arms a stalled shard with a backoff, and a re-armed miner reads the log again
      // from its checkpoint (a delivery that skipped is cured by that; a log that really lost a batch stalls again,
      // each time a little later, and says so).
      if (index >= 0 && bi !== index + 1) { m.gaps++; stalled = `the log skipped from ${index} to ${bi}`; logFn(`[l3miner] ${shard}: ${stalled}`); return; }
      // a later generation BEGINS at its genesis: a first batch that is not index 0 is a log this miner cannot stand on
      if (GEN > 1 && index < 0 && bi !== 0) { m.gaps++; stalled = `generation ${GEN} shard: the first batch must be its genesis (index 0), the log delivered batch ${bi} first`; logFn(`[l3miner] ${shard}: ${stalled}`); return; }
      const genesisAt = GEN > 1 && bi === 0;
      const ops = Array.isArray(batch.ops) ? batch.ops : [];
      const parsed = new Array(ops.length);

      // ---- everything that can refuse the batch WITHOUT touching the book ----
      let refused = null, ordersRoot = ZERO32;
      if (batch.ops != null && !Array.isArray(batch.ops)) refused = 'its ops are not a list';
      else if (!safeInt(batch.epoch) || !safeInt(batch.seqFrom) || !safeInt(batch.seqTo)) refused = `its header is not numbers (epoch ${JSON.stringify(batch.epoch)}, seq ${JSON.stringify(batch.seqFrom)}..${JSON.stringify(batch.seqTo)})`;
      else refused = malformedOp(ops, parsed);
      // `rem` (what is left of a partly filled order) is a claim only a genesis batch may make
      if (!refused && !genesisAt) { const i = ops.findIndex((op) => op && op.rem != null); if (i >= 0) refused = `op ${i} carries rem outside a genesis batch`; }
      if (!refused && genesisAt) refused = genesisShape(batch, ops);
      if (!refused) { try { ordersRoot = rootsOf.orders(ops); } catch (e) { refused = `its ops do not hash (${e.message})`; } }

      let fills = [], sigs = { ok: true, why: null }, fillsRoot, bookHash, myRoot, broke = null, genWhy = null;
      const ep = safeInt(batch.epoch) ? Number(batch.epoch) : 0, seqTo = safeInt(batch.seqTo) ? Number(batch.seqTo) : 0;
      if (!refused) {
        sigs = await verifyOps(ops);
        const t1 = process.hrtime.bigint();
        try {
          for (let i = 0; i < ops.length; i++) {
            const r = state.apply(ops[i], parsed[i] || null); if (r.fills?.length) fills.push(...r.fills);
            // a genesis RE-SEQUENCES resting orders: every one rests, untouched, at exactly what it claims is left
            if (genesisAt && !genWhy) { const want = ops[i].rem != null ? BigInt(ops[i].rem) : BigInt(parsed[i].size); if (r.reason || r.fills?.length || !r.rested || BigInt(r.remaining) !== want) genWhy = `genesis: op ${i} does not rest untouched (${r.reason || (r.fills?.length ? `${r.fills.length} fill(s)` : `rests ${r.remaining} of ${want}`)})`; }
          }
        }
        catch (e) { broke = e; }                                              // past the pre-check: the BOOK failed (a native book process, an invariant)
        m.applyMs += Number(process.hrtime.bigint() - t1) / 1e6; m.fills += fills.length;
      }
      if (!refused && !broke) {
        // the batch's commitment updates go to the tree now, spread over the epoch, so the boundary below is a read
        const t1c = process.hrtime.bigint(); state.flush(); m.commitMs += Number(process.hrtime.bigint() - t1c) / 1e6;
        if (tamper) fills = tamper(batch, fills);                               // TEST HOOK: a Byzantine miner
        const t2 = process.hrtime.bigint();
        fillsRoot = rootsOf.fills(fills);
        bookHash = (batch.bookHash && batch.bookHash !== ZERO32) ? state.bookHash() : ZERO32;
        myRoot = rootsOf.batch({ shard: String(shard), epoch: ep, index: bi, seqFrom: Number(batch.seqFrom), seqTo, prevRoot: batch.prevRoot || ZERO32, ordersRoot, fillsRoot, bookHash });
        // the genesis LINK: its prevRoot must be genesisRootOf(this shard, its descriptor, THIS miner's own commitment to
        // the book the ops built) — which proves the carried book is the one every agreeing miner now holds
        if (genesisAt && !genWhy) {
          let link = null; try { link = genesisRootOf(String(shard), { ...batch.genesis, bookHash: state.bookHash() }); } catch (e) { genWhy = `genesis: its descriptor does not encode (${e.message})`; }
          if (link && link !== batch.prevRoot) genWhy = `genesis: prevRoot ${batch.prevRoot} is not the link ${link} its descriptor and this miner's book give`;
        }
        m.rootMs += Number(process.hrtime.bigint() - t2) / 1e6;
      } else {
        // A batch this miner cannot apply at all. It still VOTES — a signed dissent that says why — because silence
        // is indistinguishable from a miner that is down, and a batch that makes every honest miner go silent is a
        // batch nobody can ever point at. It has no roots of its own to offer (it matched nothing), so it repeats the
        // sequencer's and flags the batch, exactly as it does for a forged order signature: ok:false, the roots equal.
        // Refused before the book was touched, the miner carries on with the book as it was — every honest miner
        // refuses the same batch the same way, so they stay in step with each other. Broken MID-batch, the book is
        // no longer any replica's and the shard stalls after the dissent is out (fleet.js re-arms it from a checkpoint).
        m.malformed++; fills = [];
        fillsRoot = hex32(batch.fillsRoot); bookHash = hex32(batch.bookHash); if (refused) ordersRoot = hex32(batch.ordersRoot);
        myRoot = batch.batchRoot;
        sigs = { ok: false, why: `malformed batch: ${refused || `the book failed while applying it (${broke.message})`}` };
      }

      // batch 0 of a later generation names the LINK to its parent (checked above) where any other batch names the root
      // of the one before
      const chainOk = genesisAt ? !genWhy : (batch.prevRoot || ZERO32) === prevRoot;
      const ok = myRoot === batch.batchRoot && chainOk && sigs.ok;
      const why = !sigs.ok ? sigs.why : genWhy ? genWhy : !chainOk ? `prevRoot ${batch.prevRoot} does not follow ${prevRoot}` : myRoot !== batch.batchRoot ? 'roots differ' : null;
      let vote = {
        shard: String(shard), epoch: ep, index: bi, claimed: batch.batchRoot,
        batchRoot: myRoot, ordersRoot, fillsRoot, bookHash, seqTo,
        fills: fills.length, ops: ops.length, ok, why, at: Date.now(), miner: address, sig: '0x',
      };
      // WHICH side of the batch it disagrees about, said where both sides are in hand (quorum.js dissentCause), and
      // which build is saying it. Unsigned, like `why`: a reader that predates them ignores them.
      const cause = ok ? null : dissentCause(vote, batch);
      if (cause) vote.cause = cause;
      if (BUILD) vote.build = BUILD;
      // and that this build follows shard generations — what the engine counts before it will re-anchor a market
      // (docs/L3-MINERS.md §7.4) — rule-set 2 (§7.7) — and the per-market layout (§7.8). Unsigned, like `build`, under
      // rule-set 1; SIGNED under rule-set 2 (voteDigestOf covers them there).
      vote.caps = [GEN_CAP, RULES_CAP, LAYOUT_CAP];

      // ---- SIGN ONCE (signed.js) ----
      const digest = voteDigestOf(vote);
      const prior = signed.get(bi);
      let send = null, mine = true;                                           // send: what goes to the log; mine: this miner stands behind `vote`
      if (!prior) {
        vote.sig = await signDigest(account, digest);
        // finality on chain: an agreeing miner also signs the L3Final RollaBookL3.attest verifies. The fields it covers
        // travel with the vote, so a reader can check the signature without the batch. A dissent signs nothing.
        if (ok && finalDomain && !FINAL_AT_FINALITY) {
          vote.final = { book: finalBook, chainId: Number(dom.chainId), shardId: sid, index: bi, batchRoot: myRoot, prevRoot: batch.prevRoot || ZERO32, fillsRoot, fills: fills.length };
          vote.finalSig = await signFinal(account, finalDomain, vote.final);   // sign.js: the bytes of lib/desk.js's signL3Final
        }
        // written down BEFORE it is sent, or not sent: a vote this miner cannot remember is a vote it may sign again
        try { signed.record(bi, digest, vote); }
        catch (e) { m.errors++; stalled = `batch ${bi}: the vote could not be recorded (${e.message}) — it is NOT sent: a miner that votes without a record of it signs twice after a restart`; logFn(`[l3miner] ${shard}: ${stalled}`); return; }
        send = vote;
      } else if (prior.digest === digest) {
        // the same answer as the one already signed: that vote goes out again, byte for byte — or nothing does, when
        // the log is known to hold it (the boot read it there, or it is older than the outbox and was confirmed).
        // A recorded vote that is neither held whole nor known to be in the log — what a crash between the record
        // and the send leaves, or an older build's journal entry that the votes topic does not hold — is signed
        // AGAIN: the same digest signs to the same bytes, so it is a copy of the one vote, and the vote gets sent.
        if (prior.vote) { send = vote = prior.vote; m.resent++; }
        else if (prior.inLog || bi <= signed.confirmed) m.alreadyInLog++;
        else {
          vote.sig = await signDigest(account, digest);
          if (ok && finalDomain && !FINAL_AT_FINALITY) {
            vote.final = { book: finalBook, chainId: Number(dom.chainId), shardId: sid, index: bi, batchRoot: myRoot, prevRoot: batch.prevRoot || ZERO32, fillsRoot, fills: fills.length };
            vote.finalSig = await signFinal(account, finalDomain, vote.final);   // sign.js: the bytes of lib/desk.js's signL3Final
          }
          try { signed.record(bi, digest, vote); }
          catch (e) { m.errors++; stalled = `batch ${bi}: the vote could not be recorded (${e.message}) — it is NOT sent: a miner that votes without a record of it signs twice after a restart`; logFn(`[l3miner] ${shard}: ${stalled}`); return; }
          send = vote; m.resigned++;
        }
      } else {
        // A DIFFERENT answer from the one this miner signed for this batch. Signing it would be equivocation — two
        // roots, one index, one key: the quorum stops counting this miner and raises a sticky fork — and it is what
        // an honest miner did every time it healed itself. So nothing new is published. What it signed stands (it is
        // in the log, or was resent at boot), the book carries on from what it computes NOW, and status says so.
        mine = false; m.selfContradictions++;
        contradiction = { index: bi, signed: prior.digest, signedRoot: prior.vote ? prior.vote.batchRoot : null, signedOk: prior.vote ? prior.vote.ok : null, now: digest, root: myRoot, ok, cause, at: Date.now() };
        logFn(`[l3miner] SELF-CONTRADICTION on ${shard}#${bi}: this miner already signed a vote for that batch (${prior.vote ? `root ${String(prior.vote.batchRoot).slice(0, 12)}…, ok ${prior.vote.ok}` : `digest ${prior.digest.slice(0, 12)}…`}) and now computes root ${String(myRoot).slice(0, 12)}…, ok ${ok} — it publishes NOTHING new for it (a second signature for one index is equivocation). What it signed stands; ${m.selfContradictions} such batch(es) so far`);
      }

      // rule-set 2: what this miner would sign as L3Final for this batch, kept until its own quorum calls it final
      if (FINAL_AT_FINALITY && ok && finalDomain && mine) rememberAgreed(bi, { book: finalBook, chainId: Number(dom.chainId), shardId: sid, index: bi, batchRoot: myRoot, prevRoot: batch.prevRoot || ZERO32, fillsRoot, fills: fills.length });
      index = bi; prevRoot = batch.batchRoot || myRoot; epoch = ep; offset = off;
      if (bookHash !== ZERO32 && !refused && !broke) lastBookHash = bookHash;
      m.batches++; m.lastAt = Date.now(); m.lastOffset = off; sinceCp++; sinceBoundary++;
      if (ok) { if (mine) m.votes++; }
      else {
        if (mine) m.dissents++;
        dissentsBy[cause] = (dissentsBy[cause] || 0) + 1;
        lastDissent = { index: bi, cause, why, mine: { batchRoot: myRoot, ordersRoot, fillsRoot, bookHash }, theirs: { batchRoot: batch.batchRoot, ordersRoot: batch.ordersRoot, fillsRoot: batch.fillsRoot, bookHash: batch.bookHash || ZERO32 }, at: Date.now() };
        logFn(`[l3miner] DISSENT on ${shard}#${bi} [${cause}]: ${why}${myRoot !== batch.batchRoot ? ` (mine ${myRoot.slice(0, 12)}…, theirs ${String(batch.batchRoot).slice(0, 12)}…)` : ' (the roots agree: the batch itself is invalid)'}${mine ? '' : ' — not published: it contradicts the vote already signed for this batch'}`);
        // A venue cannot produce a batch whose order hash is not the EIP-712 hash of its own order: the sequencer
        // computed that hash from that order. So the first time a miner sees one, the cause is almost certainly
        // that the miner is checking against a DIFFERENT domain — a wrong PREDICT_BOOK or CHAIN_ID — and it will
        // then dissent on every batch forever while looking, from the outside, like a disagreement about the
        // book. Said once, loudly, with both halves of the domain, because this is the first thing a new miner
        // gets wrong and the hardest to see: 100 % dissent from batch one, and no other symptom.
        if (!warnedDomain && !sigs.ok && /not the EIP-712 hash/.test(String(why))) {
          warnedDomain = true;
          logFn(`[l3miner] ${shard}: EVERY order in that batch hashes differently here. That is almost never the venue — it is this miner's EIP-712 domain. It is checking against PREDICT_BOOK=${dom.verifyingContract} on chainId ${dom.chainId}; if this venue signs its orders under a different book, set PREDICT_BOOK to that address and restart. Until then this miner dissents on every batch.`);
        }
      }

      if (!broke && journalRoom(bi)) {
        append(jBatches, { offset: off, index: bi, epoch: ep, root: myRoot, ok, batch });   // the miner's own copy of the log, with the root IT computed
        if (!prior) append(jVotes, vote);
      }
      recent.set(bi, { batch, fills });
      if (recent.size > keepFills) { const oldest = Math.min(...recent.keys()); recent.delete(oldest); }
      // The book, the index, the epoch, the chain root and the log offset are all consistent at exactly this point.
      // A checkpoint is written at an EPOCH BOUNDARY THIS MINER AGREES WITH — its bookHash is the batch's — and at
      // most once per L3_CHECKPOINT_BATCHES batches. That is what makes the file checkable later (ownCheckpoint): the
      // log says which book that batch left. It used to be written every N batches wherever that fell (never on a
      // boundary: 200 is not 19 mod 20) with a count of past dissents as its only provenance. And a boundary this
      // miner DISAGREES with writes nothing: the last file that was the venue's book is worth more than a fresh one
      // that is not, because restoring it and replaying forward is how a drifted miner gets the venue's book back.
      if (batch.bookHash && batch.bookHash !== ZERO32) {
        sinceBoundary = 0;
        if (CHECKPOINT_EVERY && sinceCp >= CHECKPOINT_EVERY && !refused && !broke) {
          if (bookHash === batch.bookHash) writeCheckpoint(bookHash); else cpStatsMore.skippedDisagreeing++;
        }
      } else if (CHECKPOINT_EVERY && sinceCp >= 4 * CHECKPOINT_EVERY && sinceBoundary >= sinceCp && !refused && !broke) {
        writeCheckpoint(null);   // a venue that seals no epoch boundaries (L3_EPOCH_BATCHES=0): a checkpoint nobody can check still beats a replay
      }
      lastVote = mine ? vote : { index: bi, ok, why, cause, fillsRoot, batchRoot: myRoot, unpublished: true };
      // the vote joins the append pipeline: the next batch is verified while this vote is in flight (a vote
      // used to cost one log round trip per batch — on RunPod the miners fell 12 s behind a sequencer they
      // could verify 10× faster than it fed them, with the broker 100–300 ms away)
      queueVote(send, t6, () => {
        if (quorum) { quorum.announce(batch, { fills: broke || refused ? null : fills.length }); resumeVotes(); }
        onBatch && onBatch({ batch, vote, fills, ok });
        send && onVote && onVote(send);
      });
      if (broke) { m.errors++; stalled = `batch ${bi}: the book failed while applying it (${broke.message}) — a dissent is out; the book is no longer a replica`; logFn(`[l3miner] ${shard}: ${stalled}`); }
    } catch (e) {
      m.errors++; logFn(`[l3miner] batch ${batch?.index} failed: ${e.message}`);
      stalled = `batch ${batch?.index}: ${e.message}`;
    }
  }
  // ------------------------------------------------------------- rule-set 2: L3Final at finality
  // Under rule-set 2 a vote carries no finality signature. When this miner's own view of the quorum calls a batch FINAL
  // and this miner AGREED with it (the L3Final it would have signed at vote time under rule-set 1 is kept in `agreed`),
  // it signs that L3Final now and publishes { t: 'final', … } on the votes topic, after its vote. The signature is
  // deterministic (RFC 6979), so a resend is the same bytes; at most one per index is queued by this process.
  const agreed = new Map(), finalsSent = new Set(), finalsQ = []; let finalsPump = null;
  const AGREED_KEEP = Math.max(64, Number(env.L3_FINAL_KEEP || 4096));
  function rememberAgreed(i, final) { agreed.set(i, final); while (agreed.size > AGREED_KEEP) agreed.delete(agreed.keys().next().value); }
  function onOwnFinal(f) {
    if (!FINAL_AT_FINALITY || !finalDomain) return;
    const i = Number(f.index), a = agreed.get(i);
    if (!a || a.batchRoot !== f.batchRoot || finalsSent.has(i)) return;
    finalsSent.add(i); if (finalsSent.size > AGREED_KEEP) finalsSent.delete(finalsSent.values().next().value);
    agreed.delete(i);
    (async () => {
      const finalSig = await signFinal(account, finalDomain, a);
      finalsQ.push({ t: 'final', shard: String(shard), index: i, miner: address, batchRoot: a.batchRoot, fills: a.fills, final: a, finalSig, at: Date.now() });
      pumpFinals();
    })().catch((e) => { m.errors++; logFn(`[l3miner] ${shard}: the finality signature for batch ${i} failed (${e.message})`); });
  }
  function pumpFinals() {
    if (finalsPump || stopping) return;
    finalsPump = (async () => {
      while (finalsQ.length && !stopping) {
        try { await log.append(votes, finalsQ[0]); finalsQ.shift(); m.finalsSent = (m.finalsSent || 0) + 1; }
        catch (e) { m.finalFailures = (m.finalFailures || 0) + 1; await new Promise((r) => { const t = setTimeout(r, 1000); t.unref?.(); }); }
      }
    })().finally(() => { finalsPump = null; if (finalsQ.length && !stopping) pumpFinals(); });
  }

  // ------------------------------------------------------------- the vote pipeline
  /// votes go out in index order, as many per produce request as are waiting; a refusing log keeps them (in
  /// order) and retries — the miner keeps verifying meanwhile, and its health says votes are waiting.
  /// An entry with NO vote (a batch whose vote is already in the log, or whose answer contradicts the one signed)
  /// rides the same queue so that its `after` — the quorum is told the batch, the hooks fire — keeps its place.
  /// Each vote the log takes is marked in the signing record (signed.confirm): what is not marked is sent again at boot.
  const votesPending = [], votesRetry = []; let votePump = null, voteRetryTimer = null;
  function queueVote(vote, t6, after) { votesPending.push({ vote, t6, tq: STAMPS && t6 ? wallUs() : 0, after }); pumpVotes(); }
  /// what goes over the wire for one queued vote: the signed vote itself, plus the three unsigned hop stamps (t6 when
  /// the batch was handed to this miner, tq when the vote was queued, t7 now — the vote is being handed to the log
  /// client). A COPY: the object in the signing record and the outbox stays exactly what was signed.
  const wire = (g, t7) => (STAMPS && g.t6 ? { ...g.vote, t6: g.t6, tq: g.tq, t7 } : g.vote);
  function pumpVotes() {
    if (!votePump) votePump = (async () => { try { await pumpVotesLoop(); } catch (e) { logFn(`[l3miner] vote pipeline: ${e.message}`); } finally { votePump = null; if (votesPending.length) pumpVotes(); } })();
    return votePump;
  }
  async function sendVotes(group) {
    const real = group.filter((g) => g.vote);
    const t7 = STAMPS ? wallUs() : 0;                                      // T7: the vote(s) handed to the log client
    if (real.length > 1 && typeof log.appendMany === 'function') await log.appendMany(votes, real.map((g) => wire(g, t7)));
    else for (const g of real) await log.append(votes, wire(g, t7));
    if (real.length) signed.confirm(Math.max(...real.map((g) => Number(g.vote.index))));
  }
  async function pumpVotesLoop() {
    while (votesPending.length) {
      if (votesRetry.length) await drainVotes();
      const group = votesPending.splice(0, 500);
      if (votesRetry.length) { votesRetry.push(...group); m.voteFailures += group.length; continue; }   // still refusing: wait behind the earlier ones
      try { await sendVotes(group); for (const g of group) runAfter(g); }
      catch (e) { votesRetry.push(...group); m.voteFailures += group.length; logFn(`[l3miner] ${group.length} vote(s) could not be logged (${e.message}); ${votesRetry.length} waiting`); armVoteRetry(); }
    }
  }
  async function drainVotes() {
    while (votesRetry.length) {
      const g = votesRetry[0];
      try { if (g.vote) { await log.append(votes, wire(g, STAMPS ? wallUs() : 0)); signed.confirm(Number(g.vote.index)); } votesRetry.shift(); m.voteRetried++; runAfter(g); } catch { armVoteRetry(); return; }
    }
  }
  function armVoteRetry() { if (voteRetryTimer || stopping) return; voteRetryTimer = setTimeout(() => { voteRetryTimer = null; pumpVotes(); }, 1000); voteRetryTimer.unref?.(); }
  const runAfter = (g) => { try { g.after && g.after(); } catch (e) { logFn(`[l3miner] after-vote hook failed: ${e.message}`); } };
  const votesSettled = async () => { while (votesPending.length || votePump) await (votePump || pumpVotes()); };
  /// Votes that were signed and never confirmed in the log — a shutdown with the log refusing, an abort between the
  /// signature and the send — go out again, oldest first, before anything new is voted on. Until 2026-11-29 they were
  /// simply lost: journalled before the send, retried from memory, abandoned by stop(), and a journal replay does
  /// not publish. One lost vote can leave an index below the threshold for good, and finality is in order.
  function sendBootUnsent() {
    const list = bootUnsent || []; bootUnsent = null;
    if (!list.length) return;
    m.resentAtBoot += list.length;
    logFn(`[l3miner] ${shard}: re-sending ${list.length} vote(s) this miner signed and the log never confirmed (batches ${list[0].index}..${list[list.length - 1].index})`);
    for (const vote of list) queueVote(vote, 0, null);
  }

  // ------------------------------------------------------------- its own view of the votes
  // The votes topic is read from its start at every boot (the quorum keys votes by miner, so a copy is harmless), and
  // it holds every vote the shard ever took. A miner that is far behind — replaying a long log, or stalled — used to
  // have its quorum keep every vote cast for batches it had not reached: one slot per batch, without limit. The
  // quorum now refuses a vote more than its window past the head (`ahead`), and that refusal is the signal here: the
  // reading STOPS at that offset and starts again from it once the miner's batches have come within reach. Nothing
  // is held meanwhile, and nothing is lost — the votes are in the log.
  let votesPaused = null;      // { offset, index }: the first vote the quorum refused as too far ahead
  const onVoteRecord = async ({ offset: at, value }) => {
    if (votesPaused || stopping || !quorum) return;
    const r = await quorum.vote(value);
    if (r && r.ahead && !votesPaused) {
      votesPaused = { offset: Number(at), index: Number(value && value.index) }; m.votesPaused++;
      const sub = subVotes; subVotes = null;
      setImmediate(() => { try { sub && sub.close && sub.close(); } catch { } });    // not from inside its own handler
    }
  };
  function resumeVotes() {
    if (!votesPaused || stopping || !quorum) return;
    if (votesPaused.index > Math.max(quorum.head, quorum.finalIndex) + Math.floor(quorum.pendingKeep / 2)) return;
    const from = votesPaused.offset; votesPaused = null;
    log.subscribe(votes, from, serial(onVoteRecord)).then((sub) => { if (stopping) { try { sub.close && sub.close(); } catch { } } else subVotes = sub; })
      .catch((e) => { logFn(`[l3miner] ${shard}: could not resume reading the votes at offset ${from} (${e.message})`); votesPaused = { offset: from, index: -1 }; });
  }

  /// handlers are serialised: the log may deliver quickly, but a book is a state machine and two batches must
  /// never be in flight at once
  const serial = (fn) => (rec) => (inflight = inflight.then(() => fn(rec)).catch((e) => { m.errors++; logFn(`[l3miner] ${e.message}`); }));

  // ------------------------------------------------------------- journal replay
  /// replay the local copy of the log. Roots are recomputed and compared with what the miner signed at the
  /// time: a journal that does not reproduce its own votes is corrupt, and the miner says so and starts from
  /// the log at offset 0 instead. Signatures are NOT re-verified (5.6 ms each, on the miner's own disk) unless
  /// L3_VERIFY_REPLAY=1.
  function replayJournal() {
    if (!jBatches || !fs.existsSync(jBatches)) return { ok: true, replayed: 0, dissented: 0 };
    // what this miner SIGNED for each batch is the expectation — a batch it dissented on is reproduced by its own
    // root, not the sequencer's (a journal holding an honest dissent used to be thrown away as corrupt, the shard
    // re-read from the log and the same dissent published again at every restart). The batch line carries it
    // (`root`) since 2026-10-07; older lines are matched against the votes journal, and only then the batch's.
    // The votes journal is only a fallback for batch lines written before 2026-10-07 (they carry `root` themselves
    // now), so it is read on the first line that needs it and usually never.
    let voted = null;
    const votedRoot = (i) => {
      if (!voted) {
        voted = new Map();
        if (jVotes) eachLine(jVotes, (line) => { try { const v = JSON.parse(line); if (v && Number.isFinite(Number(v.index)) && typeof v.batchRoot === 'string') voted.set(Number(v.index), v.batchRoot); } catch { } });
      }
      return voted.get(i);
    };
    let n = 0, dissented = 0, refused = null;
    eachLine(jBatches, (line) => {
      let rec; try { rec = JSON.parse(line); } catch { return; }
      const batch = rec.batch; if (!batch || Number(batch.index) <= index) return;
      // The journal must begin at the shard's first batch. Replay rebuilds the book by applying every operation from
      // the start, so a journal that has lost its HEAD replays from the middle onto an empty book and produces a
      // state that is wrong in a way nothing downstream can see: the miner then computes a different batchRoot from
      // the sequencer for every batch after it, dissents on each one, and halts its own shard's finality for good.
      //
      // That is not hypothetical. The fleet's volumes filled on 2026-11-11, every journal append failed with ENOSPC,
      // and the miners came back replaying truncated journals: 2,811 forks across 8 halted shards, all of them
      // `minerWhy: null`, which is the signature of a state divergence rather than a batch anyone thinks is invalid.
      // The self-consistency check below cannot catch it, because the root a miner compares against is read from the
      // same truncated journal, so a journal missing only its head agrees with itself perfectly.
      if (index < 0 && Number(batch.index) !== 0) { refused = `journal starts at batch ${batch.index}, not 0 — its head was lost, so replay would rebuild the wrong book`; return false; }
      if (index >= 0 && Number(batch.index) !== index + 1) { refused = `journal skips ${index} → ${batch.index}`; return false; }
      const ops = Array.isArray(batch.ops) ? batch.ops : [];
      let fills = [];
      for (const op of ops) { const r = state.apply(op); if (r.fills?.length) fills.push(...r.fills); }
      state.flush();
      const bookHash = (batch.bookHash && batch.bookHash !== ZERO32) ? state.bookHash() : ZERO32;
      const myRoot = rootsOf.batch({ shard: String(shard), epoch: Number(batch.epoch), index: Number(batch.index), seqFrom: Number(batch.seqFrom), seqTo: Number(batch.seqTo), prevRoot: batch.prevRoot || ZERO32, ordersRoot: rootsOf.orders(ops), fillsRoot: rootsOf.fills(fills), bookHash });
      const signed = rec.root || votedRoot(Number(batch.index)) || batch.batchRoot;
      if (myRoot !== signed) { refused = `journal batch ${batch.index} no longer reproduces the root this miner signed`; return false; }
      if (myRoot !== batch.batchRoot) dissented++;
      index = Number(batch.index); epoch = Number(batch.epoch); prevRoot = batch.batchRoot; offset = Number(rec.offset);
      if (bookHash !== ZERO32) lastBookHash = bookHash;
      n++; m.replayed++;
    });
    if (refused) return { ok: false, why: refused, replayed: n, dissented };
    return { ok: true, replayed: n, dissented };
  }

  // ------------------------------------------------------------- lifecycle
  /**
   * prepare() — the signing record made complete: opened, seeded from an older build's votes journal, and caught up
   * with what the votes topic says this key signed (signed.js catchUp). Nothing can be voted on before it resolves:
   * start() awaits it before it subscribes to anything, and every vote this miner sends comes from that subscription
   * or from the unsent list it computes. It is separate from start() so that a fleet can run the catch-ups of many
   * shards at once (fleet.js, L3_CATCHUP_CONCURRENCY) — the first start of the sign-once build reads each shard's
   * whole votes topic, minutes a hot shard on the broker — while each shard still starts, and votes, only after its
   * OWN record is complete. Memoised: start() calling it again waits for the same one; a rejection is the miner's
   * (start() rethrows it and the fleet discards this miner, so a retry is a new miner with a new read).
   */
  function prepare() {
    if (!preparing) preparing = doPrepare();
    return preparing;
  }
  async function doPrepare() {
    // What this miner has signed (signed.js), before anything can be voted on. A record that cannot be opened is a
    // miner that cannot promise to sign once: it does not start (fleet.js retries the shard on its next poll).
    if (stopping) throw new Error('stopped before its signing record was read');
    signed.open();
    if (dir && !signed.stats().existed && jVotes && fs.existsSync(jVotes)) {
      // the first start of this build on a volume an older one wrote: take over what THAT build signed, from its
      // votes journal, so the rule holds across the upgrade itself — the restart that swaps the image is exactly
      // where a miner restores a checkpoint and meets batches it has already voted on
      const had = [];
      eachLine(jVotes, (line) => { try { const vote = JSON.parse(line); if (vote && lower(vote.miner) === address) had.push({ vote, digest: voteDigestOf(vote) }); } catch { } });
      const n = signed.seed(had);
      if (n) logFn(`[l3miner] ${shard}: took over ${n} vote(s) an earlier build signed (its votes journal) into the signing record`);
    }
    // …and what the LOG says this key signed (signed.js catchUp): the journal above is a fast path, not an account —
    // it stops at L3_JOURNAL_MAX_BYTES, is set aside when it does not replay, and knows nothing of what a build that
    // was rolled back to signed. The votes topic holds all of it. Read from where the last boot's read ended; a read
    // that cannot complete means this miner cannot promise to sign once, so it does not start (fleet.js retries).
    // A stop() during the read ends it at the next page (`abort`): the offset only moves on a completed read.
    const cu = await signed.catchUp(log, votes, { recover: async (vote, digest) => recoverDigestSigner(digest, vote.sig), abort: () => stopping });
    if (cu.notSigned) logFn(`[l3miner] ${shard}: ${cu.notSigned} record(s) in the votes topic name this miner and are not signed by it — not taken for its votes`);
    bootUnsent = signed.unsent();
    prepared = true;
    return cu;
  }
  async function start() {
    if (started) return api; started = true;
    if (!newBook && env.L3_NATIVE === '1' && !NATIVE_REPLAY) {   // the bookd backend, resolved before anything is applied
      make = await bookFactory({ env, dir, logger: logFn });
      state.close(); state = newState();
    }
    // the signing record, complete, before anything can be voted on (prepare() above; a fleet may have run it already)
    await prepare();

    // A checkpoint first: it is O(resting) where the journal is O(ops) and the log is O(ops) PLUS a signature
    // check apiece. It is self-checking — the file carries the bookHash the restored book has to reproduce — and
    // a refusal is not a problem, it just means doing what we did before.
    const own = CHECKPOINT_EVERY && dir ? checkpoint.read(dir, shard) : null;
    // Our own file is used FIRST only when the log says it is the venue's book (ownCheckpoint). Anything else — it
    // differs, or the log cannot say — and the venue is asked before our own is trusted; ours stays the fallback.
    let cp = null, source = null;
    if (own) {
      const j = await ownCheckpoint(own);
      cpStatsMore.ownVerdict = j.verdict;
      if (j.verdict === 'clean') { cp = { ...own, offset: j.offset, prevRoot: j.batchRoot }; source = 'own'; }
      else logFn(`[l3miner] ${shard}: the local checkpoint at batch ${own.index} is not known to be the venue's book (${j.why}) — asking the venue for one before trusting our own`);
    }
    // No clean local one? Ask the venue for the book at a finalised epoch boundary, and then CHECK it: the batch it
    // names is signed by the sequencer and voted on by the miners, so the log settles whether this book is the
    // one the venue agreed on. Nobody's word is taken for it — a checkpoint that does not line up is simply not
    // used, which costs a log replay and nothing else. This is what makes a BRAND-NEW miner cheap to start: it
    // otherwise re-verifies every signature the shard ever took.
    if (!cp && CHECKPOINT_URL) {
      try {
        const t0 = Date.now();
        const r = await fetch(`${CHECKPOINT_URL.replace(/\/+$/, '')}/v1/l3/checkpoint?shard=${encodeURIComponent(shard)}`, { signal: AbortSignal.timeout(CHECKPOINT_FETCH_MS), headers: { accept: 'application/json' } });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const got = await r.json();
        // `bootstrap` is for the one state votes cannot settle: a shard whose log was trimmed at the front, where
        // every miner dissents and so no batch can reach the threshold. Only when this shard has no finality at
        // all, and only against the sequencer allowlist this miner already applies batches under.
        const canBootstrap = CHECKPOINT_BOOTSTRAP && allowSeq && (!quorum || quorum.finalIndex < 0);
        const v = await checkpoint.verifyAgainstLog(log, shard, got, { threshold, ordersTopic, votesTopic, bootstrap: canBootstrap, sequencers: allowSeq ? [...allowSeq] : null });
        if (!v.ok) throw new Error(v.why);
        // Two things are taken from the LOG and not from the file, because the log is what was verified:
        //   the offset the batch ACTUALLY sits at, which is not always its index — the writer records the index
        //   because it has nothing better, and a shard whose log was ever re-appended drifts (shard 19085 is 528
        //   apart); resuming from the recorded number would re-read or, worse, skip;
        //   the CHAIN ROOT the next batch has to name — that batch's own batchRoot. The file's `prevRoot` field was
        //   the batch's PREVROOT in every checkpoint an engine wrote before 2026-11-29, so a miner that restored one
        //   held the right book and still voted ok:false on the very next batch ("prevRoot … does not follow …");
        //   two miners restoring the same boundary made that batch unfinalizable for good. Engines write the right
        //   word now, but the one that is serving may be older than this miner, and the log cannot be.
        cp = { ...got, offset: v.offset != null && Number.isFinite(Number(v.offset)) ? Number(v.offset) : Number(got.offset), prevRoot: v.batchRoot || got.prevRoot }; source = 'venue';
        cpStats.fetched++; cpStats.fetchMs = Date.now() - t0;
        logFn(`[l3miner] ${shard}: took a checkpoint at batch ${got.index} from ${CHECKPOINT_URL} — the log confirms its book commitment and ${v.votes} miner(s) voted for that batch`);
      } catch (e) {
        cpStats.fetchRefused++; cpStats.lastWhy = e.message;
        logFn(`[l3miner] ${shard}: no usable checkpoint from the venue (${e.message}) — ${own ? 'falling back to the local one' : 'catching up from the log'}`);
      }
    }
    // the venue had nothing usable: our own file still beats replaying a log whose front may be gone
    if (!cp && own) { cp = own; source = 'own-unverified'; }
    const fresh = () => { state.close(); state = newState(); index = -1; epoch = 0; prevRoot = ZERO32; offset = -1; lastBookHash = ZERO32; };
    const restoreFrom = (snap, from) => {
      const t0 = Date.now();
      const got = checkpoint.restore(state, snap, { commitMode: state.commit.mode });
      index = got.index; epoch = got.epoch; prevRoot = got.prevRoot || ZERO32; offset = got.offset;
      lastBookHash = snap.bookHash; sinceCp = 0;
      cpStats.loaded++; cpStatsMore.source = from;
      logFn(`[l3miner] ${shard}: resumed from a checkpoint at batch ${index} (${from === 'venue' ? "the venue's" : from === 'own' ? 'its own, which the log confirms' : 'its own, unconfirmed'}; ${got.resting} resting, book ${String(snap.bookHash).slice(0, 12)}…) in ${Date.now() - t0} ms — no history replayed`);
    };
    if (cp) {
      try { restoreFrom(cp, source); }
      catch (e) {
        cpStats.refused++; cpStats.lastWhy = e.message;
        logFn(`[l3miner] ${shard}: ${e.message} — ignoring the checkpoint (${source === 'venue' ? "the venue's" : 'the local one'})`);
        fresh();
        // WHOSE file failed decides what is deleted. This removed the LOCAL checkpoint whenever a restore threw —
        // including when the file that failed was the VENUE's (taken while the engine's books had moved on from the
        // batch it names, it passes the log check and fails its own). The miner then had no checkpoint at all and
        // replayed the log from offset 0, which on a shard whose front retention has trimmed, or one that holds an
        // abandoned branch, builds a book that is wrong for good. A venue file that fails costs nothing but itself.
        if (source === 'venue') {
          if (own) {
            try { restoreFrom(own, 'own-unverified'); }
            catch (e2) { cpStats.refused++; cpStats.lastWhy = e2.message; logFn(`[l3miner] ${shard}: ${e2.message} — ignoring the local checkpoint too`); fresh(); checkpoint.remove(dir, shard); }
          }
        } else checkpoint.remove(dir, shard);
      }
    }
    const r = index >= 0 ? { ok: true, replayed: 0, dissented: 0 } : replayJournal();
    if (!r.ok) {
      logFn(`[l3miner] ${r.why} — discarding the local journal and replaying ${shard} from the log`);
      discardJournal();
      state.close(); index = -1; epoch = 0; prevRoot = ZERO32; offset = -1; lastBookHash = ZERO32;
      state = newState();
    } else if (r.replayed) {
      logFn(`[l3miner] ${shard}: replayed ${r.replayed} batch(es) from the journal${r.dissented ? ` (${r.dissented} this miner dissented on)` : ''} → index ${index}, ${state.size} resting, book ${lastBookHash.slice(0, 12)}…`);
    }
    // However we got here — a checkpoint, a journal replay, or nothing — write a checkpoint for the NEXT restart.
    // Without this a miner that always had a journal would never produce one, so the first restart after
    // checkpoints were introduced would be the slow kind forever.
    // null, not lastBookHash: that is the last EPOCH commitment, which describes the book at the boundary and not
    // the book as it stands now. The self-check would refuse it, correctly, and the whole point would be lost.
    // (of the book as it stands, so not one the log can vouch for: the next restart asks the venue first and falls
    // back to this. The first epoch boundary this miner agrees with replaces it with one the log CAN vouch for.)
    if (CHECKPOINT_EVERY && index >= 0 && cpStats.loaded === 0) writeCheckpoint(null);

    // what this miner sees as final resumes after what it replayed: the votes topic is re-read from its start (the
    // quorum keys votes by miner), and a vote for a replayed batch — this miner's own dissent on one included — is
    // history, not a fork to halt on again. Before, finality never advanced after a restart (batch 0 is never
    // announced again, and finalIndex waited for it).
    if (quorum) quorum.start(index + 1);
    const from = offset + 1;
    logFn(`[l3miner] up · shard ${shard} · miner ${account.address} · log ${log.kind} · ${v.workers} verify worker(s) · commitment ${state.commit.mode}${state.commit.tree ? ' (' + state.commit.impl + ')' : ''} · finality ${finalBook ? 'signed for ' + finalBook : 'NOT signed (no PREDICT_BOOK_L3)'} · from offset ${from}`);
    // A miner is a READER, so it never creates a topic. If the orders topic is gone the shard has been retired —
    // its market resolved and its quorum finalised every index, so the sequencer dropped the log — and the honest
    // response is to stop tracking it, not to recreate it. The old code let kafkajs auto-create, which is why
    // deleting a dead shard's topics by hand never held: the next miner sweep brought them back empty, still
    // holding the broker's per-topic floor.
    // A miner is a READER of the orders topic and never creates it: creating on subscribe is what let a retired
    // shard's log come back, empty and still holding the broker's per-topic floor, the moment any miner swept it.
    // Waiting is the log's job now (log.js) — a subscription to a topic that does not exist yet attaches when it
    // appears, so a shard the sequencer boots a moment later is picked up and one retired for good never fires.
    subOrders = await log.subscribe(orders, from, serial(handleBatch));
    if (subOrders.waiting) { m.waitingForLog = true; logFn(`[l3miner] shard ${shard}: no log on the broker yet — waiting for it (a retired shard simply never appears)`); }
    // what was signed and never confirmed goes out now — unless the shard has no log (retired: a vote would bring its
    // votes topic back, empty); then it waits for the first batch, like everything else
    else sendBootUnsent();
    // its OWN votes go in too: the agreeing set is what earns, so a miner that skipped itself could not account
    // for its own µROLLA (rewards.js), and the quorum keys votes by miner so re-reading one is harmless. A miner
    // WRITES here, so its first vote creates the topic; the subscription attaches when that happens.
    if (quorum) subVotes = await log.subscribe(votes, 0, serial(onVoteRecord));
    return api;
  }
  async function stop() {
    stopping = true;
    try { await preparing; } catch {}      // a catch-up in flight ends at its next page (abort), and only then is the record closed
    try { await inflight; } catch {}
    try { await votesSettled(); } catch {}
    if (voteRetryTimer) { clearTimeout(voteRetryTimer); voteRetryTimer = null; }
    try { subOrders && subOrders.close && (await subOrders.close()); } catch {}
    try { subVotes && subVotes.close && (await subVotes.close()); } catch {}
    if (ownVerifier) { try { await v.close(); } catch {} }
    state.close();
    signed.close();
    if (server) { try { server.close(); } catch {} }
  }

  // ------------------------------------------------------------- views
  const lagSeconds = () => (m.lastAt ? (Date.now() - m.lastAt) / 1000 : -1);
  const healthy = () => !stalled && m.dissents === 0 && votesRetry.length === 0 && (sealed || m.lastAt === 0 || lagSeconds() * 1000 < staleMs * 20);   // a sealed chain is closed, not lagging
  function status() {
    return {
      shard: String(shard), miner: account.address, build: BUILD || null, caps: [GEN_CAP, RULES_CAP, LAYOUT_CAP], generation: GEN, rules: RULES.version, threshold: FINAL_AT_FINALITY ? THRESHOLD : threshold, finalsPending: finalsQ.length, sealed, log: log.kind, index, epoch, offset, stalled, stalledDisk, diskStalls: m.diskStalls || 0, diskFloor: DISK_FLOOR,
      resting: state.size, bookHash: lastBookHash, prevRoot, finalBook,
      // why it dissents, by cause, and the last one with both sides; what it passed over; what it would not sign twice
      dissentsBy: { ...dissentsBy }, lastDissent, lastIgnored, selfContradiction: contradiction, signed: signed.stats(), prepared, votesPausedAt: votesPaused,
      lagSeconds: lagSeconds(), workers: v.workers, votesPending: votesPending.length + votesRetry.length, ...m,
      journalBytes: jBytes, journalCapped: jCapped, journalMax: JOURNAL_MAX, checkpoint: { every: CHECKPOINT_EVERY, ...cpStats, ...cpStatsMore },
      perOrderMs: m.orders ? Number((m.verifyMs / m.orders).toFixed(3)) : 0,
      lastVote: lastVote ? { index: lastVote.index, ok: lastVote.ok, why: lastVote.why || null, cause: lastVote.cause || null, fillsRoot: lastVote.fillsRoot, batchRoot: lastVote.batchRoot, unpublished: !!lastVote.unpublished } : null,
      quorum: quorum ? quorum.status() : null,
      rewards: rewards ? { accrued: rewards.accruedOf(address).toString(), debt: rewards.debtOf(address).toString(), lifetime: rewards.state().lifetime[address] || null } : null,
      state: state.stat(),
      native: NATIVE_REPLAY ? { replay: true, core: !!NR, roots: NR ? NR.stats() : null, books: { ...coreStats } } : null,
    };
  }
  /// a Merkle proof of one fill against a batch's fillsRoot — the challenge proof of docs/L3-MINERS.md §5.
  /// The fills come from the miner's own matching of the last `L3_KEEP_FILLS` batches; a batch cannot be
  /// re-matched in isolation (a book has a history), which is exactly why the miner keeps them.
  function proveFill(index, predicate) {
    const r = recent.get(Number(index));
    if (!r) return null;
    const i = r.fills.findIndex(predicate);
    if (i < 0) return null;
    const leaves = r.fills.map(fillLeaf);
    return { fill: r.fills[i], proof: merkleProof(leaves, i), fillsRoot: r.batch.fillsRoot, batchRoot: r.batch.batchRoot, index: Number(index), fills: r.fills.length };
  }

  let server = null;
  /// /healthz and /metrics, in the shape engine/rolla-node.mjs established
  function serve(port = Number(env.PORT || 8090), host = '0.0.0.0') {
    server = http.createServer((req, res) => {
      // /livez: the PROCESS is up and following its log — what an orchestrator's check should ask (fleet.js says why)
      if (req.url === '/livez') { res.writeHead(started ? 200 : 503, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ ok: started, miner: account.address, shard: String(shard), build: BUILD || null, uptime: process.uptime() })); }
      if (req.url === '/healthz') {
        const ok = healthy(); const s = status();
        res.writeHead(ok ? 200 : 503, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok, miner: account.address, shard: String(shard), index, epoch, stalled, dissents: m.dissents, lagSeconds: s.lagSeconds, resting: s.resting, uptime: process.uptime() }));
      }
      if (req.url === '/metrics') {
        const s = status(); const lines = [];
        const g = (k, val, help) => { lines.push(`# HELP rolla_l3_${k} ${help}`, `# TYPE rolla_l3_${k} gauge`, `rolla_l3_${k}{shard="${shard}",miner="${address}"} ${val}`); };
        g('batches_total', m.batches, 'batches this miner replayed');
        g('votes_total', m.votes, 'batches this miner agreed with');
        g('dissents_total', m.dissents, 'batches this miner disagreed with');
        g('bad_signatures_total', m.badSigs, 'orders whose signature the miner refused');
        g('unchecked_grants_total', m.unchecked, 'session-key orders accepted without a grant check (no RPC)');
        g('orders_total', m.orders, 'order signatures verified');
        g('fills_total', m.fills, 'fills the miner matched');
        g('gaps_total', m.gaps, 'gaps seen in the log');
        g('errors_total', m.errors, 'batches that threw');
        g('ignored_records_total', m.ignored, 'records in the orders topic that were not a batch of an allowed sequencer');
        g('malformed_batches_total', m.malformed, 'batches this miner could not apply and dissented on');
        g('self_contradictions_total', m.selfContradictions, 'batches where the recomputed vote differed from the one already signed (nothing new was published)');
        g('votes_resent_total', m.resent + m.resentAtBoot, 'votes sent again exactly as first signed');
        g('index', index, 'the last batch index applied');
        g('epoch', epoch, 'the current epoch');
        g('offset', offset, 'the last log offset applied');
        g('resting_orders', s.resting, 'resting orders in the shard');
        g('lag_seconds', s.lagSeconds.toFixed?.(1) ?? s.lagSeconds, 'seconds since the last batch');
        g('verify_ms_per_order', s.perOrderMs, 'milliseconds of signature verification per order');
        g('verify_ms_total', Math.round(m.verifyMs), 'wall milliseconds spent verifying signatures');
        g('root_ms_total', Math.round(m.rootMs), 'wall milliseconds spent on Merkle roots and book commitments');
        g('apply_ms_total', Math.round(m.applyMs), 'wall milliseconds spent replaying ops into the book');
        g('commit_ms_total', Math.round(m.commitMs), 'wall milliseconds spent feeding the incremental state commitment (L3_COMMIT=tree)');
        g('commit_updates_total', s.state.commit?.ops || 0, 'commitment updates (rests, fills, cancels) fed to the tree');
        g('commit_refused_total', s.state.commit?.refused || 0, 'commitment updates the tree refused (the book and the commitment disagree)');
        g('commit_tree', s.state.commit?.mode === 'tree' ? (s.state.commit.impl === 'native' ? 2 : 1) : 0, '0 bookhash, 1 the in-process tree, 2 the native tree');
        g('votes_pending', votesPending.length + votesRetry.length, 'votes not yet in the log');
        g('verify_workers', v.workers, 'signature verification worker threads');
        g('stalled', stalled ? 1 : 0, '1 when the miner stopped applying batches');
        g('final_index', quorum ? quorum.finalIndex : -1, 'the last batch this miner sees as final');
        g('rewards_micro', rewards ? rewards.accruedOf(address) : 0, 'microRolla accrued in the open epoch, not yet in a closed rewardsRoot');
        g('rewards_credited_micro', rewards ? (rewards.state().lifetime[address]?.credited || 0) : 0, 'microRolla credited since this process started');
        g('rewards_bounty_micro', rewards ? (rewards.state().lifetime[address]?.bounty || 0) : 0, 'microRolla earned from dissents proven right');
        g('rewards_slashed_micro', rewards ? (rewards.state().lifetime[address]?.slashed || 0) : 0, 'microRolla slashed');
        g('rewards_debt_micro', rewards ? rewards.debtOf(address) : 0, 'microRolla owed from a slash the open epoch could not cover');
        g('halted', quorum && quorum.halted ? 1 : 0, '1 when this miner sees a fork');
        g('up', 1, 'process up');
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
        return res.end(lines.join('\n') + '\n');
      }
      res.writeHead(404); res.end();
    });
    server.listen(port, host, () => logFn(`[l3miner] health on ${host}:${port}`));
    return server;
  }

  const api = { shard: String(shard), address: account.address, prepare, start, stop, status, serve, proveFill, get state() { return state; }, quorum, rewards, verifier: v, finalBook,   // state: a getter — start() replaces it (a discarded journal, the native book)
                get prepared() { return prepared; }, get index() { return index; }, get epoch() { return epoch; }, get bookHash() { return lastBookHash; }, get stalled() { return stalled; }, get stalledDisk() { return stalledDisk; }, get sealed() { return sealed; },
                get lastVote() { return lastVote; }, metrics: () => ({ ...m }) };
  return api;
}
