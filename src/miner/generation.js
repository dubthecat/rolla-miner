// engine/l3/miner/generation.js — SHARD GENERATIONS: a market whose chain can never finalize continues on a new one.
//
// On 2026-11-29 twelve shards were halted for good: their votes topics hold disputed batches from before the boot-replay
// fix, finality is in order, and RollaBookL3.attest wants index == nextIndex and prevRoot == lastRoot. Nothing repairs
// such a chain. A re-anchor SEALS it and starts the market on a fresh one — a new shard string, so a new shardId on
// chain, new topics, a new quorum — whose batch 0 (the GENESIS) re-sequences the engine's resting orders and names the
// sealed parent in its prevRoot (docs/L3-MINERS.md §7.4).
//
// The naming rule is the whole compatibility story:
//   generation 1 is TODAY'S shard string, byte for byte — `13805`, or `13805-1` under L3_SHARD_BY=outcome — so its
//   shardId, its topics, its journals and its checkpoints do not move, and a miner build that has never heard of
//   generations keeps working on every shard that was never re-anchored;
//   generation N ≥ 2 is `<base>.g<N>`, and each (base, gen) has exactly ONE spelling (no `.g1`, no `.g0`, no leading
//   zeros), so it has exactly one shardId; a generation that opted into a later RULE-SET is `<base>.g<N>.r<K>` (K ≥ 2,
//   below) — again one spelling, one shardId.
//
// Imports only ./merkle.js: this file is copied verbatim into the public miner repo.
import { keccak, shardId, AbiWords, ZERO32 } from './merkle.js';

const BASE = '(0|[1-9]\\d*)(?:-(0|[1-9]\\d*))?';
const SHARD_RE = new RegExp(`^${BASE}(?:\\.g([1-9]\\d*)(?:\\.r([1-9]\\d*))?)?$`);
/// what a vote advertises (unsigned, like `build`): this build follows shard generations (docs/L3-MINERS.md §7.4)
export const GEN_CAP = 'gen';
/// what a vote advertises: this build follows rule-set 2 (RULESETS below) — counted before a rule-set-2 re-anchor
export const RULES_CAP = 'rules2';

// ---------------------------------------------------------------- RULE-SETS (docs/L3-MINERS.md §7.7)
// A rule-set is the consensus behaviour of a chain: what a miner signs, when, and how many agreeing votes make a batch
// final. It is a property of the SHARD STRING, so every party — the engine's quorum, every miner's quorum, a checkpoint
// reader, an auditor — knows it before the first vote, from the name alone, and no record can downgrade it:
//
//   rule-set 1  TODAY'S, byte for byte: every shard that exists, every generation spelled `<base>` or `<base>.g<N>`.
//               An agreeing vote carries its L3Final signature; `caps` ride outside the signed digest; the threshold
//               is the configured one (L3_THRESHOLD).
//   rule-set 2  opted into by a RE-ANCHOR only (`<base>.g<N>.r2`, N ≥ 2): never an existing chain, so no deployed
//               miner, root or digest moves. (a) A miner signs L3Final only once the batch is FINAL in its own view of
//               the quorum, never at vote time — the signature travels in a separate `{ t: 'final' }` record on the
//               votes topic; (b) the vote's `caps` are inside the signed vote digest (merkle.js voteDigestOf, tag
//               rolla.l3.vote.v2); (c) the threshold is at least ceil((n + f + 1) / 2) with f = floor((n − 1) / 3)
//               of the n miners (thresholdFor) — two quorums always share an honest miner.
//
// A build that does not know a rule-set does not parse its shards' rules (rulesOf → null) and must not run them. A
// deployed build (rule-set 1 only) does not parse `.r2` at all: on such a shard it treats batch 0 as an ordinary batch
// and dissents (its prevRoot is a genesis link, not ZERO) — it can never vote a rule-set-2 batch final.
export const RULESETS = Object.freeze({
  1: Object.freeze({ version: 1, finalAt: 'vote', capsSigned: false, threshold: 'configured' }),
  2: Object.freeze({ version: 2, finalAt: 'final', capsSigned: true, threshold: 'bft' }),
});
export const RULES_MAX = 2;

/// the shard string of `base` at generation `gen` under rule-set `rules`: generation 1 IS the base (rule-set 1 only),
/// and rule-set 1 is never spelled
export function shardName(base, gen = 1, rules = 1) {
  const g = Number(gen), r = Number(rules);
  if (!Number.isInteger(g) || g < 1) throw new Error(`shardName: generation ${gen}`);
  if (!Number.isInteger(r) || r < 1) throw new Error(`shardName: rule-set ${rules}`);
  if (r > 1 && g < 2) throw new Error('shardName: a rule-set is opted into by a re-anchor (generation ≥ 2) only');
  const b = String(base);
  if (!new RegExp(`^${BASE}$`).test(b)) throw new Error(`shardName: base ${base}`);
  return g === 1 ? b : r === 1 ? `${b}.g${g}` : `${b}.g${g}.r${r}`;
}

/// '19102' → { base: '19102', gen: 1, rules: 1, market: 19102, outcome: null }; '19102-1.g3' → { base: '19102-1',
/// gen: 3, rules: 1, … }; '19102.g4.r2' → { …, gen: 4, rules: 2 }; anything that is not a shard string —
/// '19102.g1', '0019102', '19102.g2.r1', '19102.r2', '' — → null
export function parseShard(s) {
  const m = SHARD_RE.exec(String(s ?? ''));
  if (!m) return null;
  const gen = m[3] ? Number(m[3]) : 1;
  if (m[3] && gen < 2) return null;                       // `.g1` is spelled without the suffix
  const rules = m[4] ? Number(m[4]) : 1;
  if (m[4] && rules < 2) return null;                     // rule-set 1 is spelled without the suffix
  const base = m[2] != null ? `${m[1]}-${m[2]}` : m[1];
  return { base, gen, rules, market: Number(m[1]), outcome: m[2] != null ? Number(m[2]) : null };
}

/// the rule-set of a shard (RULESETS entry), or null for a string that is not a shard or a rule-set this build does
/// not know — which it must then refuse to run
export function rulesOf(shard) { const p = parseShard(shard); return p ? RULESETS[p.rules] || null : null; }

/// BFT quorum size for n miners: ceil((n + f + 1) / 2), f = floor((n − 1) / 3). n = 3 → 2, 4 → 3, 7 → 5, 16 → 11.
export function bftThreshold(n) { const N = Math.floor(Number(n)); if (!(N >= 1)) return null; const f = Math.floor((N - 1) / 3); return Math.ceil((N + f + 1) / 2); }
/// the threshold a shard's quorum uses: rule-set 1 → the configured one (today); rule-set 2 → at least the BFT size for
/// the n miners that may vote (an allowlist, or L3_QUORUM_N) — when n is unknown, the configured one, and the caller
/// says so
export function thresholdFor(rules, { configured = 2, n = 0 } = {}) {
  const c = Math.max(1, Math.floor(Number(configured) || 1));
  if (!rules || rules.threshold !== 'bft') return c;
  const b = bftThreshold(n);
  return b ? Math.max(c, b) : c;
}

/// the shard this one continues by default, or null for a generation-1 shard. Under rule-set 1 it is THE parent; a
/// rule-set-K generation may continue a lower rule-set (the re-anchor that opted in), which its genesis names —
/// check that with isParentOf
export function parentOf(shard) {
  const p = parseShard(shard);
  if (!p || p.gen <= 1) return null;
  return shardName(p.base, p.gen - 1, p.gen - 1 >= 2 ? p.rules : 1);
}
/// may `parent` be the chain `child` continues: the same base, the generation before, a rule-set no higher (rule-sets
/// are only ever raised along a base)
export function isParentOf(parent, child) {
  const a = parseShard(parent), b = parseShard(child);
  if (!a || !b || b.gen < 2 || a.base !== b.base || a.gen !== b.gen - 1 || a.rules > b.rules) return false;
  return b.rules === 1 ? a.rules === 1 : true;
}

// ---------------------------------------------------------------- per-market LAYOUT (docs/L3-MINERS.md §7.8)
// A market is sequenced as ONE shard (layout 'market': `19102`, `19102.g3`) or as one shard PER OUTCOME BOOK (layout
// 'outcome': `19102-0`, `19102-1`, and after a re-anchor `19102-0.g4`). A market created with the outcome layout starts
// at generation 1 of each `<market>-<outcome>` base and needs nothing below. A LIVE market switched to it is a re-anchor
// whose successors are on other bases: the market-wide chain `<m>(.gK)` is sealed and each outcome's resting orders are
// carried into the genesis of `<m>-<o>.g<N>`, N > K. Those two facts — the parent of an outcome shard's genesis may be
// an earlier generation of its MARKET's base, and a market-wide chain's seal may name one of its outcome shards — are
// the whole protocol of the switch, and the two predicates below are where miner and rig read them.
/// what a vote advertises (unsigned, like GEN_CAP): this build follows a market switched to the outcome layout
export const LAYOUT_CAP = 'layout';

/// may `parent` be the parent of outcome shard `shard`'s genesis as a LAYOUT SWITCH: `shard` is `<m>-<o>.g<N>`
/// (N ≥ 2, any rule-set: `<m>-<o>.g<N>.r2` when the switch also opted into rule-set 2) and `parent` is the market-wide
/// `<m>` or `<m>.g<K>(.r<J>)` with K < N and a rule-set no higher than the shard's (rule-sets are only ever raised)
export function isLayoutParent(shard, parent) {
  const s = parseShard(shard), p = parseShard(parent);
  return !!s && !!p && s.outcome != null && s.gen >= 2 && p.outcome == null && p.market === s.market && p.gen < s.gen && p.rules <= s.rules;
}

/// may a seal on market-wide chain `parent` name `successor` — one of the outcome shards the market continues on
export const isLayoutSuccessor = (parent, successor) => isLayoutParent(successor, parent);

/// does shard `later` continue shard `earlier`: a later generation of the same base, or (a layout switch) an outcome
/// shard of the same market at a later generation than the market-wide chain it replaced
export function continues(later, earlier) {
  const a = parseShard(later), b = parseShard(earlier);
  if (!a || !b) return false;
  if (a.base === b.base) return a.gen > b.gen;
  return a.outcome != null && b.outcome == null && a.market === b.market && a.gen > b.gen;
}

const GENESIS_TAG = keccak(new TextEncoder().encode('rolla.l3.genesis.v1'));
const SEAL_TAG = keccak(new TextEncoder().encode('rolla.l3.seal.v1'));
/// -1 means "none" (no parent head known, no batch final): +1 keeps it encodable as a uint64
const plus1 = (x) => { const n = Number(x); if (!Number.isInteger(n) || n < -1) throw new Error(`generation: ${x} is not an index`); return n + 1; };
const word = (h) => (typeof h === 'string' && /^0x[0-9a-fA-F]{64}$/.test(h) ? h : ZERO32);

/**
 * genesisRootOf(shard, g) — the prevRoot of a generation's batch 0, i.e. the link to the chain it continues:
 *   keccak256(abi.encode(keccak256("rolla.l3.genesis.v1"), shardId(shard), shardId(g.parent), uint64 g.gen,
 *     uint64 g.parentIndex + 1, bytes32 g.parentRoot, uint64 g.parentFinal + 1, uint64 g.ops, bytes32 g.bookHash))
 * `bookHash` is the commitment to the book the genesis ops build — every miner recomputes it from its own replay, so the
 * link proves the miner holds the same carried book. It sits inside prevRoot, so inside batchRoot, inside every vote and
 * every L3Final that reaches the chain; the descriptor itself travels beside the batch and outside batchRootOf.
 */
export function genesisRootOf(shard, g) {
  const w = new AbiWords(9)
    .bytes32(GENESIS_TAG).bytes32(shardId(shard)).bytes32(shardId(g.parent))
    .uint(Number(g.gen), 8).uint(plus1(g.parentIndex ?? -1), 8).bytes32(word(g.parentRoot))
    .uint(plus1(g.parentFinal ?? -1), 8).uint(Number(g.ops), 8).bytes32(word(g.bookHash));
  return keccak(w.done());
}

/// what the sequencer signs into the SEAL record it appends to the parent's orders topic: the parent, its successor and
/// the parent's last sealed batch (index, root). A miner on the parent stops voting at it (miner.js).
export function sealDigestOf({ parent, successor, index, root }) {
  const w = new AbiWords(5).bytes32(SEAL_TAG).bytes32(shardId(parent)).bytes32(shardId(successor)).uint(plus1(index ?? -1), 8).bytes32(word(root));
  return keccak(w.done());
}

/// does `v` look like a seal record that names `shard` as the chain it closes (the signature is the caller's to check)
export const isSealOf = (v, shard) => !!v && typeof v === 'object' && v.t === 'seal' && String(v.parent) === String(shard) && typeof v.shard === 'string';
