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
//   zeros), so it has exactly one shardId.
//
// Imports only ./merkle.js: this file is copied verbatim into the public miner repo.
import { keccak, shardId, AbiWords, ZERO32 } from './merkle.js';

const BASE = '(0|[1-9]\\d*)(?:-(0|[1-9]\\d*))?';
const SHARD_RE = new RegExp(`^${BASE}(?:\\.g([1-9]\\d*))?$`);
/// what a vote advertises (unsigned, like `build`): this build follows shard generations (docs/L3-MINERS.md §7.4)
export const GEN_CAP = 'gen';

/// the shard string of `base` at generation `gen`: generation 1 IS the base
export function shardName(base, gen = 1) {
  const g = Number(gen);
  if (!Number.isInteger(g) || g < 1) throw new Error(`shardName: generation ${gen}`);
  const b = String(base);
  if (!new RegExp(`^${BASE}$`).test(b)) throw new Error(`shardName: base ${base}`);
  return g === 1 ? b : `${b}.g${g}`;
}

/// '19102' → { base: '19102', gen: 1, market: 19102, outcome: null }; '19102-1.g3' → { base: '19102-1', gen: 3,
/// market: 19102, outcome: 1 }; anything that is not a shard string — '19102.g1', '0019102', '' — → null
export function parseShard(s) {
  const m = SHARD_RE.exec(String(s ?? ''));
  if (!m) return null;
  const gen = m[3] ? Number(m[3]) : 1;
  if (m[3] && gen < 2) return null;                       // `.g1` is spelled without the suffix
  const base = m[2] != null ? `${m[1]}-${m[2]}` : m[1];
  return { base, gen, market: Number(m[1]), outcome: m[2] != null ? Number(m[2]) : null };
}

/// the shard this one continues, or null for a generation-1 shard
export function parentOf(shard) {
  const p = parseShard(shard);
  return p && p.gen > 1 ? shardName(p.base, p.gen - 1) : null;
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
