// engine/l3/miner/merkle-fast.js — ordersRoot and fillsRoot without the hex, the BigInt loops or the binding.
//
// merkle.js's ordersRootOf was 61 % of a sequencer's per-op time and a third of a miner's, and almost none of it was
// hashing (measured 2026-11-29, 10,000 random ops in batches of 500, interleaved min/median):
//
//     30.5 / 35.6 µs per op   =   ~3.7 µs of keccak-f (4.93 permutations)
//                               + ~12 µs of crossing into the keccak binding 11.7 times
//                               +  8.8 µs of building bytes through hex strings and BigInt shifts
//                               +  ~6 µs of allocation: a leaf as bytes → hex → bytes again for the tree
//
// This file writes each leaf's preimage straight into the WebAssembly module's memory (keccak-wasm.js), hashes the
// whole batch and builds the tree in ONE call, and hexes 32 bytes at the end: 8.5–8.8 µs per op, 5.0–5.7 µs per
// fill, the same root. The reference stays in merkle.js (ordersRootRef, fillsRootRef) and is what `L3_ROOTS=ref`
// selects.
//
// ---------------------------------------------------------------------------------------------- the contract
//
// A root that differs by one bit is a dissent on a miner and a fork on a sequencer, and the deployed miners are OLD
// builds that will only ever compute the reference. So this is NOT a second definition of the leaf. It is a strict
// subset of the reference's inputs, the ones whose bytes are unambiguous —
//
//     hashes      a string, 0x + 64 hex digits (either case)
//     addresses   a string, 0x + 40 hex digits; a cancel's missing user/signer is the zero word, as in the reference
//     amounts     a decimal/hex string or a bigint (any magnitude: the word is the value's low 256 bits, two's
//                 complement — exactly what the reference's 32 mask-and-shift steps produce), or a safe integer ≥ 0
//     signature   absent/falsy, or 0x + 130 hex digits
//
// — and for ANYTHING else (a short hash, raw bytes, a 64-byte signature, a char that is not hex, a price of '1.5',
// a batch too large for the scratch) these functions return null and the caller runs the reference, which then
// either produces the root or throws ITS error. So a malformed op fails the same way on both paths by construction,
// and the reference's quirks (hexInto masks char codes with 127, so 'İ' reads as '0') stay defined in one place.
// `stats` counts how often that happens: on real flow it is never, and a test fails if the common shapes bail.
import * as K from './keccak-wasm.js';

export const ORDER_LEAF = 289, FILL_LEAF = 257, RESTING_LEAF = 193;      // 0x00 ‖ 9 words · 0x00 ‖ 8 words · 0x00 ‖ 6 words
export const stats = { ok: K.WASM.ok, orders: 0, ops: 0, fills: 0, leaves: 0, books: 0, resting: 0, bailed: 0, lastBail: null };
const M64 = 0xffffffffffffffffn;

/// a uint256 word at `off`, which the caller zeroed. false = not a shape this path takes.
/// setBigUint64 stores its argument modulo 2^64, so the four limbs of ANY bigint — negative, or past 2^256 — are the
/// low 256 bits of its two's complement, which is what Words.uint's `Number(x & 0xffn); x >>= 8n` loop writes.
function putAmount(dv, off, v) {
  let x;
  if (typeof v === 'string') x = BigInt(v);                 // may throw (SyntaxError): the caller's catch makes that a bail
  else if (typeof v === 'bigint') x = v;
  else if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) { dv.setUint32(off + 24, Math.floor(v / 4294967296)); dv.setUint32(off + 28, v >>> 0); return true; }
  else return false;
  dv.setBigUint64(off + 24, x);
  if (x > M64 || x < 0n) { dv.setBigUint64(off + 16, x >> 64n); dv.setBigUint64(off + 8, x >> 128n); dv.setBigUint64(off, x >> 192n); }
  return true;
}
const hash32 = (u8, off, h) => typeof h === 'string' && h.length === 66 && K.has0x(h) && K.hexInto(u8, off, h, 2, 32);
const addr20 = (u8, off, a) => typeof a === 'string' && a.length === 42 && K.has0x(a) && K.hexInto(u8, off + 12, a, 2, 20);

/// one order-leaf preimage at u8[at, at + 289) and its signature bytes at u8[sg, sg + 65). Exported (with writeFill and
/// writeResting) for native-core.js, which writes the SAME preimages into a buffer the native addon hashes: one writer,
/// so the two fast paths cannot accept different shapes or produce different bytes.
/// → 1: hash the signature into the last word · 0: the last word is final (no signature) · -1: not for this path
export function writeOrder(u8, dv, at, sg, op) {
  if (op === null || typeof op !== 'object') return -1;
  const add = op.t !== 'cancel', o = op.order || {};
  u8.fill(0, at, at + ORDER_LEAF);                          // trap 2 of keccak-wasm.js: every byte of THIS leaf is written here
  u8[at + 32] = add ? 1 : 2;
  if (!hash32(u8, at + 33, op.hash)) return -1;
  const user = add ? o.user : (op.user || o.user);
  if (add || user) { if (!addr20(u8, at + 65, user)) return -1; }
  if (op.signer && !addr20(u8, at + 97, op.signer)) return -1;
  if (add) {
    if (o.buy) u8[at + 160] = 1;
    if (!putAmount(dv, at + 161, o.price) || !putAmount(dv, at + 193, o.size)) return -1;
    u8[at + 256] = (o.postOnly ? 1 : 0) | (o.ioc ? 2 : 0);
  }
  const sig = op.sig;
  if (!sig) return 0;
  if (typeof sig !== 'string' || sig.length !== 132 || !K.has0x(sig) || !K.hexInto(u8, sg, sig, 2, 65)) return -1;
  return 1;
}
export function writeFill(u8, dv, at, f) {
  if (f === null || typeof f !== 'object') return false;
  u8.fill(0, at, at + FILL_LEAF);
  if (!putAmount(dv, at + 1, f.seq)) return false;
  if (!hash32(u8, at + 33, f.makerHash) || !hash32(u8, at + 65, f.takerHash)) return false;
  if (!addr20(u8, at + 97, f.maker) || !addr20(u8, at + 129, f.taker)) return false;
  if (!putAmount(dv, at + 161, f.price) || !putAmount(dv, at + 193, f.size)) return false;
  if (f.takerBuys) u8[at + 256] = 1;
  return true;
}
/// a resting order's leaf: abi.encode(bytes32 hash, address user, bool buy, uint256 price, uint256 remaining, uint256 seq)
export function writeResting(u8, dv, at, o) {
  if (o === null || typeof o !== 'object') return false;
  u8.fill(0, at, at + RESTING_LEAF);
  if (!hash32(u8, at + 1, o.hash) || !addr20(u8, at + 33, o.user)) return false;
  if (o.buy) u8[at + 96] = 1;
  return putAmount(dv, at + 97, o.price) && putAmount(dv, at + 129, o.remaining) && putAmount(dv, at + 161, o.seq);
}
const bail = (why) => { stats.bailed++; stats.lastBail = why; return null; };

/// ordersRootOf(ops), or null when the reference must be asked
export function ordersRootFast(ops) {
  if (!K.WASM.ok || !Array.isArray(ops)) return null;
  const n = ops.length;
  //   pre: n × 289   sigs: n × 65   flags: n   work (the leaves, then the tree): n × 32   out: 32
  const base = K.reserve(n * (ORDER_LEAF + 65 + 1 + 32) + 64);
  if (base < 0) return bail(`a batch of ${n} ops does not fit the scratch`);
  const u8 = K.U8, dv = K.DV;                               // AFTER reserve(): a grow replaced them
  const pre = base, sigs = pre + n * ORDER_LEAF, flags = sigs + n * 65, work = flags + n, out = work + n * 32 + 32;
  try {
    for (let i = 0; i < n; i++) {
      const flag = writeOrder(u8, dv, pre + i * ORDER_LEAF, sigs + i * 65, ops[i]);
      if (flag < 0) return bail(`op ${i} of ${n}`);
      u8[flags + i] = flag;
    }
  } catch (e) { return bail(String(e && e.message || e)); }   // BigInt('1.5'), a getter that throws: the reference says how it fails
  K.ordersRoot(pre, sigs, flags, n, work, out);
  stats.orders++; stats.ops += n;
  return K.hexAt(out, 32);
}
/// fillsRootOf(fills), or null when the reference must be asked
export function fillsRootFast(fills) {
  if (!K.WASM.ok || !Array.isArray(fills)) return null;
  const n = fills.length;
  const base = K.reserve(n * (FILL_LEAF + 32) + 64);
  if (base < 0) return bail(`a batch of ${n} fills does not fit the scratch`);
  const u8 = K.U8, dv = K.DV;
  const pre = base, work = pre + n * FILL_LEAF, out = work + n * 32 + 32;
  try {
    for (let i = 0; i < n; i++) if (!writeFill(u8, dv, pre + i * FILL_LEAF, fills[i])) return bail(`fill ${i} of ${n}`);
  } catch (e) { return bail(String(e && e.message || e)); }
  K.leavesRoot(pre, FILL_LEAF, n, work, out);
  stats.fills++; stats.leaves += n;
  return K.hexAt(out, 32);
}
/// the root over resting orders ALREADY in bookHashOf's canonical order (the sort is merkle.js's, and stays there:
/// it is the definition of the commitment, not a cost worth a second copy), or null when the reference must be asked.
/// The epoch-boundary rebuild is O(resting) and was 30 µs an order; it matters more under L3_SEAL=adaptive, where
/// epochs — counted in batches — come round as often as the batches do.
export function restingRootFast(rows) {
  if (!K.WASM.ok || !Array.isArray(rows)) return null;
  const n = rows.length;
  const base = K.reserve(n * (RESTING_LEAF + 32) + 64);
  if (base < 0) return bail(`a book of ${n} resting orders does not fit the scratch`);
  const u8 = K.U8, dv = K.DV;
  const pre = base, work = pre + n * RESTING_LEAF, out = work + n * 32 + 32;
  try {
    for (let i = 0; i < n; i++) if (!writeResting(u8, dv, pre + i * RESTING_LEAF, rows[i])) return bail(`resting order ${i} of ${n}`);
  } catch (e) { return bail(String(e && e.message || e)); }
  K.leavesRoot(pre, RESTING_LEAF, n, work, out);
  stats.books++; stats.resting += n;
  return K.hexAt(out, 32);
}
/// TEST HOOK: overwrite the whole batch area with `byte`, so a root that read anything it did not write this call
/// comes out different (fast-roots.test.mjs). Never called by the venue.
export function poisonScratch(byte = 0xa5) { if (K.WASM.ok) K.U8.fill(byte, K.BATCH); }
