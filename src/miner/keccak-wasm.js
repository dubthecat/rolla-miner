// engine/l3/miner/keccak-wasm.js — keccak-f[1600] in WebAssembly, with its linear memory as the caller's scratch.
//
// Why this exists (measured 2026-11-29, 8 vCPU, interleaved min of 15 rounds): one keccak256 of a 289-byte order
// leaf costs 6.4–6.9 µs through the `keccak` package and only ~2.2 µs of that is the three permutations. The rest is
// the binding: four N-API crossings a hash (initialize, absorb, absorbLastFewBits, squeeze) at 0.25–2.3 µs each, a
// Buffer in and a Buffer out. roots.js used to call that the floor. It is the floor of that BINDING. A call into a
// WebAssembly module costs almost nothing (one call per hash measures within 6 % of one call per batch), so the
// caller writes its preimage straight into this module's memory, hashes it where it lies and reads the digest from
// where it was told to put it: no Buffer, no hex, no allocation.
//
// The module is 2 KB, embedded below so it travels with the file (the miner repo copies this directory verbatim and
// a Docker COPY of *.js must be enough). Its source is keccak-wasm.gen.mjs, which rebuilds it and checks these
// bytes; fast-roots.test.mjs pins the sha256 and the hash itself against the binding and against published vectors.
//
// ---------------------------------------------------------------------------------------------- the memory
//
//   [0, 64 KiB)             the module's own page: round constants, the sponge state, its two scratch blocks
//   [SMALL, SMALL + 8 KiB)  fixed scratch, handed out ONCE per importer by claim(): an order hash, a recover, a
//                           finality digest each get bytes that never move and that nobody else writes
//   [BATCH, …)              one batch at a time: reserve(n) makes sure n bytes exist there and that is all it does
//
// Two traps, both of which have bitten this codebase or the prototype of this file:
//
//   1. memory.grow DETACHES every ArrayBuffer view of the memory. A Uint8Array taken before a grow is length 0
//      after it, and writing through it throws (the prototype's first run: "Cannot perform fill on a detached
//      ArrayBuffer") or, for an indexed store, silently does nothing — a preimage that was never written, hashed.
//      So the views live HERE, as live bindings (U8, DV), and only reserve() grows: read them after reserve(), in
//      the same synchronous stretch, and never keep one in a closure or a module constant.
//   2. the batch area is REUSED and its layout depends on the batch size, so every byte a hash reads must have been
//      written for THIS call. Commit a7e5246 is what that costs when it is missed: a reused packer left the
//      previous leaf's bytes under a `false`, 251 of 500 leaves matched, and a root that depends on the batch before
//      it is a fork. merkle-fast.js zeroes each preimage before it writes it; fast-roots.test.mjs poisons the
//      whole area between calls to prove nothing else is read.
//
// Nothing here is re-entrant and nothing needs to be: a hash is written, computed and read in one synchronous
// stretch, and a worker thread gets its own module instance (its own memory), which is the isolation wanted.

const WASM_B64 = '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';
const WASM_SHA256 = '9e68ef7df6c25663e51d613b253c14b509bb0867ddbb837f520862c48fcce986';

const PAGE = 65536;
export const SMALL = PAGE, SMALL_BYTES = 8192;
export const BATCH = SMALL + SMALL_BYTES;
/// The most the batch area may hold. 64 MiB is ~165,000 order leaves in one batch (a batch is at most L3_BATCH_MAX,
/// 500 by default): past it the caller is told no and computes the long way, because WebAssembly memory is never
/// given back and one absurd call must not pin a gigabyte for the life of the process.
export const BATCH_MAX_BYTES = 64 << 20;

let inst = null, why = null;
try {
  if (typeof WebAssembly !== 'object') throw new Error('no WebAssembly in this runtime');
  inst = new WebAssembly.Instance(new WebAssembly.Module(Buffer.from(WASM_B64, 'base64')), {}).exports;
  if (inst.memory.buffer.byteLength !== PAGE) throw new Error(`the module starts with ${inst.memory.buffer.byteLength} bytes of memory, not one page`);
  inst.memory.grow(Math.ceil((BATCH + PAGE - inst.memory.buffer.byteLength) / PAGE));      // the fixed scratch and a first page of batch
} catch (e) { why = String(e && e.message || e); inst = null; }

/// views over the WHOLE memory; replaced on every grow — see trap 1
export let U8 = inst ? new Uint8Array(inst.memory.buffer) : null;
export let DV = inst ? new DataView(inst.memory.buffer) : null;
export const WASM = { ok: !!inst, why, sha256: WASM_SHA256, bytes: Buffer.from(WASM_B64, 'base64').length, grows: 0, refused: 0, memory: () => (inst ? inst.memory.buffer.byteLength : 0) };

/// keccak256 of n bytes at `at` → 32 bytes at `out` (offsets into the memory; `out` may overlap the input)
export const hash = inst ? inst.hash : null;
/// the count-bound, odd-promoting tree of merkle.js over `count` 32-byte leaves at `w` (destroyed) → root at `out`
export const treeRoot = inst ? inst.treeRoot : null;
/// n leaves of `len` bytes at `pre` → their hashes at `w` → the root at `out`
export const leavesRoot = inst ? inst.leavesRoot : null;
/// n order-leaf preimages (289 bytes) at `pre`; flags[i] === 1 hashes the 65 bytes at sigs + 65 i into the last word first
export const ordersRoot = inst ? inst.ordersRoot : null;

let claimed = 0;
/// n bytes of fixed scratch, for good. Called at import time by each module that hashes one small thing at a time.
export function claim(n) {
  if (!inst) return -1;
  const at = SMALL + claimed, size = (n + 7) & ~7;
  if (claimed + size > SMALL_BYTES) throw new Error(`keccak-wasm: the fixed scratch is spent (${claimed} of ${SMALL_BYTES} bytes claimed, ${n} more asked)`);
  claimed += size;
  return at;
}
/// make [BATCH, BATCH + bytes) exist; returns BATCH, or -1 when it may not (past BATCH_MAX_BYTES, or the runtime
/// refused the growth). After this — and only until the next reserve() — U8 and DV are current.
export function reserve(bytes) {
  if (!inst) return -1;
  if (!(bytes >= 0) || bytes > BATCH_MAX_BYTES) { WASM.refused++; return -1; }
  const need = BATCH + bytes, have = inst.memory.buffer.byteLength;
  if (need > have) {
    // at least double what the batch area holds, so a run of growing batches grows O(log n) times
    const want = Math.min(BATCH + BATCH_MAX_BYTES, Math.max(need, BATCH + 2 * (have - BATCH)));
    try { inst.memory.grow(Math.ceil((want - have) / PAGE)); }
    catch { try { inst.memory.grow(Math.ceil((need - have) / PAGE)); } catch { WASM.refused++; return -1; } }
    U8 = new Uint8Array(inst.memory.buffer); DV = new DataView(inst.memory.buffer); WASM.grows++;
  }
  return BATCH;
}

const BYTE_HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
/// n bytes of the memory at `at` as 0x lower-case hex
export function hexAt(at, n) { let s = '0x'; const u8 = U8; for (let i = at, e = at + n; i < e; i++) s += BYTE_HEX[u8[i]]; return s; }

// ---- strict hex → memory -------------------------------------------------------------------------------------
// One table lookup per BYTE (two characters), validating as it goes. STRICT on purpose: the reference parsers are
// not (merkle.js's hexInto masks a char code with 127, so U+0130 reads as '0'; verify.js's putAddr stores NaN as 0),
// and reproducing a quirk in a second implementation is how two implementations come to disagree. The fast paths
// take only what is unambiguously well-formed and hand everything else to the reference, which stays the one place
// those quirks are defined.
const NIB = new Int8Array(128).fill(-1);
for (let c = 48; c <= 57; c++) NIB[c] = c - 48; for (let c = 97; c <= 102; c++) NIB[c] = c - 87; for (let c = 65; c <= 70; c++) NIB[c] = c - 55;
const HEX2 = new Int16Array(128 * 128).fill(-1);
for (let a = 0; a < 128; a++) for (let b = 0; b < 128; b++) if (NIB[a] >= 0 && NIB[b] >= 0) HEX2[(a << 7) | b] = (NIB[a] << 4) | NIB[b];
/// n bytes from the hex digits of `s` starting at char `from` → dst[at…). false (having possibly written a prefix)
/// if any of the 2n characters is not a hex digit; the caller checked that s is a string at least from + 2n long.
export function hexInto(dst, at, s, from, n) {
  for (let i = 0, k = from; i < n; i++, k += 2) {
    const a = s.charCodeAt(k), b = s.charCodeAt(k + 1);
    if ((a | b) > 127) return false;
    const v = HEX2[(a << 7) | b];
    if (v < 0) return false;
    dst[at + i] = v;
  }
  return true;
}
/// does s start with 0x or 0X
export const has0x = (s) => s.charCodeAt(0) === 48 && (s.charCodeAt(1) | 32) === 120;
