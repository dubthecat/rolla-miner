// node --test engine/l3/miner/fast-roots.test.mjs — the fast ordersRoot/fillsRoot return the reference's word, always.
//
// merkle-fast.js writes leaf preimages into a WebAssembly keccak's memory and hashes a batch in one call. One byte
// off is a dissent on a miner and a fork on a sequencer, so this pins it from every side that has bitten before:
//   · the hash itself, against the keccak binding at every length across three blocks, and against known vectors;
//   · 60,000 random ops in ~1,100 roots of every batch shape, against ordersRootRef;
//   · STALE SCRATCH (commit a7e5246: a reused packer leaked the previous leaf, 251 of 500 leaves matched): the batch
//     area is poisoned between calls, big and small batches interleave, a cancel follows a full add in the same slot;
//   · memory.grow DETACHING views: a view taken before a grow is dead after it, and the roots are still right;
//   · values at and past 2^64, 2^128, 2^256, negative, hex strings, numbers;
//   · mixed-case and odd-length hex, short hashes, raw bytes — shapes the fast path hands to the reference;
//   · malformed ops: the SAME error, message for message, whichever implementation is selected, and a good batch
//     right after a refused one is still right.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as K from './keccak-wasm.js';
import { SOURCE } from './keccak-wasm.gen.mjs';
import { ordersRootFast, fillsRootFast, restingRootFast, poisonScratch, stats } from './merkle-fast.js';
import { ordersRootOf, ordersRootRef, fillsRootOf, fillsRootRef, bookHashOf, bookHashRef, orderLeaf, fillLeaf, restingLeaf, merkleRoot, keccak256, hex, ROOTS, setRoots, NATIVE_KECCAK } from './merkle.js';
import { createRootPool } from './roots.js';
import { orderHash, orderHashRef } from './verify.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// ---- deterministic generators -------------------------------------------------------------------------------
function rng(seed) {
  let c = 0, pool = Buffer.alloc(0), at = 0;
  const byte = () => { if (at >= pool.length) { pool = crypto.createHash('sha512').update(`${seed}:${c++}`).digest(); at = 0; } return pool[at++]; };
  const bytesN = (n) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) b[i] = byte(); return b; };
  const u32 = () => ((byte() << 24) | (byte() << 16) | (byte() << 8) | byte()) >>> 0;
  return { byte, bytesN, u32 };
}
const h = (b) => '0x' + b.toString('hex');
function randomOps(n, seed, { cancelPct = 12, bigPct = 45, hugePct = 3 } = {}) {
  const r = rng(seed), out = new Array(n);
  const addr = () => '0x' + [...r.bytesN(20).toString('hex')].map((ch) => (r.byte() & 1 ? ch.toUpperCase() : ch)).join('');      // mixed case, as a checksummed address is
  for (let i = 0; i < n; i++) {
    const hash = h(r.bytesN(32));
    if (r.u32() % 100 < cancelPct) {
      const kind = r.byte() % 3;          // the engine's cancel (no sig, no signer) · a user-signed one · a signer only
      out[i] = { t: 'cancel', hash, market: 1, outcome: 0, user: addr().toLowerCase(), by: 'user', at: 1700000000000 + i };
      if (kind === 1) { out[i].sig = h(r.bytesN(65)); out[i].signer = addr().toLowerCase(); }
      if (kind === 2) out[i].signer = addr().toLowerCase();
      continue;
    }
    const price = BigInt(1 + (r.u32() % 9999)) * 10n ** 14n, p = r.u32() % 100;
    const size = p < hugePct ? (BigInt(r.u32()) << 200n) | BigInt(r.u32())                               // every limb of the word
      : p < hugePct + bigPct ? BigInt(19 + (r.u32() % 100000)) * 10n ** 18n + BigInt(r.u32())            // ≥ 2^64 wei: 18.45 shares
        : BigInt(1 + (r.u32() % 18)) * 10n ** 18n;                                                       // < 2^64
    const user = addr();
    out[i] = { t: 'add', hash, market: 1, outcome: 0,
      order: { user, marketId: '1', outcome: '0', token: '0x' + 'c0'.repeat(20), buy: !!(r.byte() & 1), price: String(price), size: String(size), deadline: '9999999999', nonce: String(1700000000000 + i), salt: String(r.u32()), postOnly: !!(r.byte() & 1), ioc: !!(r.byte() & 1) },
      sig: h(r.bytesN(65)), signer: (r.byte() & 3) ? user.toLowerCase() : addr().toLowerCase(), at: 1700000000000 + i };
  }
  return out;
}
const E = 10n ** 18n;
const mkFill = (i) => ({ seq: i % 5 === 0 ? 2 ** 40 + i : i, makerHash: h(crypto.createHash('sha256').update('m' + i).digest()), takerHash: h(crypto.createHash('sha256').update('t' + i).digest()),
  maker: h(crypto.createHash('sha256').update('a' + i).digest().subarray(0, 20)), taker: h(crypto.createHash('sha256').update('b' + i).digest().subarray(0, 20)),
  price: BigInt(1 + (i % 9999)) * 10n ** 14n, size: i % 7 === 0 ? (BigInt(i + 1) << 130n) : BigInt(1 + (i % 500)) * E + BigInt(i), takerBuys: i % 2 === 0 });
/// the fast path's own answer, which must be a root (not a bail) and must be the reference's
const mustFast = (ops, what = '') => { const got = ordersRootFast(ops); assert.notEqual(got, null, `the fast path bailed ${what}: ${stats.lastBail}`); assert.equal(got, ordersRootRef(ops), `ordersRoot differs ${what}`); return got; };

test('the fast path is what ordersRootOf and fillsRootOf run by default', () => {
  assert.equal(K.WASM.ok, true, `the WASM keccak did not load: ${K.WASM.why}`);
  assert.equal(ROOTS.impl, 'fast'); assert.equal(ROOTS.wasm, true);
  const before = stats.orders, f0 = stats.fills;
  const ops = randomOps(40, 'default');
  assert.equal(ordersRootOf(ops), ordersRootRef(ops)); assert.equal(stats.orders, before + 1, 'ordersRootOf did not go through the fast path');
  const fills = Array.from({ length: 9 }, (_, i) => mkFill(i));
  assert.equal(fillsRootOf(fills), fillsRootRef(fills)); assert.equal(stats.fills, f0 + 1, 'fillsRootOf did not go through the fast path');
});

test('the embedded module is the one keccak-wasm.gen.mjs describes: pinned by sha256, 2 KB, no imports', () => {
  const src = execFileSync(process.execPath, ['-e', `import('${path.join(HERE, 'keccak-wasm.js').replace(/\\/g, '/')}').then((k) => console.log(JSON.stringify(k.WASM)))`]).toString();
  const info = JSON.parse(src);
  assert.equal(info.sha256, '9e68ef7df6c25663e51d613b253c14b509bb0867ddbb837f520862c48fcce986', 'the embedded WebAssembly changed: rebuild with keccak-wasm.gen.mjs --asc … and review the diff of its SOURCE');
  assert.ok(info.bytes > 1500 && info.bytes < 4096);
  const file = fs.readFileSync(path.join(HERE, 'keccak-wasm.js'), 'utf8');
  const b64 = /const WASM_B64 = '([A-Za-z0-9+/=]+)';/.exec(file)[1], bytes = Buffer.from(b64, 'base64');
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), info.sha256, 'WASM_SHA256 is not the hash of WASM_B64');
  const mod = new WebAssembly.Module(bytes);
  assert.deepEqual(WebAssembly.Module.imports(mod), [], 'the module imports nothing: it cannot call out');
  assert.deepEqual(WebAssembly.Module.exports(mod).map((e) => e.name).sort(), ['hash', 'leavesRoot', 'memory', 'ordersRoot', 'treeRoot']);
  assert.ok(SOURCE.includes('export function ordersRoot(') && SOURCE.includes('rotl<u64>'), 'the generator still carries the source');
});

test('keccak256 in WASM equals the binding at every length across three blocks, in place, and the published vectors', () => {
  const at = K.reserve(2048), u8 = K.U8;
  const one = (b) => { u8.set(b, at); K.hash(at, b.length, at + 1024); return K.hexAt(at + 1024, 32); };
  assert.equal(one(Buffer.alloc(0)), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(one(Buffer.from('abc')), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  assert.equal(one(Buffer.from('The quick brown fox jumps over the lazy dog')), '0x4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15');
  const r = rng('lengths');
  for (let n = 0; n <= 420; n++) {                                  // 135, 136, 137, 271, 272, 273: the padding's edges
    const b = r.bytesN(n), want = hex(keccak256(new Uint8Array(b)));
    assert.equal(one(b), want, `length ${n}`);
    u8.set(b, at); K.hash(at, n, at); assert.equal(K.hexAt(at, 32), want, `length ${n}, digest written over its own input`);
  }
  assert.equal(NATIVE_KECCAK, true, 'compared against the native binding');
});

test('60,000 random ops in every batch shape: the fast root is the reference root, and no well-formed batch falls back', () => {
  const N = 60000, all = randomOps(N, 'equiv');
  const sizes = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 63, 64, 65, 100, 127, 128, 129, 255, 256, 257, 499, 500, 501, 1000, 1023, 1024, 1025];
  const b0 = stats.bailed; let at = 0, si = 0, ops = 0, roots = 0;
  while (at < all.length) { const n = sizes[si++ % sizes.length], batch = all.slice(at, at + n); at += Math.max(n, 1); mustFast(batch, `on a batch of ${batch.length} at ${at}`); ops += batch.length; roots++; }
  assert.equal(stats.bailed, b0, `a well-formed batch fell back to the reference: ${stats.lastBail}`);
  assert.ok(ops >= 59000 && roots >= 250, `${ops} ops in ${roots} roots`);
  // and through the selector, with the tree the long way round as a third opinion
  for (let i = 0; i < 40; i++) { const batch = all.slice(i * 501, i * 501 + 1 + (i * 37) % 600); assert.equal(ordersRootOf(batch), merkleRoot(batch.map(orderLeaf))); }
});

test('stale scratch: a root does not depend on what the memory held before it', () => {
  const all = randomOps(9000, 'stale');
  const b0 = stats.bailed;
  // 1. poison the whole batch area before every call: anything read but not written this call shows
  for (let k = 0; k < 120; k++) {
    const batch = all.slice(k * 31, k * 31 + 1 + (k * 53) % 700), want = ordersRootRef(batch);
    for (const byte of [0xff, 0x00, 0xa5]) { poisonScratch(byte); assert.equal(ordersRootFast(batch), want, `poison ${byte} batch ${k}`); }
  }
  // 2. interleave big and small: the small batch's layout lands inside the big one's leftovers
  for (let k = 0; k < 150; k++) {
    const a = all.slice(k * 11, k * 11 + 1 + (k % 9)), b = all.slice(k * 13, k * 13 + 600);
    for (const batch of [b, a, b.slice(0, 3), a, [], a]) mustFast(batch, `interleave ${k}`);
  }
  // 3. the a7e5246 shape exactly: a leaf of all-ones fields, then in the SAME slot a leaf whose fields write nothing
  //    (false, 0, no signer, no signature, a cancel)
  const full = { t: 'add', hash: '0x' + 'ff'.repeat(32), order: { user: '0x' + 'ff'.repeat(20), buy: true, price: (1n << 256n) - 1n, size: (1n << 256n) - 1n, postOnly: true, ioc: true }, sig: '0x' + 'ff'.repeat(65), signer: '0x' + 'ff'.repeat(20) };
  const bare = [
    { t: 'add', hash: '0x' + '00'.repeat(32), order: { user: '0x' + '00'.repeat(20), buy: false, price: 0, size: '0', postOnly: false, ioc: false } },
    { t: 'cancel', hash: '0x' + '00'.repeat(32) },
    { t: 'cancel', hash: '0x' + '11'.repeat(32), user: '0x' + '22'.repeat(20) },
    { t: 'add', hash: '0x' + '01'.repeat(32), order: { user: '0x' + '02'.repeat(20), price: 1n, size: 1 }, sig: '', signer: '' },
  ];
  for (const b of bare) { mustFast([full, full, full]); mustFast([b]); mustFast([b, b, b]); mustFast([full, b, full]); mustFast([b, full, b]); }
  // 4. the same batch a hundred times, other work between: one answer
  const fixed = all.slice(100, 400), want = mustFast(fixed);
  for (let i = 0; i < 100; i++) { ordersRootFast(all.slice(i * 7, i * 7 + (i * 13) % 300)); fillsRootFast(Array.from({ length: i % 17 }, (_, j) => mkFill(i * 100 + j))); assert.equal(ordersRootFast(fixed), want); }
  assert.equal(stats.bailed, b0);
});

test('memory.grow detaches every view: the module survives its own growth, and so do the fixed scratches', () => {
  const small = randomOps(50, 'grow-small'), want = ordersRootRef(small);
  assert.equal(ordersRootFast(small), want);
  const order = { user: '0x' + '12'.repeat(20), marketId: '7', outcome: '1', token: '0x' + 'c0'.repeat(20), buy: true, price: '520000000000000000', size: '25000000000000000000', deadline: '9999999999', nonce: '1700000000000', salt: '99', postOnly: false, ioc: true };
  const domain = { name: 'RollaBook', version: '1', chainId: 46630, verifyingContract: '0x' + 'b0'.repeat(20) };
  const oh = orderHashRef(domain, order); assert.equal(orderHash(domain, order), oh);
  const before = K.U8, grows = K.WASM.grows, held = K.WASM.memory();
  // a batch far larger than anything hashed so far in this process
  const n = Math.ceil(held / 387) + 20000, big = []; const base = randomOps(2000, 'grow-big'); for (let i = 0; i < n; i++) big.push(base[i % base.length]);
  const bigRoot = ordersRootFast(big);
  assert.ok(K.WASM.grows > grows, 'the memory did not grow: the test did not reach what it tests');
  assert.equal(before.length, 0, 'the view taken before the grow is detached — which is why nobody may keep one');
  assert.notEqual(K.U8, before); assert.ok(K.U8.length >= n * 387);
  assert.equal(bigRoot, ordersRootRef(big), 'the root of the batch that caused the grow');
  assert.equal(ordersRootFast(small), want, 'a small batch after the grow');
  assert.equal(orderHash(domain, order), oh, 'verify.js hashes through its fixed scratch after the grow');
  const fills = Array.from({ length: 300 }, (_, i) => mkFill(i)); assert.equal(fillsRootFast(fills), fillsRootRef(fills));
});

test('a batch the scratch may not hold is refused, counted, and computed by the reference', () => {
  const r0 = K.WASM.refused;
  assert.equal(K.reserve(K.BATCH_MAX_BYTES + 1), -1); assert.equal(K.reserve(-1), -1); assert.equal(K.reserve(NaN), -1);
  assert.equal(K.WASM.refused, r0 + 3);
  assert.ok(K.reserve(1024) >= 0);
  assert.throws(() => K.claim(1 << 20), /fixed scratch is spent/);
});

test('amounts: at and around 2^64, 2^128, 2^192, 2^256, negative, hex strings, numbers — the reference word, on the fast path', () => {
  const b0 = stats.bailed, edges = [];
  for (const p of [8n, 32n, 53n, 63n, 64n, 65n, 127n, 128n, 129n, 191n, 192n, 193n, 255n, 256n, 257n, 300n]) for (const d of [-1n, 0n, 1n]) edges.push((1n << p) + d);
  edges.push(0n, 1n, 255n, 256n, 10n ** 18n, 18446744073709551615n, 18446744073709551616n, 5n * 10n ** 18n, 123456789n * 10n ** 18n + 987654321n, -1n, -(1n << 64n), -(1n << 255n), -(1n << 256n) - 5n);
  const mk = (price, size) => ({ t: 'add', hash: '0x' + 'ab'.repeat(32), order: { user: '0x' + 'cd'.repeat(20), buy: true, price, size }, sig: '0x' + '5a'.repeat(65), signer: '0x' + 'cd'.repeat(20) });
  let n = 0;
  for (const v of edges) {
    const forms = [v, String(v)]; if (v >= 0n) forms.push('0x' + v.toString(16)); if (v >= 0n && v <= BigInt(Number.MAX_SAFE_INTEGER)) forms.push(Number(v));
    for (const f of forms) { mustFast([mk(f, 1n)], `price ${typeof f} ${f}`); mustFast([mk(1n, f)], `size ${typeof f} ${f}`); mustFast([mk(f, f), mk(0, 0), mk(f, f)]); n++; }
    const fill = { ...mkFill(3), price: v, size: v, seq: v >= 0n && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v };
    const got = fillsRootFast([fill]); assert.notEqual(got, null); assert.equal(got, fillsRootRef([fill]), `fill amount ${v}`);
  }
  assert.equal(stats.bailed, b0, stats.lastBail); assert.ok(n > 150);
  // the three spellings of one value are one word
  assert.equal(ordersRootFast([mk('1000000000000000000', 5)]), ordersRootFast([mk(10n ** 18n, 5n)]));
  assert.equal(ordersRootFast([mk('0xde0b6b3a7640000', '5')]), ordersRootFast([mk(10n ** 18n, 5n)]));
});

test('hex: mixed case and a 0X prefix are taken by the fast path; short hashes, raw bytes and odd signatures go to the reference — the same root either way', () => {
  const base = randomOps(400, 'hex').filter((o) => o.t === 'add');
  const op = base[0];
  // taken by the fast path: upper-case digits, a checksummed address, a 0X prefix
  const b0 = stats.bailed;
  for (const v of [{ hash: '0x' + op.hash.slice(2).toUpperCase() }, { hash: '0X' + op.hash.slice(2) }, { signer: '0X' + op.signer.slice(2).toUpperCase() }, { sig: '0X' + op.sig.slice(2).toUpperCase() }]) mustFast([base[1], { ...op, ...v }, base[2]]);
  assert.equal(stats.bailed, b0);
  // handed to the reference: each of these must come back as the reference's root through ordersRootOf
  const odd = [
    { hash: op.hash.slice(2) },                                      // no prefix
    { hash: op.hash.slice(0, 40) },                                  // a short bytes32: left-aligned, right-padded
    { hash: '0x' },                                                  // an empty one
    { hash: Uint8Array.from(Buffer.from(op.hash.slice(2), 'hex')) }, // raw bytes
    { signer: Uint8Array.from(Buffer.from(op.signer.slice(2), 'hex')) },
    { signer: op.signer.slice(2) },
    { sig: '0x' },                                                   // truthy and empty
    { sig: '0x' + 'ab'.repeat(64) },                                 // a 64-byte signature
    { sig: '0x' + 'ab'.repeat(66) },
    { sig: op.sig.slice(2) },
    { hash: '0x' + String.fromCharCode(0x130).repeat(2) + op.hash.slice(4) },   // U+0130 & 127 = '0': the reference reads it as hex (its quirk, kept there)
    { hash: null }, { hash: 12 },                                    // String(null ?? '') is the empty hash, String(12) one byte
    { order: { ...op.order, size: true } }, { order: { ...op.order, price: -5 } },                    // BigInt(true) is 1n; a negative number is its two's complement
  ];
  for (const v of odd) {
    const batch = [base[3], { ...op, ...v }, base[4]], before = stats.bailed;
    assert.equal(ordersRootFast(batch), null, `the fast path took ${JSON.stringify(v).slice(0, 50)}`);
    assert.equal(stats.bailed, before + 1);
    assert.equal(ordersRootOf(batch), ordersRootRef(batch));
    mustFast(base.slice(5, 30), 'after a batch handed to the reference');
  }
});

test('a malformed op throws the SAME error on the fast path and on the reference, and the next batch is right', () => {
  const good = randomOps(60, 'errors'), add = good.find((o) => o.t === 'add');
  const bad = [
    { hash: '0xzz' + '00'.repeat(31) }, { hash: '0x123' }, { hash: '0x' + '11'.repeat(33) },
    { signer: '0x1234' }, { signer: '0x' + '11'.repeat(21) }, { signer: '0x' + 'gg'.repeat(20) },
    { order: { ...add.order, user: '0x' + 'gg'.repeat(20) } }, { order: { ...add.order, user: undefined } }, { order: { ...add.order, user: '0x' + '11'.repeat(19) } },
    { order: { ...add.order, price: '1.5' } }, { order: { ...add.order, size: 'ten' } }, { order: { ...add.order, price: 1.5 } }, { order: { ...add.order, size: undefined } }, { order: { ...add.order, price: null } }, { order: { ...add.order, size: {} } },
    { sig: '0x' + 'zz'.repeat(65) }, { sig: '0x123' }, { sig: 12345 }, { sig: Uint8Array.from(Buffer.alloc(65, 7)) },
  ];
  const errOf = (f) => { try { f(); return null; } catch (e) { return `${e.constructor.name}: ${e.message}`; } };
  for (const v of bad) {
    const batch = [good[0], { ...add, ...v }, good[1]], what = JSON.stringify(v).slice(0, 60);
    const want = errOf(() => ordersRootRef(batch));
    assert.notEqual(want, null, `the reference accepted ${what}`);
    setRoots('fast'); assert.equal(errOf(() => ordersRootOf(batch)), want, `fast: ${what}`);
    setRoots('check'); assert.equal(errOf(() => ordersRootOf(batch)), want, `check: ${what}`);
    setRoots('fast');
    assert.equal(ordersRootFast(batch), null);
    mustFast(good.slice(5, 45), `after refusing ${what}`);
  }
  // not ops at all
  for (const batch of [[null], [undefined], [7], ['op'], [good[0], null]]) assert.equal(errOf(() => ordersRootOf(batch)), errOf(() => ordersRootRef(batch)));
  // fills
  const f = mkFill(1);
  for (const v of [{ makerHash: '0x12' + 'zz' }, { maker: '0x1234' }, { taker: null }, { price: '0.5' }, { size: undefined }, { seq: 1.5 }, { takerHash: '0x' + '11'.repeat(40) }]) {
    const batch = [mkFill(0), { ...f, ...v }], want = errOf(() => fillsRootRef(batch));
    assert.notEqual(want, null, `the reference accepted fill ${JSON.stringify(v)}`);
    assert.equal(errOf(() => fillsRootOf(batch)), want);
    assert.equal(fillsRootOf([mkFill(0), f]), fillsRootRef([mkFill(0), f]));
  }
});

test('fillsRoot: 10,000 fills in every batch shape, poisoned between calls', () => {
  let at = 0, roots = 0; const b0 = stats.bailed;
  for (const n of [0, 1, 2, 3, 5, 8, 16, 17, 100, 257, 500, 1200, 3, 1, 0, 2048, 999, 7, 4096, 1023]) {
    const fills = Array.from({ length: n }, (_, i) => mkFill(at + i)); at += n;
    poisonScratch(0xee);
    const got = fillsRootFast(fills); assert.notEqual(got, null, stats.lastBail);
    assert.equal(got, fillsRootRef(fills), `${n} fills`); assert.equal(got, merkleRoot(fills.map(fillLeaf)));
    roots++;
  }
  assert.equal(stats.bailed, b0); assert.ok(at >= 10000 && roots === 20, `${at} fills`);
  // a seq past 2^53 arrives as a string or a bigint; a number that is not a safe integer goes to the reference
  for (const seq of ['18446744073709551617', 2n ** 70n, 0, '0']) { const fl = [{ ...mkFill(9), seq }]; assert.equal(fillsRootFast(fl), fillsRootRef(fl)); }
});

test('bookHash: the epoch commitment over the resting orders, in every book shape, poisoned between calls, errors the same', () => {
  const r = rng('book'); const b0 = stats.bailed, k0 = stats.books; let total = 0;
  const resting = (i) => ({ hash: h(r.bytesN(32)), user: h(r.bytesN(20)), buy: !!(r.byte() & 1),
    price: BigInt(1 + (r.u32() % 40)) * 10n ** 16n,                                         // few price levels: ties, so the seq and hash tiebreaks matter
    remaining: r.byte() % 4 === 0 ? BigInt(19 + (r.u32() % 1000)) * E + BigInt(r.u32()) : BigInt(1 + (r.u32() % 18)) * E, seq: r.byte() % 5 === 0 ? 7 : 1 + (r.u32() % 100000), ts: i });
  for (const n of [0, 1, 2, 3, 7, 64, 65, 500, 1001, 5000, 2, 0, 333]) {
    const rows = Array.from({ length: n }, (_, i) => resting(i)); total += n;
    poisonScratch(0x5c);
    const want = bookHashRef(rows); assert.equal(bookHashOf(rows), want, `${n} resting orders`);
    assert.equal(bookHashOf([...rows].reverse()), want, 'the commitment does not depend on the order the book hands them over in');
    assert.equal(ordersRootFast([]), ordersRootRef([]));
  }
  assert.equal(stats.bailed, b0, stats.lastBail); assert.equal(stats.books, k0 + 26); assert.ok(total > 6900);
  // amounts as the journal restores them (strings), and shapes only the reference takes
  const one = resting(0);
  for (const v of [{ price: String(one.price), remaining: String(one.remaining), seq: String(one.seq) }, { remaining: (1n << 200n) + 5n }, { seq: 2 ** 40 }]) { const rows = [{ ...one, ...v }, resting(1)]; assert.notEqual(restingRootFast(rows), null); assert.equal(bookHashOf(rows), bookHashRef(rows)); }
  for (const v of [{ hash: one.hash.slice(2) }, { hash: one.hash.slice(0, 20) }, { user: Uint8Array.from(Buffer.from(one.user.slice(2), 'hex')) }, { seq: -3 }]) { const rows = [{ ...one, ...v }]; assert.equal(restingRootFast(rows), null); assert.equal(bookHashOf(rows), bookHashRef(rows)); assert.equal(bookHashOf(rows), merkleRoot(rows.map(restingLeaf))); }
  const errOf = (f) => { try { f(); return null; } catch (e) { return `${e.constructor.name}: ${e.message}`; } };
  for (const v of [{ hash: '0xzz' }, { user: '0x12' }, { user: undefined }, { price: '1.5' }, { remaining: undefined }, { seq: undefined }, { seq: 1.5 }]) {
    const rows = [resting(2), { ...one, ...v }], want = errOf(() => bookHashRef(rows));
    assert.notEqual(want, null, `the reference accepted ${JSON.stringify(v)}`); assert.equal(errOf(() => bookHashOf(rows)), want);
  }
});

test('L3_ROOTS selects the implementation: ref, check (both, reference wins, differences counted), and a typo is refused', () => {
  const ops = randomOps(300, 'select'), want = ordersRootRef(ops), fills = Array.from({ length: 40 }, (_, i) => mkFill(i));
  try {
    setRoots('ref'); const o0 = stats.orders; assert.equal(ordersRootOf(ops), want); assert.equal(fillsRootOf(fills), fillsRootRef(fills)); assert.equal(bookHashOf([]), bookHashRef([])); assert.equal(stats.orders, o0, 'ref must not touch the fast path');
    setRoots('check'); assert.equal(ordersRootOf(ops), want); assert.equal(fillsRootOf(fills), fillsRootRef(fills)); assert.equal(stats.orders, o0 + 1); assert.equal(ROOTS.mismatches, 0);
    assert.throws(() => setRoots('fats'), /L3_ROOTS must be one of fast, ref, check — not 'fats'/);
    assert.equal(ROOTS.impl, 'check', 'a refused value changes nothing');
  } finally { setRoots('fast'); }
  // the environment, in a fresh process
  const run = (v) => execFileSync(process.execPath, ['-e', `import('${path.join(HERE, 'merkle.js').replace(/\\/g, '/')}').then((m) => console.log(m.ROOTS.impl), (e) => { console.log('THROWS ' + e.message); })`], { env: { ...process.env, L3_ROOTS: v } }).toString().trim();
  assert.equal(run('ref'), 'ref'); assert.equal(run('check'), 'check'); assert.equal(run(''), 'fast');
  assert.match(run('wasm2'), /^THROWS L3_ROOTS must be one of fast, ref, check — not 'wasm2'$/);
});

test('the root pool (roots.js) answers with the same word inline and across workers', async () => {
  const ops = randomOps(700, 'pool'), want = ordersRootRef(ops);
  const inline = createRootPool({ workers: 0 }); assert.equal(await inline.ordersRoot(ops), want); await inline.close();
  const pool = createRootPool({ workers: 2, minOps: 64 });
  try { assert.equal(await pool.ordersRoot(ops), want); assert.equal(await pool.ordersRoot(ops.slice(0, 10)), ordersRootRef(ops.slice(0, 10))); assert.equal(pool.stats().parallel, 1); }
  finally { await pool.close(); }
});
