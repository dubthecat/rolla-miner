// node --test engine/l3/miner/native-core.test.mjs — the in-process native core (native-core.js + native/book/rollbook.node):
// matcher.js's rules on the C++ book, the genesis `rem` carry, restore, the exact move to matcher.js for what the grid
// cannot hold, the batch roots against merkle.js's reference (including every shape the addon must decline), and the
// fallback when the addon is absent. The 100k-op differential is native-diff.test.mjs.
//
// Without a built addon (make -C native/book addon) the native cases SKIP, saying so; the fallback case always runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { createBook } from '../matcher.js';
import { loadCore, CORE, createCoreBook, coreBookFactory, coreRoots, coreStats, nativeOrdersRoot, nativeFillsRoot, nativeRestingRoot, nativeBatchRoot, nativeOrdersRootPacked, nativeFillsRootPacked, addonCandidates } from './native-core.js';
import { ordersRootRef, fillsRootRef, ordersRootOf, fillsRootOf, batchRootOf, bookHashRef, merkleRoot, restingLeaf, keccak } from './merkle.js';
import { createShardState } from './miner.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const A = loadCore();
const skip = A ? false : `the addon is not built (${CORE.why})`;
const E = 10n ** 18n;
const px = (c) => BigInt(Math.round(c * 100)) * E / 100n, sz = (n) => BigInt(n) * E;
let n = 0; const o = (user, buy, price, size, extra = {}) => ({ hash: `h${++n}`, user, buy, price: px(price), size: sz(size), ...extra });
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v));
/// the same call on both books, results compared as JSON (bigints included, key order included)
const both = (a, b, f) => { const x = f(a), y = f(b); assert.equal(J(y), J(x)); return x; };
/// one order object, added to both books (an order built per call would carry a fresh hash each time)
const addBoth = (a, b, x) => both(a, b, (bk) => bk.add(x));

test('the addon loads from beside this tree and says where', { skip }, () => {
  assert.ok(CORE.ok); assert.equal(A.version, 2);
  assert.ok(addonCandidates().includes(CORE.path), CORE.path);
});

test('matcher.js\'s rules on the C++ book: maker price, FIFO, post-only, IOC, self-trades, cancel, duplicate, preview', { skip }, () => {
  const js = createBook(), nb = createCoreBook();
  for (const x of [o('ann', false, 0.60, 10), o('bob', false, 0.55, 5), o('cat', false, 0.55, 5)]) both(js, nb, (b) => b.add(x));
  const r = addBoth(js, nb, o('dan', true, 0.60, 12));
  assert.deepEqual(r.fills.map((f) => [f.maker, f.price, f.size]), [['bob', px(0.55), sz(5)], ['cat', px(0.55), sz(5)], ['ann', px(0.60), sz(2)]]);
  both(js, nb, (b) => b.best()); both(js, nb, (b) => b.depth()); both(js, nb, (b) => b.depth(1)); both(js, nb, (b) => b.depth(-1)); both(js, nb, (b) => b.depth(2.5));
  const po = o('eve', true, 0.70, 1, { postOnly: true });
  assert.equal(both(js, nb, (b) => b.add(po)).reason, 'would cross');
  const ioc = o('fay', true, 0.61, 50, { ioc: true });
  assert.equal(both(js, nb, (b) => b.add(ioc)).rested, false);
  const self = o('ann', false, 0.40, 3);
  addBoth(js, nb, self); addBoth(js, nb, o('ann', true, 0.40, 1));   // a self-trade fills
  const rest = o('gus', true, 0.30, 4, { ts: 777 });
  both(js, nb, (b) => b.add(rest)); assert.equal(both(js, nb, (b) => b.add(rest)).reason, 'duplicate');
  both(js, nb, (b) => b.get(rest.hash)); both(js, nb, (b) => b.orders()); both(js, nb, (b) => b.orders('gus')); both(js, nb, (b) => b.orders('nobody'));
  for (const [buy, p, s] of [[true, 0.62, 3], [true, 0.6, 100], [false, 0.25, 9], [false, 0.30, 1], [true, 0.00001, 1], [false, -1, 1], [true, 5, 1], [true, 0.6, 0], [true, 0.6, -2]])
    both(js, nb, (b) => b.preview(buy, typeof p === 'number' && p > 0 && p < 2 ? px(p) : BigInt(Math.round(p * 1e18)), sz(s)));
  both(js, nb, (b) => b.preview(true, px(0.6) + 12345n, sz(2)));   // an off-grid LIMIT is fine: it is not an order
  assert.equal(both(js, nb, (b) => b.cancel(rest.hash)).ts, 777);
  assert.equal(both(js, nb, (b) => b.cancel(rest.hash)), null);
  addBoth(js, nb, o('hal', true, 0, 1)); addBoth(js, nb, o('hal', true, 0.5, 0)); addBoth(js, nb, { ...o('hal', true, 0.5, 1), price: -5n });   // bad orders
  assert.equal(nb.seq, js.seq); assert.equal(nb.size, js.size); assert.equal(nb.migrated, false);
});

test('rem — the genesis carry: matches, rests and is refused with what is left, the signed size kept', { skip }, () => {
  const js = createBook(), nb = createCoreBook();
  addBoth(js, nb, o('ann', false, 0.50, 10));
  const carried = o('bob', true, 0.45, 20, { remaining: sz(7) });
  const r = both(js, nb, (b) => b.add(carried)); assert.equal(r.rested, true); assert.equal(r.remaining, sz(7));
  assert.equal(both(js, nb, (b) => b.get(carried.hash)).size, sz(20));
  addBoth(js, nb, o('cat', true, 0.55, 30, { remaining: sz(4) }));                       // crosses with 4 of 30
  addBoth(js, nb, o('dan', false, 0.40, 9, { remaining: sz(9), postOnly: true }));     // would cross, rem reported
  addBoth(js, nb, o('eve', false, 0.45, 9, { remaining: sz(9) }));                      // rem == size
  assert.equal(nb.migrated, false);
  both(js, nb, (b) => b.orders()); assert.equal(nb.seq, js.seq);
  // a rem the shard state would refuse is still matcher.js's answer here: the book moves first, then applies it
  addBoth(js, nb, o('fay', true, 0.30, 5, { remaining: 0n }));
  assert.equal(nb.migrated, true);
  both(js, nb, (b) => b.orders()); both(js, nb, (b) => b.depth());
});

test('what the grid cannot hold moves the book to matcher.js exactly once, before the op, and nothing differs', { skip }, () => {
  for (const odd of [
    { why: 'off grid', mk: () => ({ ...o('x', true, 0.51, 3), price: px(0.51) + 1n }) },
    { why: 'above 1.0', mk: () => ({ ...o('x', false, 0.51, 3), price: 2n * E }) },
    { why: 'size >= 2^96', mk: () => ({ ...o('x', true, 0.51, 3), size: 1n << 100n }) },
    { why: 'not a bigint', mk: () => ({ ...o('x', true, 0.51, 3), price: 510000000000000000 }) },
  ]) {
    const js = createBook(), nb = createCoreBook({ key: odd.why });
    const before = coreStats.migrations;
    for (let i = 0; i < 40; i++) addBoth(js, nb, o(`u${i % 3}`, i % 2 === 0, 0.40 + (i % 9) / 100, 1 + (i % 5)));
    both(js, nb, (b) => b.cancel(`h${n - 3}`));
    const x = odd.mk();
    let jr, nr; try { jr = J(js.add(x)); } catch (e) { jr = `throws ${e.message}`; }
    try { nr = J(nb.add(x)); } catch (e) { nr = `throws ${e.message}`; }
    assert.equal(nr, jr, odd.why);
    assert.equal(nb.migrated, true, odd.why); assert.equal(coreStats.migrations, before + 1);
    for (let i = 0; i < 20; i++) addBoth(js, nb, o(`u${i % 3}`, i % 2 === 1, 0.45 + (i % 7) / 100, 2));
    both(js, nb, (b) => b.orders()); both(js, nb, (b) => b.depth()); assert.equal(nb.seq, js.seq);
  }
});

test('restore: matcher.js\'s validation and errors, every sequence number and the counter put back', { skip }, () => {
  const src = createBook();
  for (let i = 0; i < 300; i++) src.add(o(`u${i % 4}`, i % 2 === 0, (i % 2 === 0 ? 0.30 : 0.70) + (i % 13) / 100, 1 + (i % 7), { ts: 1000 + i }));
  for (let i = 0; i < 30; i++) src.cancel(src.orders()[i * 3].hash);
  const snap = src.orders(), counter = src.seq;
  const js = createBook(), nb = createCoreBook();
  assert.equal(nb.restore(snap, { seq: counter }), js.restore(snap, { seq: counter }));
  assert.equal(nb.seq, counter); assert.equal(nb.migrated, false);
  both(js, nb, (b) => b.orders()); both(js, nb, (b) => b.depth(50));
  for (let i = 0; i < 100; i++) addBoth(js, nb, o(`w${i % 3}`, i % 2 === 1, 0.35 + (i % 31) / 100, 1 + (i % 9)));
  assert.equal(nb.seq, js.seq);
  // the same refusals, word for word
  for (const [rows, opts] of [[snap, { seq: 1 }], [[{ ...snap[0] }, { ...snap[0] }], {}], [[{ ...snap[0], seq: 0 }], {}], [[{ ...snap[0], remaining: '0' }], {}]]) {
    let a, b; try { createBook().restore(rows, opts); a = 'ok'; } catch (e) { a = e.message; }
    try { createCoreBook().restore(rows, opts); b = 'ok'; } catch (e) { b = e.message; }
    assert.equal(b, a);
  }
  assert.throws(() => nb.restore(snap), /already holds orders/);
  // an off-grid snapshot is restored straight into matcher.js
  const odd = createCoreBook(), ref = createBook();
  const rows = [{ ...snap[0], price: String(BigInt(snap[0].price) + 7n) }, ...snap.slice(1, 5)];
  both(ref, odd, (b) => b.restore(rows, { seq: counter })); assert.equal(odd.migrated, true);
  both(ref, odd, (b) => b.orders());
});

test('restore with no counter into a book that has already spent sequence numbers keeps its counter, as matcher.js does — on the grid and when the restore moves it to matcher.js', { skip }, () => {
  for (const offGrid of [false, true]) {
    const js = createBook(), nb = createCoreBook();
    for (let i = 0; i < 5; i++) { const x = o('u', true, 0.50, 1); addBoth(js, nb, x); both(js, nb, (b) => b.cancel(x.hash)); }   // counter 10, nothing resting
    assert.equal(nb.seq, 10); assert.equal(nb.size, 0);
    const rows = [{ hash: `r${offGrid}`, user: 'v', buy: true, price: String(px(0.40) + (offGrid ? 7n : 0n)), size: String(sz(3)), remaining: String(sz(3)), seq: 2 }];   // an older checkpoint: no counter
    both(js, nb, (b) => b.restore(rows));
    assert.equal(nb.migrated, offGrid);
    assert.equal(nb.seq, js.seq); assert.equal(nb.seq, 10, 'the counter of a used book is not handed back');
    const r = addBoth(js, nb, o('w', false, 0.60, 1));
    assert.equal(r.seq, 11, 'no sequence number is spent twice');
    both(js, nb, (b) => b.orders());
  }
});

test('a sweep wider than the io buffer grows it and loses nothing', { skip }, () => {
  const js = createBook(), nb = createCoreBook();
  for (let i = 0; i < 4000; i++) addBoth(js, nb, o(`m${i % 5}`, false, 0.50 + (i % 3) / 100, 1));
  const big = addBoth(js, nb, o('taker', true, 0.60, 5000));
  assert.equal(big.fills.length, 4000);
  both(js, nb, (b) => b.orders()); assert.equal(nb.size, 1);   // the taker rests with 1,000 of 5,000
  for (let i = 0; i < 3000; i++) addBoth(js, nb, o(`m${i % 5}`, true, 0.20 + (i % 50) / 100, 1));
  both(js, nb, (b) => b.orders()); both(js, nb, (b) => b.depth(1e6));
});

// ------------------------------------------------------------------------------------------------ the roots
const HEX = (n, seed) => '0x' + Array.from({ length: n }, (_, i) => ((seed * 131 + i * 17) & 255).toString(16).padStart(2, '0')).join('');
function rndOps(count, seed) {
  let s = seed >>> 0; const r = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const out = [];
  for (let i = 0; i < count; i++) {
    const add = r() < 0.8;
    if (add) out.push({ t: 'add', hash: HEX(32, i + seed), market: 1, outcome: 0, order: { user: HEX(20, i % 7), marketId: '1', outcome: '0', token: HEX(20, 9), deadline: '9999999999', nonce: String(i), salt: '1', buy: r() < 0.5, price: String(BigInt(Math.floor(r() * 9999) + 1) * 10n ** 14n), size: r() < 0.2 ? BigInt(Math.floor(r() * 1e9)) * E : String(BigInt(1 + Math.floor(r() * 100)) * E), postOnly: r() < 0.1, ioc: r() < 0.1 }, sig: r() < 0.9 ? HEX(65, i) : undefined, signer: r() < 0.9 ? HEX(20, i % 5) : undefined, at: 1 });
    else out.push({ t: 'cancel', hash: HEX(32, i + seed), market: 1, outcome: 0, ...(r() < 0.5 ? { user: HEX(20, i % 3) } : {}), ...(r() < 0.3 ? { sig: HEX(65, i + 1) } : {}) });
  }
  return out;
}
test('ordersRoot, fillsRoot, the resting root and batchRoot: merkle.js\'s reference word for word', { skip }, () => {
  // every count around the four-wide groups and the tree's odd levels, both hashing paths (AVX2 four at a time where the
  // CPU has it, and one at a time), the text pack and the packed preimages
  for (const wide of [true, false]) {
    A.setWide(wide);
    for (const [count, seed] of [[0, 1], [1, 2], [2, 3], [3, 4], [4, 13], [5, 14], [7, 5], [8, 15], [9, 16], [64, 6], [255, 7], [500, 8], [1001, 9]]) {
      const ops = rndOps(count, seed), want = ordersRootRef(ops);
      assert.equal(nativeOrdersRoot(A, ops), want, `ordersRoot ${count} (wide ${wide})`);
      assert.equal(nativeOrdersRootPacked(A, ops), want, `packed ordersRoot ${count} (wide ${wide})`);
    }
  }
  A.setWide(true);
  // upper-case hex is the same bytes, a signature in capitals too
  const up = rndOps(20, 11).map((op) => ({ ...op, hash: '0X' + op.hash.slice(2).toUpperCase() }));
  assert.equal(nativeOrdersRoot(A, up), ordersRootRef(up));
  // real fills from a real book
  const st = createShardState({ env: {} }), fills = [];
  for (const op of rndOps(3000, 12)) { if (op.t === 'add') { const r = st.apply(op); fills.push(...r.fills); } }
  for (const wide of [true, false]) {
    A.setWide(wide);
    for (const k of [0, 1, 2, 3, 4, 5, 9, 250, fills.length]) {
      const want = fillsRootRef(fills.slice(0, k));
      assert.equal(nativeFillsRoot(A, fills.slice(0, k)), want, `fillsRoot ${k} (wide ${wide})`);
      assert.equal(nativeFillsRootPacked(A, fills.slice(0, k)), want, `packed fillsRoot ${k} (wide ${wide})`);
    }
  }
  A.setWide(true);
  const rows = st.resting();
  assert.equal(merkleRoot([]), nativeRestingRoot(A, []));
  const canon = [...rows].sort((a, b) => (a.buy === b.buy ? (a.price === b.price ? (Number(a.seq) - Number(b.seq) || (a.hash < b.hash ? -1 : 1)) : (a.price < b.price ? -1 : 1)) : (a.buy ? 1 : -1)));
  assert.equal(nativeRestingRoot(A, canon), bookHashRef(rows));
  assert.equal(nativeRestingRoot(A, canon.slice(0, 3)), merkleRoot(canon.slice(0, 3).map(restingLeaf)));
  st.close();
  const b = { shard: '19102.g2', epoch: 3, index: 77, seqFrom: 100, seqTo: 160, prevRoot: HEX(32, 1), ordersRoot: HEX(32, 2), fillsRoot: HEX(32, 3), bookHash: HEX(32, 4) };
  assert.equal(nativeBatchRoot(A, b), batchRootOf(b));
  assert.equal(nativeBatchRoot(A, { ...b, prevRoot: null, bookHash: undefined }), batchRootOf({ ...b, prevRoot: null, bookHash: undefined }));
  assert.equal(nativeBatchRoot(A, { ...b, epoch: 2 ** 53 - 1 }), batchRootOf({ ...b, epoch: 2 ** 53 - 1 }));
});

test('every shape the fast path declines, the native path declines too — and merkle.js decides, error included', { skip }, () => {
  const good = rndOps(3, 21)[0];
  const odd = [
    { ...good, hash: good.hash.slice(0, 60) },                                  // a short hash
    { ...good, hash: good.hash.slice(0, 64) + 'zz' },                           // not hex
    { ...good, sig: good.sig.slice(0, 120) },                                   // a 60-byte signature
    { ...good, order: { ...good.order, price: '1.5' } },                        // not an integer
    { ...good, order: { ...good.order, price: '0x10' } },                       // hex: fast takes it via BigInt, so must native
    { ...good, order: { ...good.order, size: -1n } },
    { ...good, order: { ...good.order, user: 'İ' + good.order.user.slice(1) } },
    null, 7, 'op',
  ];
  for (const bad of odd) {
    const ops = [good, bad];
    const nat = (() => { try { return nativeOrdersRoot(A, ops); } catch (e) { return `throws ${e.message}`; } })();
    const fast = (() => { try { return ordersRootOf(ops); } catch (e) { return `throws ${e.message}`; } })();
    const ref = (() => { try { return ordersRootRef(ops); } catch (e) { return `throws ${e.message}`; } })();
    assert.equal(fast, ref, 'merkle.js agrees with itself');
    assert.ok(nat === null || nat === ref, `native ${nat} vs ${ref} for ${J(bad)}`);
    const R = coreRoots({ check: false });
    const viaCore = (() => { try { return R.orders(ops); } catch (e) { return `throws ${e.message}`; } })();
    assert.equal(viaCore, ref);
  }
  assert.equal(nativeOrdersRoot(A, 'not an array'), null);
  assert.equal(nativeFillsRoot(A, [{ seq: 1 }]), null);
  assert.equal(nativeBatchRoot(A, { shard: '1', epoch: -1, index: 0, seqFrom: 1, seqTo: 1, ordersRoot: HEX(32, 1), fillsRoot: HEX(32, 1) }), null);
  assert.equal(nativeBatchRoot(A, { shard: '1', epoch: '1', index: 0, seqFrom: 1, seqTo: 1, ordersRoot: HEX(32, 1), fillsRoot: HEX(32, 1) }), null);
});

test('keccak.hpp in the addon: the published vectors and merkle.js', { skip }, () => {
  // hashAt reads the pack buffer, so put the bytes there through the roots' own path: a one-leaf resting tree is
  // keccak(0x02 ‖ 1 ‖ keccak(0x00 ‖ leaf)) — and merkleRoot([]) pins the apex of the empty tree
  assert.equal(nativeRestingRoot(A, []), merkleRoot([]));
  assert.equal(keccak(new Uint8Array(0)), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  const R = coreRoots({ check: true });
  const ops = rndOps(300, 31);
  assert.equal(R.orders(ops), ordersRootRef(ops));
  assert.equal(R.stats().mismatches, 0);
});

test('createShardState({ native: true }): the same results as the JS state, rem and cancels included', { skip }, () => {
  const a = createShardState({ env: {} }), b = createShardState({ env: {}, native: true });
  const ops = rndOps(4000, 41).map((op, i) => (op.t === 'add' && i % 50 === 0 ? { ...op, rem: String(BigInt(op.order.size) / 2n || 1n) } : op));
  for (const op of ops) {
    let x, y; try { x = J(a.apply(op)); } catch (e) { x = `throws ${e.message}`; } try { y = J(b.apply(op)); } catch (e) { y = `throws ${e.message}`; }
    assert.equal(y, x);
  }
  assert.equal(b.bookHash(), a.bookHash());
  assert.equal(J(b.resting()), J(a.resting()));
  assert.ok(b.stat().native.core >= 1);
  a.close(); b.close();
});

test('coreBookFactory / coreRoots answer null and the JS path runs when the addon is not there (L3_NATIVE_ADDON=none)', () => {
  const code = `
    const m = await import(${JSON.stringify(path.join(HERE, 'native-core.js'))});
    const { createShardState } = await import(${JSON.stringify(path.join(HERE, 'miner.js'))});
    const said = []; const logger = (x) => said.push(x);
    const f = m.coreBookFactory({ env: { L3_NATIVE_ADDON: 'none' }, logger, what: 'test' });
    const r = m.coreRoots({ env: { L3_NATIVE_ADDON: 'none' }, logger, what: 'test' });
    const st = createShardState({ env: { L3_NATIVE_ADDON: 'none' }, native: true, logger });
    console.log(JSON.stringify({ f: f === null, r: r === null, said: said.length, why: m.CORE.why, ok: m.CORE.ok }));`;
  const out = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', env: { ...process.env, L3_NATIVE_ADDON: 'none' } });
  assert.equal(out.status, 0, out.stderr);
  const j = JSON.parse(out.stdout.trim().split('\n').pop());
  assert.deepEqual(j, { f: true, r: true, said: 1, why: 'L3_NATIVE_ADDON=none', ok: false });   // ONE log line for the process
});

test('L3_NATIVE_ADDON names THE binary: one that does not load (corrupt, absent) is never replaced by the one in the tree — one log line names it, and the JS path runs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'l3addon-'));
  try {
    const bad = path.join(dir, 'corrupt.node'); fs.writeFileSync(bad, Buffer.alloc(5000, 0x5a));
    for (const named of [bad, path.join(dir, 'absent.node')]) {
      const code = `
        const m = await import(${JSON.stringify(path.join(HERE, 'native-core.js'))});
        const said = []; const logger = (x) => said.push(x);
        const f = m.coreBookFactory({ env: process.env, logger, what: 'test' });
        const r = m.coreRoots({ env: process.env, logger, what: 'test' });
        console.log(JSON.stringify({ f: f === null, r: r === null, said, ok: m.CORE.ok, path: m.CORE.path }));`;
      const out = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', env: { ...process.env, L3_NATIVE_ADDON: named } });
      assert.equal(out.status, 0, out.stderr);
      const j = JSON.parse(out.stdout.trim().split('\n').pop());
      assert.equal(j.ok, false, `fell through to ${j.path}`); assert.equal(j.f, true); assert.equal(j.r, true);
      assert.equal(j.said.length, 1, 'one log line for the process'); assert.ok(j.said[0].includes(named), j.said[0]); assert.match(j.said[0], /L3_NATIVE_ADDON/);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('coreBookFactory honours L3_TICK_SIZE / L3_TICK_LIMIT', { skip }, () => {
  const f = coreBookFactory({ env: { L3_TICK_SIZE: String(10n ** 16n), L3_TICK_LIMIT: '100' } });
  const b = f('1:0');
  b.add({ hash: 'a', user: 'u', buy: true, price: 50n * 10n ** 16n, size: E });
  assert.equal(b.migrated, false);
  b.add({ hash: 'b', user: 'u', buy: true, price: 5n * 10n ** 15n, size: E });   // 0.005 is off a 0.01 grid
  assert.equal(b.migrated, true);
});
