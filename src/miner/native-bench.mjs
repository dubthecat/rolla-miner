// engine/l3/miner/native-bench.mjs — what the in-process native core buys (docs/L3-NATIVE-BOOK.md §12): one sequencer
// process and one miner's replay, the JavaScript path against L3_NATIVE_SEQ / L3_NATIVE_REPLAY, interleaved round by
// round in ONE process, min and median reported (the bench box is shared: a minimum over interleaved rounds is the
// number that means something there, the median says how noisy it was).
//
//   node engine/l3/miner/native-bench.mjs [--ops 20000] [--rounds 7] [--batch 500] [--epoch 20]
//
// Sections
//   1. one sequencer process: submit() of every op + every seal + the log's encoding, real createSequencer and state
//      machine, a stub log (no disk, no broker) — the "ceiling" of hot-bench.mjs, both paths
//   2. µs per op, split: apply (the state machine + book), ordersRoot (leaves + tree; the native one split again into
//      the preimage packing in JS and the keccak + tree in C++), fillsRoot (per op), batchRoot, the seal signature and
//      the batch encoding (per op at the batch size)
//   3. one miner's replay of sealed batches: apply + ordersRoot + fillsRoot + batchRoot (+ the vote signature) — what
//      L3_NATIVE_REPLAY changes. Signature verification is NOT in it (another lane, and the same on both paths).
//   4. the book alone, on two shapes: the shallow mixed flow above and a deep book with sweeps
import crypto from 'node:crypto';
import { createSequencer } from './sequencer.js';
import { createShardState } from './miner.js';
import { accountFromKey, signDigest } from './sign.js';
import { ordersRootOf, fillsRootOf, batchRootOf, voteDigestOf, ZERO32 } from './merkle.js';
import { writeOrder } from './merkle-fast.js';
import { encodeRecord } from './log.js';
import { loadCore, CORE, coreRoots, createCoreBook, nativeOrdersRootPacked, nativeFillsRootPacked } from './native-core.js';
import { createBook } from '../matcher.js';
import { orderHash } from './verify.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order } from '../desk.js';

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const NOPS = Number(arg('--ops', 20000)), ROUNDS = Number(arg('--rounds', 7)), BATCH = Number(arg('--batch', 500)), EPOCH = Number(arg('--epoch', 20));
const A = loadCore();
if (!A) { console.error(`the native core is not available: ${CORE.why}`); process.exit(2); }
const R = coreRoots({ check: false });
const E = 10n ** 18n, domain = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20));
const account = accountFromKey('0x' + crypto.createHash('sha256').update('native-bench').digest('hex'));

function makeOps(n) {
  const out = []; let s = 4242; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const live = [];
  for (let i = 0; i < n; i++) {
    if (live.length > 50 && rnd() < 0.1) { out.push({ t: 'cancel', hash: live.splice(Math.floor(rnd() * live.length), 1)[0], market: 1, outcome: 0 }); continue; }
    const buy = rnd() < 0.5, cross = rnd() < 0.33, off = Math.floor(rnd() * 60), t = buy ? (cross ? 5000 + off : 4999 - off) : (cross ? 5000 - off : 5001 + off);
    const order = l3OrderFor({ user: '0x' + (1 + (i % 9)).toString(16).padStart(40, '0'), marketId: 1, outcome: 0, token: '0x' + 'c0'.repeat(20), buy, price: BigInt(t) * 10n ** 14n, size: BigInt(1 + Math.floor(rnd() * 40)) * E, ioc: rnd() < 0.08 });
    order.nonce = BigInt(1700000000000 + i); order.salt = BigInt(i) + 1n;
    const ser = serializeL3Order(order), hash = orderHash(domain, ser);
    out.push({ t: 'add', hash, market: 1, outcome: 0, order: ser, sig: '0x' + crypto.createHash('sha512').update(hash).digest('hex') + '1b', signer: ser.user.toLowerCase(), at: 1700000000000 + i });
    if (!order.ioc) live.push(hash);
  }
  return out;
}
const OPS = makeOps(NOPS);
const now = () => Number(process.hrtime.bigint()) / 1e3;      // µs
const stat = (xs) => { const s = [...xs].sort((a, b) => a - b); return { min: s[0], med: s[s.length >> 1] }; };
const fmt = (x) => (x >= 100 ? x.toFixed(0) : x >= 10 ? x.toFixed(1) : x.toFixed(2));
async function rounds(variants, units, n = ROUNDS) {
  const t = Object.fromEntries(Object.keys(variants).map((k) => [k, []]));
  for (let r = 0; r < n + 2; r++) for (const [k, f] of Object.entries(variants)) { const t0 = now(); const got = await f(); const d = (typeof got === 'number' ? got : now() - t0) / units; if (r >= 2) t[k].push(d); }
  return Object.fromEntries(Object.entries(t).map(([k, xs]) => [k, stat(xs)]));
}
const table = (title, unit, rows) => {
  console.log(`\n## ${title}`);
  const first = Object.values(rows)[0];
  for (const [k, v] of Object.entries(rows)) console.log(`  ${k.padEnd(44)} ${fmt(v.min).padStart(9)} ${unit} min ${fmt(v.med).padStart(9)} median${v === first ? '' : `   ${(first.min / v.min).toFixed(2)}x / ${(first.med / v.med).toFixed(2)}x`}`);
};
let sink = 0;

// ---- 1. one sequencer process ------------------------------------------------------------------------------------
async function sequence(native) {
  let n = 0; const log = { kind: 'bench', append: async (_t, v, o) => { sink ^= (o && o.encoded ? o.encoded : encodeRecord(v)).length; return n++; }, appendMany: async (_t, vs, o) => { const f = n; vs.forEach((v, i) => { sink ^= (o && o.encoded ? o.encoded[i] : encodeRecord(v)).length; }); n += vs.length; return f; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] };
  const seq = createSequencer({ shard: '1', log, account, batchMs: 1e6, batchMax: BATCH, epochBatches: EPOCH, logger: () => {}, native: !!native, nativeBook: native === true });
  await seq.resume();
  const t0 = now();
  for (const op of OPS) seq.submit(op);
  await seq.flush();
  const wall = now() - t0, st = seq.status();
  await seq.stop();
  if (st.failed) throw new Error('a seal failed');
  return wall;
}
{
  const res = await rounds({ 'JS sequencer (matcher.js + merkle-fast)': () => sequence(false), 'native sequencer (L3_NATIVE_SEQ)': () => sequence(true), 'native roots, matcher.js (L3_NATIVE_BOOK=0)': () => sequence('roots') }, OPS.length, Math.min(ROUNDS, 7));
  console.log(`\n## 1. one sequencer process: ${OPS.length} ops, batches of ${BATCH}, an epoch commitment every ${EPOCH} batches (stub log; submit + seal + encode)`);
  const base = Object.values(res)[0];
  for (const [k, x] of Object.entries(res)) console.log(`  ${k.padEnd(44)} ${Math.round(1e6 / x.min).toLocaleString().padStart(9)} ops/s best ${Math.round(1e6 / x.med).toLocaleString().padStart(9)} median   (${fmt(x.min)} / ${fmt(x.med)} µs/op${x === base ? '' : `, ${(base.min / x.min).toFixed(2)}x / ${(base.med / x.med).toFixed(2)}x`})`);
}

// ---- 2. the split ------------------------------------------------------------------------------------------------
{
  const batches = []; for (let i = 0; i < OPS.length; i += BATCH) batches.push(OPS.slice(i, i + BATCH));
  const fillsOf = (native) => { const st = createShardState({ env: {}, native }), out = []; for (const b of batches) { const f = []; for (const op of b) f.push(...st.apply(op).fills); out.push(f); } st.close(); return out; };
  const fb = fillsOf(false), nFills = fb.reduce((a, f) => a + f.length, 0);
  const hdr = (i, o, f) => ({ shard: '1', epoch: Math.floor(i / EPOCH), index: i, seqFrom: i * BATCH + 1, seqTo: (i + 1) * BATCH, prevRoot: ZERO32, ordersRoot: o, fillsRoot: f, bookHash: ZERO32 });
  const roots = batches.map((b, i) => hdr(i, ordersRootOf(b), fillsRootOf(fb[i])));
  const apply = (native) => () => { const st = createShardState({ env: {}, native }); for (const op of OPS) sink ^= st.apply(op).fills.length; st.close(); };
  const ap = await rounds({ 'apply: JS state (matcher.js)': apply(false), 'apply: native state (C++ book)': apply(true) }, OPS.length);
  table(`2a. apply, ${OPS.length} ops (the shard state machine and its book)`, 'µs/op', ap);
  // the native ordersRoot split: the preimage packing (merkle-fast.js's writer, in JS) and the keccak + tree (C++)
  const PACK = new ArrayBuffer(BATCH * (289 + 66) + 64), P8 = new Uint8Array(PACK), PDV = new DataView(PACK);
  const pack = () => { for (const b of batches) { const sigs = b.length * 289; for (let i = 0; i < b.length; i++) P8[sigs + b.length * 65 + i] = writeOrder(P8, PDV, i * 289, sigs + i * 65, b[i]); } };
  const or = await rounds({
    'ordersRoot: merkle-fast (WASM keccak)': () => { for (const b of batches) sink ^= ordersRootOf(b).length; },
    'ordersRoot: native (hex text → C++)': () => { for (const b of batches) sink ^= R.orders(b).length; },
    'ordersRoot: native, preimages packed in JS': () => { for (const b of batches) sink ^= nativeOrdersRootPacked(A, b).length; },
    '  …of which the JS packing alone': pack,
  }, OPS.length);
  table(`2b. ordersRoot, ${OPS.length} ops in batches of ${BATCH} (leaves + tree)`, 'µs/op', or);
  const fr = await rounds({ 'fillsRoot: merkle-fast': () => { for (const f of fb) sink ^= fillsRootOf(f).length; }, 'fillsRoot: native (hex text → C++)': () => { for (const f of fb) sink ^= R.fills(f).length; }, 'fillsRoot: native, packed in JS': () => { for (const f of fb) sink ^= nativeFillsRootPacked(A, f).length; } }, OPS.length);
  table(`2c. fillsRoot (${nFills} fills), per OP`, 'µs/op', fr);
  const br = await rounds({ 'batchRoot: merkle.js': () => { for (const h of roots) sink ^= batchRootOf(h).length; }, 'batchRoot: native': () => { for (const h of roots) sink ^= R.batch(h).length; } }, roots.length);
  table(`2d. batchRoot, per batch (${roots.length} batches)`, 'µs/batch', br);
  const sg = await rounds({ 'seal signature (sign.js, libsecp256k1)': async () => { for (const h of roots) sink ^= (await signDigest(account, batchRootOf(h))).length; } }, roots.length);
  table('2e. the seal signature, per batch', 'µs/batch', sg);
  const en = await rounds({ 'encode (log.js encodeRecord)': () => { for (let i = 0; i < batches.length; i++) sink ^= encodeRecord({ ...roots[i], ops: batches[i], sig: '0x' + '11'.repeat(65) }).length; } }, OPS.length);
  table(`2f. the batch's encoding, per op (${BATCH}-op batches)`, 'µs/op', en);
}

// ---- 3. one miner's replay ---------------------------------------------------------------------------------------
{
  const sealed = [];
  { let n = 0; const log = { kind: 'bench', append: async (_t, v) => { sealed.push(v); return n++; }, appendMany: async (_t, vs) => { const f = n; sealed.push(...vs); n += vs.length; return f; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] };
    const seq = createSequencer({ shard: '1', log, account, batchMs: 1e6, batchMax: BATCH, epochBatches: EPOCH, logger: () => {}, native: false });
    await seq.resume(); for (const op of OPS) seq.submit(op); await seq.flush(); await seq.stop(); }
  const minerAcct = accountFromKey('0x' + crypto.createHash('sha256').update('native-bench-miner').digest('hex'));
  const replay = (native, withSig, book = native) => async () => {
    const st = createShardState({ env: {}, native: book });
    const orders = native ? R.orders : ordersRootOf, fills = native ? R.fills : fillsRootOf, batch = native ? R.batch : batchRootOf;
    for (const b of sealed) {
      const f = []; for (const op of b.ops) f.push(...st.apply(op).fills);
      const bookHash = b.bookHash !== ZERO32 ? st.bookHash() : ZERO32;
      const mine = { shard: '1', epoch: b.epoch, index: b.index, seqFrom: b.seqFrom, seqTo: b.seqTo, prevRoot: b.prevRoot, ordersRoot: orders(b.ops), fillsRoot: fills(f), bookHash };
      const root = batch(mine);
      if (root !== b.batchRoot) throw new Error(`replay ${native ? 'native' : 'js'}: batch ${b.index} does not reproduce`);
      if (withSig) sink ^= (await signDigest(minerAcct, voteDigestOf({ shard: '1', epoch: b.epoch, index: b.index, batchRoot: root, claimed: b.batchRoot, fillsRoot: mine.fillsRoot, bookHash, ok: true }))).length;
    }
    st.close();
  };
  const res = await rounds({ 'JS miner replay': replay(false, true), 'native miner replay (L3_NATIVE_REPLAY)': replay(true, true), 'native roots, matcher.js (L3_NATIVE_BOOK=0)': replay(true, true, false) }, OPS.length);
  console.log(`\n## 3. one miner's replay of ${sealed.length} sealed batches: apply + ordersRoot + fillsRoot + batchRoot + the vote signature (no signature verification)`);
  const base = Object.values(res)[0];
  for (const [k, x] of Object.entries(res)) console.log(`  ${k.padEnd(44)} ${Math.round(1e6 / x.min).toLocaleString().padStart(9)} ops/s best ${Math.round(1e6 / x.med).toLocaleString().padStart(9)} median   (${fmt(x.min)} / ${fmt(x.med)} µs/op${x === base ? '' : `, ${(base.min / x.min).toFixed(2)}x / ${(base.med / x.med).toFixed(2)}x`})`);
}

// ---- 4. the book alone ------------------------------------------------------------------------------------------
{
  const shallow = OPS.filter((o) => o.t === 'add').map((o) => ({ hash: o.hash, user: o.order.user, buy: o.order.buy, price: BigInt(o.order.price), size: BigInt(o.order.size), ioc: o.order.ioc }));
  const run = (mk, list) => () => { const b = mk(); for (const o of list) sink ^= b.add(o).fills.length; b.close?.(); };
  table(`4a. the book alone: ${shallow.length} adds of the flow above`, 'µs/op', await rounds({ 'matcher.js': run(createBook, shallow), 'native core book': run(createCoreBook, shallow) }, shallow.length));
  // a deep book: 20,000 makers over 2,000 levels, then takers sweeping 40 at a time
  const deep = []; for (let i = 0; i < 20000; i++) deep.push({ hash: `m${i}`, user: `u${i % 7}`, buy: false, price: BigInt(5001 + (i % 2000)) * 10n ** 14n, size: E });
  for (let i = 0; i < 500; i++) deep.push({ hash: `t${i}`, user: 'taker', buy: true, price: BigInt(5001 + 40 * i + 39) * 10n ** 14n, size: 400n * E });
  table(`4b. the book alone: 20,000 resting makers on 2,000 levels, then 500 takers sweeping (${deep.length} adds)`, 'µs/op', await rounds({ 'matcher.js': run(createBook, deep), 'native core book': run(createCoreBook, deep) }, deep.length));
}
console.log(`\nsink ${sink} · node ${process.version} · ${ROUNDS} rounds · addon ${CORE.path}`);
