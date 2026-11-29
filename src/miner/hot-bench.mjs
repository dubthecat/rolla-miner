// engine/l3/miner/hot-bench.mjs — what the L3 hot paths cost, measured the way the numbers in this directory's
// comments were: every variant in one process, interleaved round by round, min and median reported.
//
//   node engine/l3/miner/hot-bench.mjs                       this tree: reference against fast, viem against native
//   node engine/l3/miner/hot-bench.mjs --base <rollmarkets>  …and an older checkout of the app as "before": its own
//                                                            sequencer, miner functions and signer, same ops
//   --rounds N (5)   --ops N (20000)
//
// Sections: ordersRoot µs/op · fillsRoot µs/fill · verify µs/order in one thread · the sequencer's seal at 2 and 500
// ops a batch · a miner's CPU for one batch at 2 and 500 ops · one sequencer process's ceiling in ops/s.
//
// Honest about what each number is:
//   · seal = seal()'s own clock (roots, batchRoot, signature, encoding) PLUS the log's encoding of the batch, which
//     happens in append and which the old tree paid a second time. No disk, no broker: a stub log.
//   · miner CPU = the work of miner.js's handleBatch composed from the real functions in its order (sequencer
//     signature, order signatures in this thread, replay, roots, vote signature, L3Final signature) — not the log
//     read, the JSON.parse or the journal append, which this lane did not touch.
//   · ceiling = wall time of submit() for every op plus the final flush, real createSequencer, real state machine,
//     one process, stub log. engine/l3/scale.mjs times its workers' boot as well; this does not.
// About a minute alone, two and a half with --base. Run it on an idle machine before quoting an absolute figure; the ratios hold on a busy one.
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { privateKeyToAccount } from 'viem/accounts';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const ROUNDS = Number(arg('--rounds', 5)), NOPS = Number(arg('--ops', 20000)), BASE = arg('--base', null);
const SECP = createRequire(import.meta.url)('secp256k1');

/// the modules of one tree: `dir` is its engine/l3/miner (wherever that directory lives — the miner repo keeps it
/// at src/miner), and lib/desk.js is where that directory's own files import it from
async function load(dir, name) {
  const m = (rel) => import(pathToFileURL(path.resolve(dir, rel)).href);
  const T = { name, merkle: await m('merkle.js'), verify: await m('verify.js'), miner: await m('miner.js'), sequencer: await m('sequencer.js'), desk: await m('../desk.js'), sign: null, log: await m('log.js') };
  try { T.sign = await m('sign.js'); } catch (e) { if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e; T.sign = null; }      // an older tree has no sign.js: it signs through the account
  return T;
}
const HEAD = await load(HERE, 'this tree'), OLD = BASE ? await load(path.resolve(BASE, 'engine/l3/miner'), 'base') : null;
const TREES = OLD ? [OLD, HEAD] : [HEAD];

// ---- the ops: really signed crossing/resting orders on one market, deterministic --------------------------------
const E = 10n ** 18n, CHAIN = 46630, BOOK = '0x7197A5160562516F6f8C4503dF03CD836a524D66', TOKEN = '0x' + 'c0'.repeat(20);
const domain = HEAD.desk.BOOK_DOMAIN(CHAIN, BOOK), finalBook = '0x' + 'ab'.repeat(20), finalDomain = HEAD.desk.BOOK_DOMAIN(CHAIN, finalBook);
const keyOf = (t) => '0x' + crypto.createHash('sha256').update('hot-bench:' + t).digest('hex');
const users = Array.from({ length: 8 }, (_, i) => { const key = keyOf('user' + i); return { kb: Buffer.from(key.slice(2), 'hex'), address: privateKeyToAccount(key).address }; });
const SEQ_KEY = keyOf('sequencer'), MINER_KEY = keyOf('miner');
function makeOps(n) {
  const out = []; let s = 12345; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  for (let i = 0; i < n; i++) {
    const u = users[i % users.length], buy = rnd() < 0.5, cross = rnd() < 0.33, off = Math.floor(rnd() * 10), cents = buy ? (cross ? 50 + off : 49 - off) : (cross ? 50 - off : 51 + off);
    const order = HEAD.desk.l3OrderFor({ user: u.address, marketId: 1, outcome: 0, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(1 + Math.floor(rnd() * 40)) * E });
    order.nonce = BigInt(1700000000000 + i); order.salt = BigInt(i) + 1n;
    const ser = HEAD.desk.serializeL3Order(order), hash = HEAD.verify.orderHashRef ? HEAD.verify.orderHashRef(domain, ser) : HEAD.verify.orderHash(domain, ser);
    const { signature, recid } = SECP.ecdsaSign(Buffer.from(hash.slice(2), 'hex'), u.kb);
    out.push({ t: 'add', hash, market: 1, outcome: 0, order: ser, sig: '0x' + Buffer.from(signature).toString('hex') + (recid ? '1c' : '1b'), signer: u.address.toLowerCase(), at: 1700000000000 + i });
  }
  return out;
}
const OPS = makeOps(NOPS);
const now = () => Number(process.hrtime.bigint()) / 1e3;      // µs
const stat = (xs) => { const s = [...xs].sort((a, b) => a - b); return { min: s[0], med: s[s.length >> 1] }; };
const fmt = (x) => (x >= 100 ? x.toFixed(0) : x >= 10 ? x.toFixed(1) : x.toFixed(2));
const table = (title, unit, rows) => {
  console.log(`\n## ${title}`);
  const first = Object.values(rows)[0];
  for (const [k, v] of Object.entries(rows)) console.log(`  ${k.padEnd(46)} ${fmt(v.min).padStart(9)} ${unit} min ${fmt(v.med).padStart(9)} median${v === first ? '' : `   ${(first.min / v.min).toFixed(2)}x / ${(first.med / v.med).toFixed(2)}x`}${v.note ? '   ' + v.note : ''}`);
};
/// run every variant once per round, interleaved; two warm-up rounds are thrown away
async function rounds(variants, units, n = ROUNDS) {
  const t = Object.fromEntries(Object.keys(variants).map((k) => [k, []]));
  for (let r = 0; r < n + 2; r++) for (const [k, f] of Object.entries(variants)) { const t0 = now(); const got = await f(); const d = (typeof got === 'number' ? got : now() - t0) / units; if (r >= 2) t[k].push(d); }
  return Object.fromEntries(Object.entries(t).map(([k, xs]) => [k, stat(xs)]));
}
let sink = 0;

// ---- 1. ordersRoot -------------------------------------------------------------------------------------------
{
  const n = Math.min(NOPS, 10000), batches = []; for (let i = 0; i < n; i += 500) batches.push(OPS.slice(i, i + 500));
  const v = {};
  if (OLD) v['base ordersRootOf'] = () => { for (const b of batches) sink ^= OLD.merkle.ordersRootOf(b).length; };
  v['ordersRootRef (the reference)'] = () => { for (const b of batches) sink ^= HEAD.merkle.ordersRootRef(b).length; };
  v['ordersRootOf (fast: WASM keccak)'] = () => { for (const b of batches) sink ^= HEAD.merkle.ordersRootOf(b).length; };
  for (const b of batches) { const w = HEAD.merkle.ordersRootRef(b); if (HEAD.merkle.ordersRootOf(b) !== w || (OLD && OLD.merkle.ordersRootOf(b) !== w)) throw new Error('ordersRoot differs'); }
  table(`ordersRoot, ${n} ops in batches of 500`, 'µs/op', await rounds(v, n));
}
// ---- 2. fillsRoot --------------------------------------------------------------------------------------------
{
  const st = HEAD.miner.createShardState({ env: {} }), fills = []; for (const op of OPS) { const r = st.apply(op); if (r.fills) fills.push(...r.fills); if (fills.length >= 5000) break; } st.close?.();
  const fb = []; for (let i = 0; i + 250 <= fills.length; i += 250) fb.push(fills.slice(i, i + 250)); const n = fb.length * 250;
  const v = {};
  if (OLD) v['base fillsRootOf'] = () => { for (const b of fb) sink ^= OLD.merkle.fillsRootOf(b).length; };
  v['fillsRootRef (the reference)'] = () => { for (const b of fb) sink ^= HEAD.merkle.fillsRootRef(b).length; };
  v['fillsRootOf (fast: WASM keccak)'] = () => { for (const b of fb) sink ^= HEAD.merkle.fillsRootOf(b).length; };
  for (const b of fb) if (HEAD.merkle.fillsRootOf(b) !== HEAD.merkle.fillsRootRef(b)) throw new Error('fillsRoot differs');
  table(`fillsRoot, ${n} real fills in batches of 250`, 'µs/fill', await rounds(v, n));
}
// ---- 3. verify -----------------------------------------------------------------------------------------------
{
  const items = OPS.slice(0, 2000).map((op) => ({ order: op.order, signature: op.sig })), v = {};
  const all = (f) => () => { for (const it of items) { const r = f(domain, it); if (!r) throw new Error('an order did not verify'); sink ^= r.signer.length; } };
  if (OLD) v['base verifyOrderSync'] = all(OLD.verify.verifyOrderSync);
  v['verifyOrderSyncRef (the reference)'] = all(HEAD.verify.verifyOrderSyncRef);
  v['verifyOrderSync (fast hash + fast recover)'] = all(HEAD.verify.verifyOrderSync);
  const res = await rounds(v, items.length);
  const hashOnly = await rounds({ 'orderHashRef': () => { for (const it of items) sink ^= HEAD.verify.orderHashRef(domain, it.order).length; }, 'orderHash (fast)': () => { for (const it of items) sink ^= HEAD.verify.orderHash(domain, it.order).length; } }, items.length);
  const h = OPS[0].hash, sg = OPS[0].sig;
  const recOnly = await rounds({ 'recoverSignerRef': () => { for (let i = 0; i < 2000; i++) sink ^= HEAD.verify.recoverSignerRef(h, sg).length; }, 'recoverSigner (fast)': () => { for (let i = 0; i < 2000; i++) sink ^= HEAD.verify.recoverSigner(h, sg).length; } }, 2000);
  table(`verify one order in this thread (EIP-712 hash + recover), ${items.length} really signed orders`, 'µs/order', res);
  table('…of which the hash', 'µs', hashOnly); table('…and the recover (libsecp256k1 ecdsaRecover is ~92 µs of it)', 'µs', recOnly);
}
// ---- the sequencer, for sections 4 and 6 ----------------------------------------------------------------------
const accountOf = (T, key) => (T.sign ? T.sign.accountFromKey(key) : privateKeyToAccount(key));
async function sequence(T, ops, { batchMax, epochBatches }) {
  let encodeUs = 0, n = 0; const sealed = [];
  // the log's share of a batch: what FileLog.write and KafkaLog.send do to it before any I/O
  const was = (v) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x));
  const enc = (v, e) => { const t0 = now(); const s = typeof e === 'string' ? e : (T.log.encodeRecord ? T.log.encodeRecord(v) : was(v)); sink ^= s.length; encodeUs += now() - t0; };
  const log = { kind: 'bench', append: async (_t, v, o) => { enc(v, o && o.encoded); return n++; }, appendMany: async (_t, vs, o) => { const f = n; vs.forEach((v, i) => enc(v, o && o.encoded && o.encoded[i])); n += vs.length; return f; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] };
  const state = T.miner.createShardState({ env: {} });
  const seq = T.sequencer.createSequencer({ shard: '1', log, account: accountOf(T, SEQ_KEY), state, batchMs: 1e6, batchMax, epochBatches, onSealed: (b) => sealed.push(b), logger: () => { } });
  await seq.resume();
  const t0 = now();
  for (const op of ops) seq.submit(op);
  await seq.flush();
  const wall = now() - t0, st = seq.status();
  await seq.stop(); state.close?.();
  if (st.batches !== Math.ceil(ops.length / batchMax) || st.failed) throw new Error(`${T.name}: ${st.batches} batches, ${st.failed} failed`);
  return { wall, sealUs: st.sealMs * 1000, rootUs: st.rootMs * 1000, encodeUs, batches: st.batches, sealed };
}
// ---- 4. seal -------------------------------------------------------------------------------------------------
for (const [size, ops] of [[2, OPS.slice(0, 1200)], [500, OPS]]) {
  const v = {}, parts = {};
  for (const T of TREES) v[`${T.name}: seal + log encode`] = async () => { const r = await sequence(T, ops, { batchMax: size, epochBatches: 1e9 }); parts[T.name] = r; return (r.sealUs + r.encodeUs) / r.batches; };
  const res = await rounds(v, 1, size === 2 ? ROUNDS : Math.min(ROUNDS, 5));
  for (const T of TREES) res[`${T.name}: seal + log encode`].note = `(last round: seal() ${fmt(parts[T.name].sealUs / parts[T.name].batches)} of which roots ${fmt(parts[T.name].rootUs / parts[T.name].batches)}, log encode ${fmt(parts[T.name].encodeUs / parts[T.name].batches)})`;
  table(`sequencer seal, ${size}-op batches (${Math.ceil(ops.length / size)} batches a round)`, 'µs/batch', res);
}
// ---- 5. miner CPU per batch ----------------------------------------------------------------------------------
for (const [size, ops] of [[2, OPS.slice(0, 1200)], [500, OPS]]) {
  const { sealed } = await sequence(HEAD, ops, { batchMax: size, epochBatches: 1e9 });
  const ZERO32 = HEAD.merkle.ZERO32, ph = {}, v = {};
  for (const T of TREES) {
    const account = accountOf(T, MINER_KEY), sid = T.merkle.shardId('1');
    const sign = T.sign ? T.sign.signDigest : T.verify.signDigest, signFinal = T.sign ? T.sign.signFinal : T.desk.signL3Final;
    v[`${T.name}: one batch`] = async () => {
      const st = T.miner.createShardState({ env: {} }), per = [], p = { seqSig: 0, verify: 0, apply: 0, roots: 0, voteSig: 0, finalSig: 0 };
      for (const batch of sealed) {
        const t0 = now(); let t = t0;
        if (T.verify.recoverDigestSigner(batch.batchRoot, batch.sig) == null) throw new Error('the batch signature does not recover'); p.seqSig += now() - t; t = now();
        for (const op of batch.ops) { const r = T.verify.verifyOrderSync(domain, { order: op.order, signature: op.sig }); if (!r || r.hash !== op.hash) throw new Error('an order did not verify'); } p.verify += now() - t; t = now();
        const fills = []; for (const op of batch.ops) { const r = st.apply(op); if (r.fills && r.fills.length) fills.push(...r.fills); } p.apply += now() - t; t = now();
        const ordersRoot = T.merkle.ordersRootOf(batch.ops), fillsRoot = T.merkle.fillsRootOf(fills);
        const mine = { shard: '1', epoch: batch.epoch, index: batch.index, seqFrom: batch.seqFrom, seqTo: batch.seqTo, prevRoot: batch.prevRoot, ordersRoot, fillsRoot, bookHash: ZERO32 }, myRoot = T.merkle.batchRootOf(mine); p.roots += now() - t; t = now();
        if (myRoot !== batch.batchRoot) throw new Error(`${T.name}: roots differ at ${batch.index}`);
        const vote = { shard: '1', epoch: mine.epoch, index: mine.index, claimed: batch.batchRoot, batchRoot: myRoot, ordersRoot, fillsRoot, bookHash: ZERO32, ok: true };
        vote.sig = await sign(account, T.merkle.voteDigestOf(vote)); p.voteSig += now() - t; t = now();
        vote.finalSig = await signFinal(account, finalDomain, { book: finalBook, chainId: CHAIN, shardId: sid, index: mine.index, batchRoot: myRoot, prevRoot: mine.prevRoot, fillsRoot, fills: fills.length }); p.finalSig += now() - t;
        per.push(now() - t0);
      }
      st.close?.(); for (const k of Object.keys(p)) p[k] /= sealed.length; ph[T.name] = p;
      return stat(per).med;                                    // the median batch of the round
    };
  }
  const res = await rounds(v, 1, size === 2 ? ROUNDS : Math.min(ROUNDS, 5));
  for (const T of TREES) { const p = ph[T.name]; res[`${T.name}: one batch`].note = `(last round, mean µs: sequencer sig ${fmt(p.seqSig)} · verify ${fmt(p.verify)} · replay ${fmt(p.apply)} · roots ${fmt(p.roots)} · vote sig ${fmt(p.voteSig)} · L3Final sig ${fmt(p.finalSig)})`; }
  table(`miner CPU for one ${size}-op batch (${sealed.length} batches a round; the round's median batch)`, 'µs/batch', res);
}
// ---- 6. the sequencer ceiling ---------------------------------------------------------------------------------
{
  const v = {}, last = {};
  for (const T of TREES) v[`${T.name}: submit + seal + encode`] = async () => { const r = await sequence(T, OPS, { batchMax: 500, epochBatches: 20 }); last[T.name] = r; return r.wall; };
  const res = await rounds(v, OPS.length, Math.min(ROUNDS, 5));
  console.log(`\n## one sequencer process, ${OPS.length} ops, batches of 500, an epoch commitment every 20 batches (real state machine, real signature, stub log)`);
  for (const [k, x] of Object.entries(res)) console.log(`  ${k.padEnd(46)} ${Math.round(1e6 / x.min).toLocaleString().padStart(9)} ops/s best ${Math.round(1e6 / x.med).toLocaleString().padStart(9)} median   (${fmt(x.min)} µs/op)`);
}
console.log(`\nsink ${sink} · node ${process.version} · ${ROUNDS} rounds`);
