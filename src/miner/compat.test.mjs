// node --test engine/l3/miner/compat.test.mjs — the DEPLOYED miners, run against what HEAD seals.
//
// The live fleet's images were built from 96eead7 and e165158, then e015af0 (2026-11-29), and lag HEAD for a while.
// Everything HEAD's hot paths were rewritten for — roots through a WebAssembly keccak, signatures through libsecp256k1, a hand-packed
// order hash, one encoder for the log, adaptive sealing — is allowed only because none of it changes a byte those
// builds read or compute. This test does not argue that; it runs them. For each deployed commit it extracts the miner
// AS IT WAS (engine/l3/miner/*.js, engine/l3/matcher.js, the three lib files, and whatever those import, with the same
// relative layout) from git into a temp dir and has THAT code
//
//   · read the log HEAD's sequencer wrote, through its own log.js;
//   · recompute every batch's ordersRoot, fillsRoot, bookHash and batchRoot with its own merkle.js and its own
//     state machine (createShardState + matcher), and compare each with what HEAD sealed;
//   · recover HEAD's batch signature, and sign the same root with its own (viem) signer: the bytes must be HEAD's;
//   · run as a whole miner — createMiner, start to vote — beside a HEAD miner holding the SAME key, and compare the
//     two votes per batch: ok on every batch, and batchRoot, ordersRoot, fillsRoot, bookHash, the vote digest, the
//     vote signature, the L3Final message and the L3Final signature all equal.
//
// The batches: random adds (crossing and resting, post-only, IOC, session keys, sizes on both sides of 2^64 wei),
// cancels that hit and cancels that miss, two books in a shard, full batches queued behind a burst, epoch
// boundaries every few batches; one shard sealed on the timer and one sealed adaptively against a slow log.
//
// Skipped — not failed — only where the history is not there (a shallow clone, the public miner repo, no git).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { privateKeyToAccount } from 'viem/accounts';
import { createFileLog, ordersTopic, votesTopic } from './log.js';
import { createSequencer } from './sequencer.js';
import { createMiner, createShardState } from './miner.js';
import { ordersRootOf, ordersRootRef, fillsRootOf, batchRootOf, voteDigestOf, ROOTS, ZERO32 } from './merkle.js';
import { orderHash, VERIFY } from './verify.js';
import { accountFromKey, isBound, SIGN } from './sign.js';
import { BOOK_DOMAIN, L3_ORDER_TYPES, l3OrderFor, serializeL3Order } from '../desk.js';

// e015af0: rolla-miner 44e2afb, the build the fleet is rolled to on 2026-11-29; 36dc9c0: proto's production commit, whose
// miner is rolla-miner e4f967f (the build after it)
const DEPLOYED = ['96eead7', 'e165158', 'e015af0', '36dc9c0'];
const HERE = path.dirname(fileURLToPath(import.meta.url)), APP = path.resolve(HERE, '../../..');
const SECP = createRequire(import.meta.url)('secp256k1');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'l3compat-'));
after(() => { try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------------------------------------- the old trees
const git = (...args) => execFileSync('git', ['-C', APP, ...args], { maxBuffer: 256 << 20, stdio: ['ignore', 'pipe', 'ignore'] });
let PREFIX = null, why = null;
try {
  PREFIX = git('rev-parse', '--show-prefix').toString().trim();           // 'rollmarkets/' in the venue's repo
  for (const sha of DEPLOYED) git('cat-file', '-e', `${sha}^{commit}`);
  for (const sha of DEPLOYED) git('cat-file', '-e', `${sha}:${PREFIX}engine/l3/miner/miner.js`);
} catch (e) { why = `git history unavailable here (${DEPLOYED.join(', ')}): ${String(e.message).split('\n')[0]}`; }

/// the miner of commit `sha`, extracted with its relative layout: → the directory holding engine/ and lib/
function extract(sha) {
  const root = path.join(TMP, sha);
  const seen = new Set(), todo = [];
  const want = (rel) => { if (!seen.has(rel)) { seen.add(rel); todo.push(rel); } };
  for (const f of git('ls-tree', '--full-tree', '--name-only', `${sha}:${PREFIX}engine/l3/miner`).toString().split('\n')) {
    if (/\.js$/.test(f) && !/\.test\./.test(f)) want(`engine/l3/miner/${f}`);
  }
  for (const rel of ['engine/l3/matcher.js', 'lib/desk.js', 'lib/state-file.js', 'lib/quote-math.js']) want(rel);
  while (todo.length) {
    const rel = todo.pop(); let src;
    try { src = git('show', `${sha}:${PREFIX}${rel}`); } catch { continue; }       // an import of a file that commit did not have: the import fails, loudly, if it is ever reached
    const out = path.join(root, rel); fs.mkdirSync(path.dirname(out), { recursive: true }); fs.writeFileSync(out, src);
    if (!/\.m?js$/.test(rel)) continue;
    // every relative import, static or dynamic, is part of the miner as it was
    for (const m of src.toString().matchAll(/(?:from\s*|import\s*\(\s*|require\s*\(\s*)['"](\.{1,2}\/[^'"]+)['"]/g)) {
      const dep = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1]));
      if (!dep.startsWith('..') && /\.(m?js|json)$/.test(dep)) want(dep);
    }
  }
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ type: 'module', private: true }));
  fs.symlinkSync(fs.realpathSync(path.join(APP, 'node_modules')), path.join(root, 'node_modules'), 'dir');
  return root;
}
const OLD = new Map();
const loadOld = (sha) => { if (!OLD.has(sha)) OLD.set(sha, loadOldOnce(sha)); return OLD.get(sha); };
async function loadOldOnce(sha) {
  const root = extract(sha);
  const mod = (rel) => import(pathToFileURL(path.join(root, rel)).href);
  // the public miner repo may hold NOTHING outside engine/l3 but the three lib files: what was extracted is the proof
  const files = []; (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { if (e.name === 'node_modules') continue; const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push(path.relative(root, p)); } })(root);
  return { sha, root, files, merkle: await mod('engine/l3/miner/merkle.js'), verify: await mod('engine/l3/miner/verify.js'), miner: await mod('engine/l3/miner/miner.js'), log: await mod('engine/l3/miner/log.js'), quorum: await mod('engine/l3/miner/quorum.js') };
}

// ------------------------------------------------------------------------------------------- what HEAD seals
const DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20)), BOOK_L3 = '0x' + 'd3'.repeat(20), TOKEN = '0x' + 'c0'.repeat(20), E = 10n ** 18n, MARKET = 4242;
const keyOf = (n) => '0x' + Buffer.alloc(32, n).toString('hex');
const SEQ_KEY = keyOf(0x51), MINER_KEY = keyOf(0x4d);
const USERS = [1, 2, 3, 4, 5, 6].map((n) => { const key = keyOf(n); return { key, kb: Buffer.from(key.slice(2), 'hex'), address: privateKeyToAccount(key).address }; });
const SESSION = (() => { const key = keyOf(0x77); return { key, kb: Buffer.from(key.slice(2), 'hex'), address: privateKeyToAccount(key).address }; })();
const lower = (a) => String(a).toLowerCase();
const signHash = (kb, hash) => { const { signature, recid } = SECP.ecdsaSign(Buffer.from(hash.slice(2), 'hex'), kb); return '0x' + Buffer.from(signature).toString('hex') + (recid ? '1c' : '1b'); };

/// `n` ops, deterministic from `seed`: adds on two books of one shard, and cancels of orders that may or may not rest
function makeOps(n, seed) {
  let s = seed >>> 0; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const ops = [], placed = [];
  for (let i = 0; i < n; i++) {
    const at = 1700000000000 + i;
    if (placed.length > 4 && rnd() < 0.14) {
      const p = placed[Math.floor(rnd() * placed.length)];
      ops.push({ t: 'cancel', hash: p.hash, market: MARKET, outcome: p.outcome, user: lower(p.user), by: rnd() < 0.5 ? 'user' : 'expired', at });
      continue;
    }
    const u = USERS[Math.floor(rnd() * USERS.length)], outcome = rnd() < 0.7 ? 0 : 1;
    const buy = rnd() < 0.5, cross = rnd() < 0.4, off = Math.floor(rnd() * 10), cents = buy ? (cross ? 50 + off : 49 - off) : (cross ? 50 - off : 51 + off);
    // sizes on both sides of 2^64 wei (18.45 shares), with dust so the low bytes are not all zero
    const size = BigInt(1 + Math.floor(rnd() * 40)) * E + BigInt(Math.floor(rnd() * 1e9));
    const order = l3OrderFor({ user: u.address, marketId: MARKET, outcome, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size, postOnly: !cross && rnd() < 0.15, ioc: cross && rnd() < 0.15 });
    order.nonce = BigInt(at); order.salt = BigInt(i) * 7919n + 1n;
    const ser = serializeL3Order(order), hash = orderHash(DOMAIN, ser);
    const session = rnd() < 0.1, who = session ? SESSION : u;                 // a session key: signer ≠ user, named in the op
    ops.push({ t: 'add', hash, market: MARKET, outcome, order: ser, sig: signHash(who.kb, hash), signer: lower(who.address), at, _order: order, _who: who });
    if (!order.ioc) placed.push({ hash, outcome, user: u.address });
  }
  return ops;
}
const strip = (op) => { const { _order, _who, ...rest } = op; return rest; };

/// seal `ops` on a HEAD sequencer into a FileLog under `dir`; `feed(seq, ops)` decides the pacing
async function sealShard({ shard, dir, ops, feed, sealMode, slowMs = 0, batchMax, epochBatches }) {
  const base = createFileLog({ dir, logger: () => { } });
  const log = slowMs ? { ...base, append: async (t, v, o) => { await sleep(slowMs); return base.append(t, v, o); }, appendMany: async (t, vs, o) => { await sleep(slowMs); return base.appendMany(t, vs, o); } } : base;
  const account = accountFromKey(SEQ_KEY);
  assert.ok(isBound(account), 'the sequencer account signs natively');
  const state = createShardState({ env: {} }), sealed = [];
  const seq = createSequencer({ shard, log, account, state, batchMs: 15, batchMax, epochBatches, sealMode, lingerMs: 3, onSealed: (b) => sealed.push(b), logger: () => { } });
  await seq.resume();
  await feed(seq, ops.map(strip));
  await seq.flush(); const st = seq.status(); await seq.stop(); state.close?.(); await base.close?.();
  assert.equal(st.failed, 0); assert.equal(st.retry, 0);
  return { shard, dir, sealed, sequencer: account.address };
}

let FIX = null;
async function fixture() {
  if (FIX) return FIX;
  // shard A — the timer's sequencer, driven by flushes: batches of 1 to 11 ops, and every so often a burst three
  // batches long, so full batches queue behind a seal (the queued-batch snapshot rules)
  const opsA = makeOps(2400, 11);
  const A = await sealShard({ shard: 'A', dir: path.join(TMP, 'log-A'), ops: opsA, sealMode: 'timer', batchMax: 24, epochBatches: 5, feed: async (seq, ops) => {
    let s = 99; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
    for (let i = 0; i < ops.length;) { const k = rnd() < 0.04 ? 75 : 1 + Math.floor(rnd() * 11); for (let j = 0; j < k && i < ops.length; j++, i++) seq.submit(ops[i]); await seq.flush(); }
  } });
  // shard B — sealed adaptively against a log that takes 2 ms: the boundaries fall where the acknowledgements do
  const opsB = makeOps(900, 23);
  const B = await sealShard({ shard: 'B', dir: path.join(TMP, 'log-B'), ops: opsB, sealMode: 'adaptive', slowMs: 2, batchMax: 24, epochBatches: 4, feed: async (seq, ops) => {
    let s = 7; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
    for (let i = 0; i < ops.length;) { const k = rnd() < 0.05 ? 60 : 1 + Math.floor(rnd() * 3); for (let j = 0; j < k && i < ops.length; j++, i++) seq.submit(ops[i]); await sleep(rnd() < 0.5 ? 0 : 1); }
  } });
  FIX = { A, B, opsA, opsB };
  return FIX;
}

test('the fixture is what it claims: ≥ 300 batches, really signed orders, fills, cancels, epoch boundaries, native signing', { skip: why || false }, async () => {
  const { A, B, opsA } = await fixture();
  assert.equal(ROOTS.impl, 'fast'); assert.equal(VERIFY.impl, 'fast'); assert.equal(SIGN.impl, 'native');
  assert.ok(ROOTS.wasm && SIGN.available, 'the fast paths are the ones under test');
  assert.ok(A.sealed.length >= 300, `shard A: only ${A.sealed.length} batches`);
  assert.ok(B.sealed.length >= 60, `shard B: only ${B.sealed.length} batches`);
  for (const S of [A, B]) {
    const sizes = new Set(S.sealed.map((b) => b.ops.length));
    assert.ok(sizes.size >= 8, `${S.shard}: batch sizes ${[...sizes]}`);
    assert.ok(S.sealed.filter((b) => b.bookHash !== ZERO32).length >= 12, `${S.shard}: too few epoch boundaries`);
    assert.ok(S.sealed.some((b) => b.ops.length === 24), `${S.shard}: no full batch`);
    assert.ok(S.sealed.some((b) => b.ops.some((o) => o.t === 'cancel')), `${S.shard}: no cancel`);
    const empty = fillsRootOf([]);
    assert.ok(S.sealed.filter((b) => b.fillsRoot !== empty).length >= 30, `${S.shard}: too few batches with fills`);
    for (let i = 0; i < S.sealed.length; i++) { assert.equal(S.sealed[i].index, i); assert.equal(S.sealed[i].prevRoot, i ? S.sealed[i - 1].batchRoot : ZERO32); }
  }
  // "really signed": the libsecp256k1 signature the fixture attaches IS the EIP-712 signature a wallet makes
  for (const op of opsA.filter((o) => o.t === 'add').slice(0, 12)) {
    assert.equal(op.sig, await privateKeyToAccount(op._who.key).signTypedData({ domain: DOMAIN, types: L3_ORDER_TYPES, primaryType: 'L3Order', message: op._order }));
  }
  assert.ok(SIGN.native > 300, `the sequencer signed natively ${SIGN.native} times`);
  assert.equal(SIGN.mismatches, 0);
  assert.equal(ROOTS.stats.bailed, 0, `the fast roots fell back ${ROOTS.stats.bailed} times: ${ROOTS.stats.lastBail}`);
});

for (const sha of DEPLOYED) {
  test(`${sha}: the deployed miner's own code reproduces every root, hash and signature of ${'≥'} 300 batches HEAD sealed`, { skip: why || false }, async () => {
    const { A, B } = await fixture();
    const old = await loadOld(sha);
    const outside = old.files.filter((f) => !f.startsWith('engine/l3/') && !['lib/desk.js', 'lib/state-file.js', 'lib/quote-math.js', 'package.json'].includes(f));
    assert.deepEqual(outside, [], `${sha}'s miner imports from outside engine/l3`);
    const oldSeq = privateKeyToAccount(SEQ_KEY);                                    // the OLD signer: a plain viem account
    let batches = 0, ops = 0, fills = 0, ends = 0;
    for (const S of [A, B]) {
      // the wire: what HEAD appended, read by the old log.js and parsed by it
      const oldLog = old.log.createFileLog({ dir: S.dir, logger: () => { } });
      const rows = await oldLog.read(old.log.ordersTopic(S.shard), 0, S.sealed.length + 10);
      await oldLog.close?.();
      assert.equal(rows.length, S.sealed.length, `${S.shard}: the old log reads ${rows.length} of ${S.sealed.length} records`);
      const st = old.miner.createShardState({ env: {} });
      let prev = ZERO32;
      for (let i = 0; i < rows.length; i++) {
        const b = rows[i].value, at = `${sha} ${S.shard}#${i}`;
        assert.deepEqual(b, JSON.parse(JSON.stringify(S.sealed[i])), `${at}: the record on the wire is not the batch that was sealed`);
        // the old state machine replays the ops: its fills, its op counter, its book
        const myFills = [];
        for (const op of b.ops) {
          if (op.t !== 'cancel') {
            assert.equal(old.verify.orderHash(DOMAIN, op.order), op.hash, `${at}: order hash`);
            const r = old.verify.verifyOrderSync(DOMAIN, { order: op.order, signature: op.sig });
            assert.ok(r && r.hash === op.hash && r.signer === op.signer, `${at}: the old verifier refuses an order HEAD sequenced`);
          }
          const r = st.apply(op); if (r.fills && r.fills.length) myFills.push(...r.fills);
        }
        assert.equal(st.seq, b.seqTo, `${at}: seqTo`);
        const ordersRoot = old.merkle.ordersRootOf(b.ops), fillsRoot = old.merkle.fillsRootOf(myFills);
        assert.equal(ordersRoot, b.ordersRoot, `${at}: ordersRoot`);
        assert.equal(ordersRootOf(b.ops), ordersRoot, `${at}: HEAD's ordersRootOf`); assert.equal(ordersRootRef(b.ops), ordersRoot, `${at}: HEAD's reference`);
        assert.equal(fillsRoot, b.fillsRoot, `${at}: fillsRoot`);
        assert.equal(fillsRootOf(myFills), fillsRoot, `${at}: HEAD's fillsRootOf over the old matcher's fills`);
        const atEnd = b.bookHash !== ZERO32;
        if (atEnd) { assert.equal(st.bookHash(), b.bookHash, `${at}: bookHash`); ends++; }
        const mine = { shard: S.shard, epoch: b.epoch, index: b.index, seqFrom: b.seqFrom, seqTo: b.seqTo, prevRoot: b.prevRoot, ordersRoot, fillsRoot, bookHash: atEnd ? st.bookHash() : ZERO32 };
        assert.equal(old.merkle.batchRootOf(mine), b.batchRoot, `${at}: batchRoot`);
        assert.equal(batchRootOf(mine), b.batchRoot, `${at}: HEAD's batchRootOf`);
        assert.equal(b.prevRoot, prev, `${at}: prevRoot`); prev = b.batchRoot;
        // the sequencer's signature: the old code recovers it, and its own signer would have produced these bytes
        assert.equal(old.verify.recoverDigestSigner(b.batchRoot, b.sig), lower(S.sequencer), `${at}: the batch signature does not recover under the old verifier`);
        if (i % 7 === 0) assert.equal(await old.verify.signDigest(oldSeq, b.batchRoot), b.sig, `${at}: the batch signature is not the bytes the old signer makes`);
        batches++; ops += b.ops.length; fills += myFills.length;
      }
      st.close?.();
    }
    assert.ok(batches >= 360 && fills >= 300 && ends >= 60, `${batches} batches, ${fills} fills, ${ends} epoch ends`);
    console.log(`  ${sha}: ${batches} batches · ${ops} ops · ${fills} fills · ${ends} epoch boundaries — every root, hash and batch signature equal (${old.files.length - 1} files extracted)`);
  });

  test(`${sha}: the deployed miner votes ok on every batch, and its vote is HEAD's vote byte for byte (digest, signature, L3Final)`, { skip: why || false }, async () => {
    const { A, B } = await fixture();
    const old = await loadOld(sha);
    let compared = 0;
    for (const S of [A, B]) {
      // each miner gets its own copy of the shard's log: it reads the orders there and writes its votes there
      const run = async (tag, mod, logMod, account) => {
        const dir = path.join(TMP, `${sha}-${S.shard}-${tag}`); fs.cpSync(S.dir, path.join(dir, 'log'), { recursive: true });
        const log = logMod.createFileLog({ dir: path.join(dir, 'log'), pollMs: 2, logger: () => { } }), votes = new Map(), said = [];
        const miner = mod.createMiner({ shard: S.shard, log, account, domain: DOMAIN, bookL3: BOOK_L3, dir: path.join(dir, 'journal'), workers: 0, sequencers: [S.sequencer], threshold: 1, watchVotes: false, env: {}, logger: (m) => said.push(String(m)), onVote: (v) => votes.set(v.index, v) });
        await miner.start();
        const deadline = Date.now() + 90000; while (votes.size < S.sealed.length && Date.now() < deadline) await sleep(5);
        const status = miner.status(); await miner.stop(); await log.close?.();
        assert.equal(votes.size, S.sealed.length, `${sha} ${S.shard} ${tag}: voted on ${votes.size} of ${S.sealed.length} batches (stalled: ${status.stalled}) — ${said.filter((m) => /DISSENT|stall|refus|fail/i.test(m)).slice(0, 3).join(' | ')}`);
        // and the votes it PUBLISHED are those: read its votes topic back
        const pub = await logMod.createFileLog({ dir: path.join(dir, 'log'), logger: () => { } }).read(logMod.votesTopic(S.shard), 0, S.sealed.length + 10);
        assert.equal(pub.length, S.sealed.length, `${sha} ${S.shard} ${tag}: ${pub.length} votes in the log`);
        return { votes, pub: new Map(pub.map((r) => [r.value.index, r.value])) };
      };
      const headAccount = accountFromKey(MINER_KEY); assert.ok(isBound(headAccount));
      const was = await run('old', old.miner, old.log, privateKeyToAccount(MINER_KEY));
      const now = await run('head', { createMiner }, { createFileLog, votesTopic }, headAccount);
      for (let i = 0; i < S.sealed.length; i++) {
        const b = S.sealed[i], o = was.votes.get(i), h = now.votes.get(i), at = `${sha} ${S.shard}#${i}`;
        assert.equal(o.ok, true, `${at}: the DEPLOYED miner dissents — ${o.why}`);
        assert.equal(h.ok, true, `${at}: HEAD's miner dissents — ${h.why}`);
        assert.equal(o.claimed, b.batchRoot); assert.equal(o.batchRoot, b.batchRoot, `${at}: batchRoot`);
        for (const k of ['shard', 'epoch', 'index', 'claimed', 'batchRoot', 'ordersRoot', 'fillsRoot', 'bookHash', 'seqTo', 'fills', 'ops', 'ok', 'why', 'miner']) assert.deepEqual(h[k], o[k], `${at}: vote.${k}`);
        assert.equal(o.ordersRoot, b.ordersRoot); assert.equal(o.fillsRoot, b.fillsRoot); assert.equal(o.bookHash, b.bookHash);
        assert.equal(old.merkle.voteDigestOf(o), voteDigestOf(h), `${at}: vote digest`);
        assert.equal(h.sig, o.sig, `${at}: the vote signature`);
        assert.deepEqual(h.final, o.final, `${at}: the L3Final message`);
        assert.ok(/^0x[0-9a-f]{130}$/.test(o.finalSig), `${at}: no L3Final signature`);
        assert.equal(h.finalSig, o.finalSig, `${at}: the L3Final signature`);
        // what went over the wire is what was compared (the vote's own clock aside). HEAD's vote may also carry the
        // UNSIGNED annotations the deployed builds predate — `build` (which build is voting), `caps` (what it follows:
        // ['gen', 'rules2', 'layout'], shard generations, rule-set 2 and the per-market layout — docs/L3-MINERS.md §7.4, §7.7, §7.8) and, on a dissent only, `cause` (miner.js) — outside the
        // digest and both signatures, so a deployed reader ignores them. Nothing else may differ: every signed field and
        // every other byte is the deployed build's. (A deployed build may itself carry `build`: it is compared as-is.)
        // And the three hop stamps `t6` / `tq` / `t7` (the batch handed to the miner, the vote queued, the vote handed
        // to the log: integer µs of the miner's wall clock, docs/L3-SCORECARD.md) — unsigned like `build`, and the
        // clock's own, like `at`.
        const { at: _a, caps: _ocaps, ...po } = was.pub.get(i), { at: _b, build: _build, cause: _cause, caps: _caps, t6: _t6, tq: _tq, t7: _t7, ...ph } = now.pub.get(i);
        assert.ok(Number.isSafeInteger(_t6) && Number.isSafeInteger(_tq) && Number.isSafeInteger(_t7) && _t6 > 1.6e15 && _tq >= _t6 && _t7 >= _tq, `${at}: vote.t6 / vote.tq / vote.t7 are ${_t6} / ${_tq} / ${_t7}`);
        assert.equal(voteDigestOf({ ...ph, t6: _t6, tq: _tq, t7: _t7 }), voteDigestOf(ph), `${at}: vote.t6 / vote.tq / vote.t7 is inside the digest`);
        assert.equal(po.t6, undefined, `${at}: the deployed build stamps t6 (it predates it)`);
        if (po.build !== undefined) { assert.equal(typeof po.build, 'string'); delete po.build; }
        assert.ok(_build === undefined || (typeof _build === 'string' && _build.length > 0), `${at}: vote.build is ${_build}`);
        assert.equal(_cause, undefined, `${at}: an agreeing vote carries a dissent cause`);
        // + rule-set 2 (§7.7) and the per-market layout (§7.8): still unsigned on these rule-set-1 shards, so the digest check below covers them
        assert.deepEqual(_caps, ['gen', 'rules2', 'layout'], `${at}: vote.caps is ${JSON.stringify(_caps)}`);
        assert.equal(voteDigestOf({ ...ph, build: _build, caps: _caps }), voteDigestOf(ph), `${at}: vote.build / vote.caps is inside the digest`);
        assert.deepEqual(ph, po, `${at}: the published vote`);
        compared++;
      }
      // and the DEPLOYED build's quorum — what an engine or a miner that predates the stamps runs — counts HEAD's
      // stamped votes as it counts its own: every batch final, nothing refused
      let finals = 0;
      const q = old.quorum.createQuorum({ threshold: 1, miners: [headAccount.address], logger: () => { }, onFinal: () => { finals++; } });
      for (const b of S.sealed) q.announce(b);
      for (let i = 0; i < S.sealed.length; i++) { const r = await q.vote(now.pub.get(i)); assert.equal(r.ok, true, `${sha} ${S.shard}#${i}: the deployed quorum refuses HEAD's stamped vote — ${r.why}`); }
      assert.equal(finals, S.sealed.length, `${sha} ${S.shard}: the deployed quorum finalized ${finals} of ${S.sealed.length} batches on HEAD's stamped votes`);
    }
    assert.ok(compared >= 360, `${compared} votes compared`);
    assert.equal(SIGN.mismatches, 0); assert.ok(SIGN.native > 600, `HEAD's miner signed natively ${SIGN.native} times`);
    console.log(`  ${sha}: ${compared} votes — ok on every batch, and digest, signature and L3Final equal to HEAD's`);
  });
}
