// node --test engine/l3/miner/rules.test.mjs — PER-GENERATION RULE-SETS (generation.js RULESETS, docs/L3-MINERS.md
// §7.7): the three miner safety fixes, each under rule-set 2 and each UNCHANGED under rule-set 1 (today's shards):
//   (a) a miner signs L3Final only once the batch is FINAL, never at vote time;
//   (b) the vote's caps are inside the signed vote digest;
//   (c) the quorum threshold is at least ceil((n + f + 1) / 2).
// The end-to-end re-anchor onto a rule-set-2 chain (a fill settling under a root on post-finality signatures, the
// deployed build's votes counting for nothing there) is engine/l3/regenerate.test.mjs; compat.test.mjs pins that the
// deployed builds still reproduce every rule-set-1 vote byte for byte.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { shardName, parseShard, parentOf, isParentOf, rulesOf, bftThreshold, thresholdFor, RULESETS, RULES_CAP, GEN_CAP, genesisRootOf } from './generation.js';
import { voteDigestOf, capsHashOf, shardRulesOf, shardId, ZERO32, ordersRootOf, fillsRootOf, batchRootOf, AbiWords, keccak } from './merkle.js';
import { createQuorum, finalDigestOf } from './quorum.js';
import { ordersTopic, votesTopic, createFileLog } from './log.js';
import { createMiner, createShardState } from './miner.js';
import { signDigest, signFinal } from './sign.js';
import { orderHash, recoverSigner, recoverDigestSigner } from './verify.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order, signL3OrderWithAccount } from '../desk.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3rules-${tag}-`));

test('the rule-set is a property of the shard string: every existing spelling is rule-set 1, `.r2` is opted into by a re-anchor only', () => {
  for (const s of ['19102', '19102-1', '19102.g2', '19102-3.g7']) { assert.equal(rulesOf(s), RULESETS[1]); assert.equal(parseShard(s).rules, 1); assert.equal(shardRulesOf(s), 1); }
  assert.equal(shardName('19102', 3, 2), '19102.g3.r2'); assert.equal(rulesOf('19102.g3.r2'), RULESETS[2]); assert.equal(shardRulesOf('19102.g3.r2'), 2);
  assert.equal(shardName('19102', 3, 1), '19102.g3', 'rule-set 1 is never spelled');
  assert.throws(() => shardName('19102', 1, 2), /re-anchor/, 'generation 1 is today\'s chain: it has no rule-set but 1');
  for (const bad of ['19102.r2', '19102.g2.r1', '19102.g2.r0', '19102.g2.r02', '19102.g2.R2', '19102.g2.r']) assert.equal(parseShard(bad), null, bad);
  assert.equal(rulesOf('19102.g2.r9'), null, 'a rule-set this build does not know is not run');
  // parents: rule-sets only rise along a base
  assert.equal(parentOf('19102.g2.r2'), '19102'); assert.equal(parentOf('19102.g3.r2'), '19102.g2.r2');
  assert.ok(isParentOf('19102.g2', '19102.g3.r2'), 'the re-anchor that opted in'); assert.ok(isParentOf('19102.g2.r2', '19102.g3.r2'));
  assert.ok(!isParentOf('19102.g2.r2', '19102.g3'), 'never back down'); assert.ok(!isParentOf('19102', '19102.g3.r2'), 'the generation before, only');
  assert.ok(isParentOf('19102.g2', '19102.g3')); assert.ok(!isParentOf('19103.g2', '19102.g3.r2'));
  assert.equal(GEN_CAP, 'gen'); assert.equal(RULES_CAP, 'rules2');
});

test('(c) the threshold: rule-set 2 is at least ceil((n + f + 1) / 2), f = floor((n − 1) / 3); rule-set 1 keeps the configured one whatever n is', () => {
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 10, 16, 64].map(bftThreshold), [1, 2, 2, 3, 4, 4, 5, 7, 11, 43]);
  for (let n = 1; n <= 100; n++) { const t = bftThreshold(n), f = Math.floor((n - 1) / 3); assert.ok(2 * t - n >= f + 1, `two quorums of ${t} of ${n} share ≥ f + 1 = ${f + 1} miners`); assert.ok(t <= n - f, `liveness with ${f} down`); }
  assert.equal(thresholdFor(RULESETS[1], { configured: 2, n: 16 }), 2, 'rule-set 1: unchanged');
  assert.equal(thresholdFor(RULESETS[2], { configured: 2, n: 16 }), 11);
  assert.equal(thresholdFor(RULESETS[2], { configured: 12, n: 16 }), 12, 'never below the configured one');
  assert.equal(thresholdFor(RULESETS[2], { configured: 2, n: 0 }), 2, 'n unknown: the configured one (the rig says so)');
});

const V = { shard: '5', epoch: 0, index: 7, batchRoot: '0x' + '11'.repeat(32), claimed: '0x' + '11'.repeat(32), fillsRoot: '0x' + '22'.repeat(32), bookHash: ZERO32, ok: true };
test('(b) caps inside the signed digest under rule-set 2 — and NOT under rule-set 1, whose digest is the eight-word one, byte for byte', () => {
  // rule-set 1: the digest as deployed (an independent re-statement of merkle.js's v1 encoding)
  const v1 = (v) => keccak(new AbiWords(8).bytes32(shardId(v.shard)).uint(v.epoch, 8).uint(v.index, 8).bytes32(v.batchRoot).bytes32(v.claimed || ZERO32).bytes32(v.fillsRoot).bytes32(v.bookHash || ZERO32).bool(v.ok).done());
  for (const shard of ['5', '5-1', '5.g2', '5-1.g9']) {
    const v = { ...V, shard };
    assert.equal(voteDigestOf(v), v1(v)); assert.equal(voteDigestOf({ ...v, caps: ['gen', 'rules2'], build: 'x' }), v1(v), `${shard}: caps and build ride outside`);
  }
  // rule-set 2: the caps are a word of it (order and duplicates do not matter; presence does)
  const r2 = { ...V, shard: '5.g2.r2', caps: ['gen', 'rules2'] };
  const d = voteDigestOf(r2);
  assert.notEqual(d, v1(r2)); assert.equal(voteDigestOf({ ...r2, caps: ['rules2', 'gen', 'gen'] }), d);
  for (const caps of [['gen'], [], undefined, ['gen', 'rules2', 'more']]) assert.notEqual(voteDigestOf({ ...r2, caps }), d, JSON.stringify(caps));
  assert.equal(capsHashOf(['b', 'a']), capsHashOf(['a', 'b', 'a']));
  assert.notEqual(voteDigestOf({ ...r2, shard: '5.g2' }), d, 'a vote cannot be moved between rule-sets');
});

// ------------------------------------------------------------------------------------------- the quorum
const BOOKL3 = '0x' + 'b3'.repeat(20), FD = BOOK_DOMAIN(46630, BOOKL3);
const MINERS = [0, 1, 2, 3].map(() => privateKeyToAccount(generatePrivateKey()));
function header(shard, index, prevRoot = ZERO32) {
  const b = { shard, epoch: 0, index, seqFrom: index + 1, seqTo: index + 1, prevRoot, ordersRoot: '0x' + '0a'.repeat(32), fillsRoot: '0x' + '0f'.repeat(32), bookHash: ZERO32 };
  b.batchRoot = batchRootOf(b); return b;
}
async function voteOn(acct, b, { ok = true, withFinal = false, caps = [GEN_CAP, RULES_CAP] } = {}) {
  const v = { shard: b.shard, epoch: 0, index: b.index, claimed: b.batchRoot, batchRoot: b.batchRoot, ordersRoot: b.ordersRoot, fillsRoot: b.fillsRoot, bookHash: b.bookHash, ok, fills: 1, caps, miner: acct.address, sig: '0x', at: Date.now() };
  v.sig = await signDigest(acct, voteDigestOf(v));
  if (withFinal) { v.final = finalOf(b); v.finalSig = await signFinal(acct, FD, v.final); }
  return v;
}
const finalOf = (b) => ({ book: BOOKL3, chainId: 46630, shardId: shardId(b.shard), index: b.index, batchRoot: b.batchRoot, prevRoot: b.prevRoot, fillsRoot: b.fillsRoot, fills: 1 });
async function finalRec(acct, b, patch = {}) { const final = finalOf(b); return { t: 'final', shard: b.shard, index: b.index, miner: acct.address.toLowerCase(), batchRoot: b.batchRoot, fills: 1, final, finalSig: await signFinal(acct, FD, final), ...patch }; }

test('(a) under rule-set 2 the quorum takes NO finality signature from a vote, and takes one from a { t: final } record only from a miner whose vote agreed — judged like a vote\'s was', async () => {
  const b = header('9.g2.r2', 0);
  const q = createQuorum({ threshold: 2, rules: 2, miners: MINERS.map((m) => m.address), finalDomain: FD });
  q.announce(b, { fills: 1 });
  for (const m of MINERS.slice(0, 3)) assert.equal((await q.vote(await voteOn(m, b, { withFinal: true }))).ok, true);
  assert.equal(q.finalIndex, 0, 'final on the votes');
  assert.equal(q.finalSigsOf(0).sigs.length, 0, 'a finalSig at vote time is never used on rule-set 2');
  assert.equal(q.status().finalSigAtVote, 3);
  // records: from agreeing miners, recovering over the batch's L3Final
  assert.equal((await q.vote(await finalRec(MINERS[0], b))).ok, true);
  assert.equal((await q.vote(await finalRec(MINERS[1], b))).ok, true);
  const bad = await finalRec(MINERS[2], b); bad.finalSig = (await finalRec(MINERS[0], b)).finalSig;   // someone else's signature
  await q.vote(bad);
  const outsider = await finalRec(MINERS[3], b); assert.equal((await q.vote(outsider)).ok, false, 'a miner that did not vote cannot finalize');
  const sigs = q.finalSigsOf(0).sigs;
  assert.deepEqual(sigs.map((x) => x.miner).sort(), [MINERS[0], MINERS[1]].map((m) => m.address.toLowerCase()).sort());
  for (const x of sigs) assert.equal(recoverSigner(finalDigestOf(FD, finalOf(b)), x.sig), x.miner);
  assert.equal(q.status().badFinalSig, 1, 'the forged one was judged and left out');
  // a vote for a rule-set-1 string on this chain is refused outright
  assert.equal((await q.vote(await voteOn(MINERS[3], { ...header('9.g2', 0) }))).ok, false);
});

test('(a) rule-set 2: final records that arrive BEFORE their batch (an engine restart re-reads the votes topic before it re-announces the batches below its checkpoint) are parked and kept — the batch still gets its finality signatures', async () => {
  // the review of 2026-11-30: refused then, they were gone for good (miners never re-send one), the batch finalized on
  // its votes with no signature, and attest stopped at it for every later batch of the shard
  const b0 = header('9.g2.r2', 0), b1 = header('9.g2.r2', 1, b0.batchRoot);
  const q = createQuorum({ threshold: 2, rules: 2, miners: MINERS.map((m) => m.address), finalDomain: FD });
  q.hold(true);
  for (const b of [b0, b1]) {
    for (const m of MINERS.slice(0, 3)) assert.equal((await q.vote(await voteOn(m, b, { ok: m !== MINERS[2] || b.index === 0 }))).ok, true);
    for (const m of MINERS.slice(0, 3)) assert.equal((await q.vote(await finalRec(m, b))).ok, true, 'parked, not refused');
  }
  assert.equal((await q.vote(await finalRec(MINERS[3], b0))).ok, false, 'a record from a miner with no vote there is refused');
  assert.equal(q.status().finalRecordsParked, 6);
  q.announce(b0, { fills: 1 }); q.announce(b1, { fills: 1 });
  q.hold(false);
  assert.equal(q.finalIndex, 1);
  assert.deepEqual(q.finalSigsOf(0).sigs.map((x) => x.miner).sort(), MINERS.slice(0, 3).map((m) => m.address.toLowerCase()).sort(), 'every agreeing miner\'s parked record is used');
  for (const x of q.finalSigsOf(0).sigs) assert.equal(recoverSigner(finalDigestOf(FD, finalOf(b0)), x.sig), x.miner);
  // at batch 1 the third miner DISSENTED: its parked record is dropped when the batch shows it disagreed
  assert.deepEqual(q.finalSigsOf(1).sigs.map((x) => x.miner).sort(), MINERS.slice(0, 2).map((m) => m.address.toLowerCase()).sort());
  // rule-set 1 with the same order (votes first, batch later) was always fine: its signatures ride on the votes
  const q1 = createQuorum({ threshold: 2, miners: MINERS.map((m) => m.address), finalDomain: FD });
  const c0 = header('9.g2', 0);
  for (const m of MINERS.slice(0, 3)) await q1.vote(await voteOn(m, c0, { withFinal: true, caps: [GEN_CAP] }));
  q1.announce(c0, { fills: 1 });
  assert.equal(q1.finalSigsOf(0).sigs.length, 3);
});

test('(a) unchanged under rule-set 1: the vote\'s own finalSig goes to attest, and a { t: final } record is refused', async () => {
  const b = header('9.g2', 0);
  const q = createQuorum({ threshold: 2, miners: MINERS.map((m) => m.address), finalDomain: FD });
  q.announce(b, { fills: 1 });
  for (const m of MINERS.slice(0, 2)) await q.vote(await voteOn(m, b, { withFinal: true, caps: [GEN_CAP] }));
  assert.equal(q.finalIndex, 0); assert.equal(q.finalSigsOf(0).sigs.length, 2);
  const r = await q.vote(await finalRec(MINERS[2], header('9.g2.r2', 0)));
  assert.equal(r.ok, false); assert.match(r.why, /rule-set-2/);
  assert.equal(q.rules, 1); assert.equal(q.status().finalSigAtVote, 0);
});

test('(c) in the quorum: rule-set 2 over 4 miners needs 3 agreeing votes; rule-set 1 with the same 4 is final at its configured 2', async () => {
  const n = MINERS.length;
  const q2 = createQuorum({ threshold: thresholdFor(RULESETS[2], { configured: 2, n }), rules: 2, miners: MINERS.map((m) => m.address) });
  const q1 = createQuorum({ threshold: thresholdFor(RULESETS[1], { configured: 2, n }), miners: MINERS.map((m) => m.address) });
  const b2 = header('9.g2.r2', 0), b1 = header('9.g2', 0);
  q2.announce(b2); q1.announce(b1);
  for (const m of MINERS.slice(0, 2)) { await q2.vote(await voteOn(m, b2)); await q1.vote(await voteOn(m, b1, { caps: [GEN_CAP] })); }
  assert.equal(q1.finalIndex, 0, 'rule-set 1: 2 of 4'); assert.equal(q2.finalIndex, -1, 'rule-set 2: not with 2 of 4');
  await q2.vote(await voteOn(MINERS[2], b2)); assert.equal(q2.finalIndex, 0, 'rule-set 2: 3 of 4');
  assert.equal(q2.threshold, 3); assert.equal(q1.threshold, 2);
});

// ------------------------------------------------------------------------------------------- the miner
const MARKET = 4545, TOKEN = '0x' + 'c0'.repeat(20), E = 10n ** 18n;
const DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20));
const SEQ = privateKeyToAccount(generatePrivateKey()), U = [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
let salt = 0n;
async function add(u, { buy, cents, size }) {
  const o = l3OrderFor({ user: u.address, marketId: MARKET, outcome: 0, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(size) * E });
  o.salt = ++salt; o.nonce = 1700000000000n + salt;
  const order = serializeL3Order(o);
  return { t: 'add', hash: orderHash(DOMAIN, order), market: MARKET, outcome: 0, order, sig: await signL3OrderWithAccount(u, DOMAIN, o), signer: u.address.toLowerCase(), at: 1700000000000 + Number(salt) };
}
async function batchOf(shard, index, ops, { prevRoot = ZERO32, genesis = null, seqFrom = 1, seqTo = ops.length, state }) {
  const fills = []; for (const op of ops) { const r = state.apply(op); if (r.fills) fills.push(...r.fills); }
  const b = { shard, epoch: 0, index, seqFrom, seqTo, prevRoot, ordersRoot: ordersRootOf(ops), fillsRoot: fillsRootOf(fills), bookHash: ZERO32, rewardsRoot: ZERO32, rewardsEpoch: -1, ops, ...(genesis ? { genesis } : {}), at: Date.now(), sequencer: SEQ.address, batchRoot: ZERO32, sig: '0x' };
  b.batchRoot = batchRootOf(b); b.sig = await signDigest(SEQ, b.batchRoot);
  return b;
}
/// a generation-2 chain on `shard`: its genesis (one resting ask) and a batch whose taker crosses it
async function chainOf(shard) {
  const ask = await add(U[0], { buy: false, cents: 60, size: 5 });
  const probe = createShardState({ env: {} }); probe.apply(ask); const bookHash = probe.bookHash(); probe.close();
  const desc = { gen: 2, parent: parentOf(shard), parentIndex: 3, parentRoot: '0x' + '33'.repeat(32), parentFinal: 2, ops: 1, bookHash, reason: 'test', at: 1 };
  const st = createShardState({ env: {} });
  const g = await batchOf(shard, 0, [ask], { prevRoot: genesisRootOf(shard, desc), genesis: desc, state: st });
  const nxt = await batchOf(shard, 1, [await add(U[1], { buy: true, cents: 60, size: 2 })], { prevRoot: g.batchRoot, seqFrom: 2, seqTo: 2, state: st });
  st.close();
  return [g, nxt];
}
/// one miner that WATCHES the votes (its own view of finality) with a finality book, on a fresh FileLog
async function runMiner(shard, records, env = {}) {
  const dir = tmp('m'); const log = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  for (const r of records) await log.append(ordersTopic(shard), r);
  const acct = privateKeyToAccount(generatePrivateKey());
  const m = createMiner({ shard, log, account: acct, domain: DOMAIN, bookL3: BOOKL3, dir: path.join(dir, 'j'), workers: 0, sequencers: [SEQ.address], watchVotes: true, threshold: 1, env: { CHAIN_ID: '46630', ...env }, logger: () => { } });
  await m.start();
  const topic = async () => (await log.read(votesTopic(shard), 0, Infinity)).map((x) => x.value);
  for (let t = Date.now(); Date.now() - t < 8000;) { const r = await topic(); if (r.filter((x) => x.t !== 'final').length >= records.length && (!rulesOf(shard).capsSigned || r.filter((x) => x.t === 'final').length >= records.length)) break; await sleep(10); }
  await sleep(50);
  const recs = await topic(); const st = m.status(); await m.stop(); await log.close();
  return { recs, st, acct };
}

test('(a)+(b) the MINER under rule-set 2: its votes sign their caps and carry no L3Final; once its view calls a batch final it publishes the L3Final it agreed to', async () => {
  const shard = `${MARKET}.g2.r2`;
  const { recs, st, acct } = await runMiner(shard, await chainOf(shard));
  const votes = recs.filter((x) => x.t !== 'final'), finals = recs.filter((x) => x.t === 'final');
  assert.equal(votes.length, 2); assert.ok(votes.every((v) => v.ok), JSON.stringify(votes.map((v) => v.why)));
  assert.ok(votes.every((v) => v.finalSig == null && v.final == null), 'no L3Final at vote time');
  for (const v of votes) { assert.deepEqual(v.caps, [GEN_CAP, RULES_CAP, 'layout']); assert.equal(recoverDigestSigner(voteDigestOf(v), v.sig), acct.address.toLowerCase()); assert.notEqual(recoverDigestSigner(voteDigestOf({ ...v, caps: [GEN_CAP] }), v.sig), acct.address.toLowerCase()); }
  assert.deepEqual(finals.map((f) => f.index), [0, 1], 'one finality record per final batch');
  for (const f of finals) {
    const v = votes.find((x) => x.index === f.index);
    assert.ok(recs.indexOf(v) < recs.indexOf(f), 'after its own vote');
    assert.equal(f.batchRoot, v.batchRoot); assert.equal(recoverSigner(finalDigestOf(FD, f.final), f.finalSig), acct.address.toLowerCase());
  }
  assert.equal(st.rules, 2); assert.equal(st.finalsPending, 0); assert.equal(st.finalsSent, 2);
});

test('the MINER under rule-set 1 is unchanged: on the same chain spelled without `.r2` its vote carries its L3Final and no finality record is published', async () => {
  const shard = `${MARKET}.g2`;
  const { recs, st } = await runMiner(shard, await chainOf(shard), { L3_QUORUM_N: '4', L3_MINERS_ALLOW: '' });
  const votes = recs.filter((x) => x.t !== 'final');
  assert.equal(recs.filter((x) => x.t === 'final').length, 0);
  assert.equal(votes.length, 2); assert.ok(votes.every((v) => v.ok && /^0x[0-9a-f]{130}$/.test(v.finalSig)), 'the L3Final at vote time, as deployed');
  assert.ok(votes.every((v) => voteDigestOf(v) === voteDigestOf({ ...v, caps: undefined })), 'caps outside the digest');
  assert.equal(st.rules, 1); assert.equal(st.threshold, 1, 'the configured threshold: L3_QUORUM_N changes nothing on rule-set 1');
});

test('a rule-set this build does not know is not run', () => {
  assert.throws(() => createMiner({ shard: `${MARKET}.g2.r7`, log: { subscribe() { } }, account: SEQ, env: {}, logger: () => { } }), /rule-set 7/);
});
