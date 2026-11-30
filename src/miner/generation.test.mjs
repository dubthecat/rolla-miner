// node --test engine/l3/miner/generation.test.mjs — shard generations: the naming rule, the link and the seal digest
// (generation.js, docs/L3-MINERS.md §7.4), and what a miner checks at a generation's genesis (miner.js): a batch 0 that
// carries the book it links is voted ok; every way of not doing so is a signed dissent that says why; a `rem` outside a
// genesis is refused; a seal closes the chain for good, and only the sequencer's own seal does.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { shardName, parseShard, parentOf, genesisRootOf, sealDigestOf, isSealOf, GEN_CAP } from './generation.js';
import { shardId, ZERO32, ordersRootOf, fillsRootOf, batchRootOf } from './merkle.js';
import { ordersTopic, votesTopic, createFileLog } from './log.js';
import { createMiner, createShardState } from './miner.js';
import { signDigest } from './sign.js';
import { orderHash } from './verify.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order, signL3OrderWithAccount } from '../desk.js';

const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3gen-${tag}-`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------------------------------------- the naming rule
test('generation 1 IS today\'s shard string: the same shardId and the same topics, by market and by outcome', () => {
  for (const base of ['13805', '13805-1', '0', '7-0']) {
    assert.equal(shardName(base, 1), base); assert.equal(shardName(base), base);
    assert.equal(shardId(shardName(base, 1)), shardId(base));
    assert.equal(ordersTopic(shardName(base, 1)), `orders.${base}`); assert.equal(votesTopic(shardName(base, 1)), `votes.${base}`);
    assert.deepEqual(parseShard(base), { base, gen: 1, rules: 1, market: Number(base.split('-')[0]), outcome: base.includes('-') ? Number(base.split('-')[1]) : null });
    assert.equal(parentOf(base), null);
  }
  assert.equal(shardName('19102', 2), '19102.g2'); assert.equal(shardName('19102-1', 12), '19102-1.g12');
  assert.equal(ordersTopic('19102.g2'), 'orders.19102.g2', 'a topic name the broker and the FileLog both keep as is');
  assert.notEqual(shardId('19102.g2'), shardId('19102'));
});

test('parse round trip, and the spellings that are not shards (so each generation has exactly one string and one shardId)', () => {
  for (const s of ['1', '19102', '19102.g2', '19102.g10', '19102-0', '19102-3.g7']) assert.equal(shardName(parseShard(s).base, parseShard(s).gen), s);
  assert.deepEqual(parseShard('19102-3.g7'), { base: '19102-3', gen: 7, rules: 1, market: 19102, outcome: 3 });
  // an outcome shard (`<market>-<outcome>`, the per-market layout §7.8) at a later generation under rule-set 2: both
  // suffixes compose, in one spelling — a layout switch may also opt into rule-set 2
  for (const s of ['19102-1.g2.r2', '19102-0.g12.r2']) { const p = parseShard(s); assert.equal(shardName(p.base, p.gen, p.rules), s); }
  assert.deepEqual(parseShard('19102-1.g3.r2'), { base: '19102-1', gen: 3, rules: 2, market: 19102, outcome: 1 });
  assert.equal(parentOf('19102-1.g3.r2'), '19102-1.g2.r2'); assert.equal(parentOf('19102-1.g2.r2'), '19102-1');
  for (const bad of ['19102-1.r2', '19102-1.g1.r2', '19102-1.g2.r1', '19102-01.g2.r2', '19102-1.r2.g2']) assert.equal(parseShard(bad), null, `${JSON.stringify(bad)} parsed`);
  assert.equal(parentOf('19102.g2'), '19102'); assert.equal(parentOf('19102.g3'), '19102.g2'); assert.equal(parentOf('5-1.g2'), '5-1');
  for (const bad of ['19102.g1', '19102.g0', '19102.g01', '019102', '19102-01', '19102.', '19102.g', 'g2', '-1', '19102.g-2', '19102.G2', '', ' 19102', 'A', '1.5', null, undefined]) assert.equal(parseShard(bad), null, `${JSON.stringify(bad)} parsed`);
  assert.throws(() => shardName('19102', 0)); assert.throws(() => shardName('19102', 1.5)); assert.throws(() => shardName('019102', 2)); assert.throws(() => shardName('19102.g2', 3));
});

test('genesisRootOf moves with every field of the descriptor; -1 ("none") is encodable; the seal digest moves with each of its four', () => {
  const g = { parent: '19102', gen: 2, parentIndex: 48678, parentRoot: '0x' + 'aa'.repeat(32), parentFinal: 32178, ops: 40, bookHash: '0x' + 'bb'.repeat(32) };
  const r = genesisRootOf('19102.g2', g);
  assert.match(r, /^0x[0-9a-f]{64}$/); assert.equal(genesisRootOf('19102.g2', { ...g }), r, 'deterministic');
  const moved = (patch, shard = '19102.g2') => assert.notEqual(genesisRootOf(shard, { ...g, ...patch }), r, JSON.stringify(patch));
  moved({}, '19102.g3'); moved({ parent: '19102.g2' }); moved({ gen: 3 }); moved({ parentIndex: 48677 }); moved({ parentIndex: -1 }); moved({ parentRoot: '0x' + 'ab'.repeat(32) });
  moved({ parentFinal: 32177 }); moved({ parentFinal: -1 }); moved({ ops: 41 }); moved({ bookHash: '0x' + 'bc'.repeat(32) });
  assert.match(genesisRootOf('5.g2', { parent: '5', gen: 2, parentIndex: -1, parentRoot: ZERO32, parentFinal: -1, ops: 0, bookHash: ZERO32 }), /^0x/);
  assert.throws(() => genesisRootOf('5.g2', { ...g, parentIndex: -2 }));
  const sd = { parent: '19102', successor: '19102.g2', index: 48678, root: '0x' + 'cc'.repeat(32) }, d = sealDigestOf(sd);
  for (const p of [{ parent: '19103' }, { successor: '19102.g3' }, { index: 48679 }, { index: -1 }, { root: ZERO32 }]) assert.notEqual(sealDigestOf({ ...sd, ...p }), d, JSON.stringify(p));
  assert.ok(isSealOf({ t: 'seal', shard: '19102.g2', parent: '19102' }, '19102')); assert.ok(!isSealOf({ t: 'seal', shard: '19102.g2', parent: '19102' }, '19103'));
  assert.ok(!isSealOf({ shard: '19102.g2', parent: '19102' }, '19102')); assert.equal(GEN_CAP, 'gen');
});

// ------------------------------------------------------------------------------------------- what a miner checks
const MARKET = 4545, TOKEN = '0x' + 'c0'.repeat(20), E = 10n ** 18n;
const DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20));
const SEQ = privateKeyToAccount(generatePrivateKey()), STRANGER = privateKeyToAccount(generatePrivateKey());
const users = [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
let salt = 0n;
async function add(u, { buy, cents, size, outcome = 0, postOnly = false }) {
  const o = l3OrderFor({ user: u.address, marketId: MARKET, outcome, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(size) * E, postOnly });
  o.salt = ++salt; o.nonce = 1700000000000n + salt;
  const order = serializeL3Order(o);
  return { t: 'add', hash: orderHash(DOMAIN, order), market: MARKET, outcome, order, sig: await signL3OrderWithAccount(u, DOMAIN, o), signer: u.address.toLowerCase(), at: 1700000000000 + Number(salt) };
}
/// a batch, sealed by `by` (the sequencer, by default) — with whatever the test wants wrong
async function batchOf(shard, index, ops, { prevRoot = ZERO32, genesis = null, seqFrom = 1, seqTo = ops.length, by = SEQ, bookHash = ZERO32, state = null } = {}) {
  const st = state || createShardState({ env: {} }); const fills = [];
  for (const op of ops) { const r = st.apply(op); if (r.fills) fills.push(...r.fills); }
  const b = { shard, epoch: 0, index, seqFrom, seqTo, prevRoot, ordersRoot: ordersRootOf(ops), fillsRoot: fillsRootOf(fills), bookHash, rewardsRoot: ZERO32, rewardsEpoch: -1, ops, ...(genesis ? { genesis } : {}), at: Date.now(), sequencer: by.address, batchRoot: ZERO32, sig: '0x' };
  b.batchRoot = batchRootOf(b); b.sig = await signDigest(by, b.batchRoot); if (!state) st.close();
  return b;
}
/// the genesis of `shard` over `ops`, linked as the sequencer links it (genesisRootOf over the book the ops build)
async function genesisOf(shard, ops, patch = {}, descPatch = {}) {
  const st = createShardState({ env: {} }); for (const op of ops) st.apply(op);
  const desc = { gen: parseShard(shard).gen, parent: parentOf(shard), parentIndex: 7, parentRoot: '0x' + '77'.repeat(32), parentFinal: 5, ops: ops.length, bookHash: st.bookHash(), reason: 'test', at: 1, ...descPatch };
  st.close();
  const link = genesisRootOf(shard, desc);
  return batchOf(shard, 0, ops, { prevRoot: link, genesis: desc, ...patch });
}
/// one miner on `shard` over a fresh FileLog holding `records`; → its votes and its status once it has read them all
async function mine(shard, records, { wait = (votes) => votes.length >= records.filter((r) => r && r.t !== 'seal').length } = {}) {
  const dir = tmp('m'); const log = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  for (const r of records) await log.append(ordersTopic(shard), r);
  const votes = [], said = [];
  const m = createMiner({ shard, log, account: privateKeyToAccount(generatePrivateKey()), domain: DOMAIN, dir: path.join(dir, 'j'), workers: 0, sequencers: [SEQ.address], watchVotes: false, env: {}, logger: (x) => said.push(String(x)), onVote: (v) => votes.push(v) });
  await m.start();
  for (let t = Date.now(); !wait(votes, m) && Date.now() - t < 8000;) await sleep(5);
  await sleep(30);
  const st = m.status(); await m.stop(); await log.close();
  return { votes, st, said };
}

test('a genesis that carries the book it links is voted ok, a partly filled order resting at exactly its rem; later batches chain to it', async () => {
  const a = await add(users[0], { buy: false, cents: 60, size: 10 }), b = await add(users[1], { buy: true, cents: 40, size: 5 }), c = await add(users[0], { buy: true, cents: 39, size: 3, outcome: 1 });
  const ops = [{ ...a, rem: String(6n * E) }, b, c];
  const g = await genesisOf('4545.g2', ops);
  const book = createShardState({ env: {} }); for (const op of ops) book.apply(op);      // what every agreeing miner now holds
  const next = await batchOf('4545.g2', 1, [await add(users[1], { buy: true, cents: 60, size: 2 })], { prevRoot: g.batchRoot, seqFrom: 4, seqTo: 4, state: book });
  book.close();
  const { votes, st } = await mine('4545.g2', [g, next]);
  assert.equal(votes.length, 2); assert.ok(votes.every((v) => v.ok), JSON.stringify(votes.map((v) => v.why)));
  assert.deepEqual(votes[0].caps, [GEN_CAP, 'rules2', 'layout'], 'a vote advertises that this build follows generations (and rule-set 2, and the per-market layout, §7.7–7.8)');
  assert.equal(votes[1].fills, 1, 'the taker crossed the CARRIED partial: the book really holds it');
  assert.equal(st.generation, 2); assert.equal(st.sealed, null); assert.equal(st.stalled, null);
});

test('every genesis that does not carry what it claims is a signed dissent that says why', async () => {
  const a = await add(users[0], { buy: false, cents: 60, size: 10 }), b = await add(users[1], { buy: true, cents: 40, size: 5 });
  const cross = await add(users[1], { buy: true, cents: 61, size: 1 });
  const cases = [
    ['a crossing genesis', await genesisOf('4545.g2', [a, cross]), /genesis: op 1 does not rest untouched \(1 fill/],
    ['rem above the signed size', await genesisOf('4545.g2', [{ ...a, rem: String(11n * E) }, b]), /genesis: op 0 does not rest untouched \(bad rem\)/],
    ['rem zero', await genesisOf('4545.g2', [{ ...a, rem: '0' }]), /bad rem/],
    ['the wrong parent', await genesisOf('4545.g2', [a], {}, { parent: '4546' }), /malformed batch: genesis: it names parent "4546"/],
    ['the wrong generation', await genesisOf('4545.g2', [a], {}, { gen: 3 }), /malformed batch: genesis: it says generation 3/],
    ['an op count that is not its ops', await genesisOf('4545.g2', [a, b], {}, { ops: 3 }), /malformed batch: genesis: it counts 3/],
    ['a cancel in a genesis', await genesisOf('4545.g2', [a, { t: 'cancel', hash: a.hash, market: MARKET, outcome: 0, user: users[0].address.toLowerCase(), by: 'user', at: 1 }]), /malformed batch: genesis: op 1 is "cancel"/],
    ['numbered from 2', await genesisOf('4545.g2', [a], { seqFrom: 2, seqTo: 2 }), /malformed batch: genesis: it is numbered 2\.\.2/],
    ['a link over another book', await (async () => { const g = await genesisOf('4545.g2', [a], {}, { bookHash: '0x' + '99'.repeat(32) }); return g; })(), /genesis: prevRoot .* is not the link/],
    ['a link that is not one', await batchOf('4545.g2', 0, [a], { prevRoot: '0x' + '42'.repeat(32), genesis: { gen: 2, parent: '4545', parentIndex: -1, parentRoot: ZERO32, parentFinal: -1, ops: 1, bookHash: ZERO32 } }), /genesis: prevRoot .* is not the link/],
    ['no genesis at index 0 of a .g2 shard', await batchOf('4545.g2', 0, [a]), /malformed batch: genesis: batch 0 of a later generation carries no genesis descriptor/],
  ];
  for (const [what, batch, why] of cases) {
    const { votes } = await mine('4545.g2', [batch]);
    assert.equal(votes.length, 1, `${what}: no vote`);
    assert.equal(votes[0].ok, false, `${what}: voted ok`); assert.match(String(votes[0].why), why, `${what}: ${votes[0].why}`);
    assert.ok(['malformed', 'genesis'].includes(votes[0].cause), `${what}: cause ${votes[0].cause}`);
  }
});

test('rem outside a genesis is refused (a later batch of a .g2 shard, and a generation-1 shard); a first batch that is not the genesis stalls a .g2 miner', async () => {
  const a = await add(users[0], { buy: false, cents: 60, size: 10 }), b = await add(users[1], { buy: true, cents: 40, size: 5 });
  const g = await genesisOf('4545.g2', [a]);
  const later = await batchOf('4545.g2', 1, [{ ...b, rem: String(2n * E) }], { prevRoot: g.batchRoot, seqFrom: 2, seqTo: 2 });
  let r = await mine('4545.g2', [g, later]);
  assert.equal(r.votes[0].ok, true); assert.equal(r.votes[1].ok, false); assert.match(r.votes[1].why, /malformed batch: op 0 carries rem outside a genesis batch/);
  r = await mine('4545', [await batchOf('4545', 0, [{ ...b, rem: String(2n * E) }])]);
  assert.equal(r.votes[0].ok, false); assert.match(r.votes[0].why, /rem outside a genesis/);
  r = await mine('4545', [await batchOf('4545', 0, [b])]);
  assert.equal(r.votes[0].ok, true, 'a generation-1 batch 0 is what it always was'); assert.equal(r.votes[0].why, null);
  r = await mine('4545.g2', [await batchOf('4545.g2', 3, [b], { prevRoot: '0x' + '11'.repeat(32), seqFrom: 9, seqTo: 9 })], { wait: (v, m) => !!m.stalled });
  assert.equal(r.votes.length, 0); assert.match(String(r.st.stalled), /first batch must be its genesis \(index 0\)/);
});

test('a SEAL closes the chain: nothing after it is applied or voted on; a seal by a stranger, or naming another base, is ignored', async () => {
  const b0 = await batchOf('4545', 0, [await add(users[0], { buy: true, cents: 30, size: 1 })]);
  const sealBy = async (by, patch = {}) => { const v = { t: 'seal', shard: '4545.g2', parent: '4545', gen: 2, index: 0, root: b0.batchRoot, final: 0, at: 1, sequencer: by.address, sig: '0x', ...patch }; v.sig = await signDigest(by, sealDigestOf({ parent: '4545', successor: v.shard, index: v.index, root: v.root })); return v; };
  const after = await batchOf('4545', 1, [await add(users[1], { buy: true, cents: 31, size: 1 })], { prevRoot: b0.batchRoot, seqFrom: 2, seqTo: 2 });   // a stale sequencer, after the seal
  let r = await mine('4545', [b0, await sealBy(SEQ), after], { wait: (v, m) => !!m.sealed && v.length >= 1 });
  assert.equal(r.votes.length, 1, 'the batch after the seal drew a vote'); assert.deepEqual(r.st.sealed && { successor: r.st.sealed.successor, index: r.st.sealed.index }, { successor: '4545.g2', index: 0 });
  assert.equal(r.st.stalled, null, 'sealed is not a stall');
  for (const bad of [await sealBy(STRANGER), await sealBy(SEQ, { shard: '4546.g2' }), await sealBy(SEQ, { shard: '4545' })]) {
    r = await mine('4545', [b0, bad, after]);
    assert.equal(r.votes.length, 2, `a seal it should not obey (${bad.shard} by ${bad.sequencer.slice(0, 8)}) stopped the miner`); assert.equal(r.st.sealed, null); assert.ok(r.st.ignored >= 1);
  }
});
