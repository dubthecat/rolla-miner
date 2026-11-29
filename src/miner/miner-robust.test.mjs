// node --test engine/l3/miner/miner-robust.test.mjs — what a miner does when it meets itself, a record that is not
// a batch, a batch it cannot apply, and a checkpoint, as of 2026-11-29:
//
//   SIGN ONCE, RESEND ALWAYS   a batch it re-processes (a restore, a journal that would not replay) gets the vote it
//                              already signed, or nothing when its answer has changed — never a second signature; a
//                              vote signed and never confirmed in the log goes out again at boot (signed.js)
//   A STALL IS NOT TERMINAL    a malformed batch draws a signed dissent and leaves the book untouched; only a gap
//                              stalls (and fleet.js re-arms that — fleet.test.mjs)
//   CHECKPOINTS                the venue's chain root is the LOG's; a venue file that will not restore does not
//                              cost the miner its own; its own file is clean iff the LOG's batch commits to its book
//   OBSERVABILITY              why it dissents (cause), which build it is, /livez apart from /healthz
//
// Every batch here was sealed by the real sequencer over the real shard state, so the roots and the chain are real;
// order signatures are placeholders and the verifier is a stub that answers the EIP-712 hash (a miner's soundness on
// signatures is miner.test.mjs's), so a dozen batches cost milliseconds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import http from 'node:http';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createFileLog, ordersTopic, votesTopic } from './log.js';
import { createSequencer } from './sequencer.js';
import { createMiner, createShardState } from './miner.js';
import { createQuorum } from './quorum.js';
import { orderHash, signDigest } from './verify.js';
import { batchRootOf, ordersRootOf, fillsRootOf, voteDigestOf, ZERO32 } from './merkle.js';
import * as checkpoint from './checkpoint.js';
import { createSigned } from './signed.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order, parseL3Order } from '../desk.js';

const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3robust-${tag}-`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 10000, what = 'condition') => { const t = Date.now(); while (!(await f())) { if (Date.now() - t > ms) throw new Error(`timed out waiting for ${what}`); await sleep(5); } };
const E = 10n ** 18n, MARKET = 83, SHARD = '83';
const DOMAIN = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20)), TOKEN = '0x' + 'c0'.repeat(20);
const USERS = ['0x' + 'a1'.repeat(20), '0x' + 'a2'.repeat(20)];
const SEQ = privateKeyToAccount(generatePrivateKey());
const verifier = { workers: 0, verifyOrders: async (items) => items.map((it) => ({ hash: orderHash(DOMAIN, it.order), signer: String(it.order.user).toLowerCase() })), close: async () => { } };

let n = 0;
const opOf = (user, buy, cents, size = 1) => {
  const o = l3OrderFor({ user, marketId: MARKET, outcome: 0, token: TOKEN, buy, price: BigInt(cents) * E / 100n, size: BigInt(size) * E });
  o.nonce = BigInt(1700000000000 + n); o.salt = BigInt(++n);
  const ser = serializeL3Order(o);
  return { t: 'add', hash: orderHash(DOMAIN, ser), market: MARKET, outcome: 0, order: ser, sig: '0x' + '11'.repeat(65), signer: user, at: 1700000000000 + n };
};

/// `batches` batches sealed by the real sequencer, each with a cross (a fill) and an order left resting; 4 to an epoch
async function venue(tag, batches = 12) {
  const dir = tmp(tag), log = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  const state = createShardState({}); const sealed = [];
  const seq = createSequencer({ shard: SHARD, log, account: SEQ, state, batchMs: 60000, batchMax: 500, epochBatches: 4, onSealed: (b) => sealed.push(b), logger: () => { } });
  await seq.resume();
  for (let i = 0; i < batches; i++) {
    seq.submit(opOf(USERS[0], true, 30 + (i % 10)));           // rests
    seq.submit(opOf(USERS[0], false, 60));                     // rests, then is taken by the next
    seq.submit(opOf(USERS[1], true, 60));                      // crosses: a fill
    await seq.flush();
  }
  await seq.stop?.();
  assert.equal(sealed.length, batches);
  return { dir, log, state, sealed, last: sealed.at(-1) };
}
const minerOn = (v, mdir, { account = privateKeyToAccount(generatePrivateKey()), env = {}, said = [], log = v.log, ...more } = {}) => createMiner({
  shard: SHARD, log, account, domain: DOMAIN, dir: mdir, verifier, sequencers: [SEQ.address], threshold: 1, watchVotes: false,
  env: { CHAIN_ID: '46630', L3_CHECKPOINT_BATCHES: '0', ...env }, logger: (m) => said.push(String(m)), ...more });
/// this miner's votes in the log, by index
async function votesOf(log, address) {
  const rows = await log.read(votesTopic(SHARD), 0, Infinity);
  const by = new Map();
  for (const { value: x } of rows) if (x && String(x.miner).toLowerCase() === address.toLowerCase()) { const k = Number(x.index); if (!by.has(k)) by.set(k, []); by.get(k).push(x); }
  return by;
}
/// a batch signed by the sequencer, appended by hand (what a sequencer could never seal, or a gap)
async function append(log, b) {
  b.batchRoot = batchRootOf(b); b.sig = await signDigest(SEQ, b.batchRoot);
  await log.append(ordersTopic(SHARD), b); return b;
}
const emptyAfter = (prev, index = Number(prev.index) + 1) => ({ shard: SHARD, epoch: Number(prev.epoch), index, seqFrom: Number(prev.seqTo), seqTo: Number(prev.seqTo), prevRoot: prev.batchRoot, ordersRoot: ordersRootOf([]), fillsRoot: fillsRootOf([]), bookHash: ZERO32, ops: [] });
const rmJournal = (mdir) => { for (const f of fs.readdirSync(mdir)) if (/\.(batches|votes)\.jsonl$|\.checkpoint\.json/.test(f)) fs.unlinkSync(path.join(mdir, f)); };

// ------------------------------------------------------------------------------------- sign once, resend always
test('a miner that heals itself does not equivocate: the batch it dissented on is not signed again, and status says self-contradiction', async () => {
  // The live shape: a miner's book (here: its fills, via the test hook) is wrong at batch 5, it dissents; it restarts
  // without its journal and replays the log on a book that is right this time. The miner of 9079b4b signed the
  // sequencer's root for 5 — a second root for one index under one key — and the quorum stopped counting it and
  // raised a sticky fork: the halt that equivocation slashing would then have made expensive for an honest miner.
  const v = await venue('heal'); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  const a = minerOn(v, mdir, { account, tamper: (b, fills) => (Number(b.index) === 5 ? [] : fills), build: 'robust-test' });
  await a.start(); await until(() => a.index === v.last.index, 10000, 'the first run');
  await until(async () => (await votesOf(v.log, account.address)).size === 12, 5000, 'its votes');
  const firstStatus = a.status();
  await a.stop();
  const first = await votesOf(v.log, account.address);
  assert.equal(first.get(5)[0].ok, false);

  rmJournal(mdir);                                               // the journal is gone: it replays the whole log
  const said = []; const b = minerOn(v, mdir, { account, said, build: 'robust-test' });
  await b.start(); await until(() => b.index === v.last.index, 10000, 'the replay');
  const s = b.status();
  await sleep(50); await b.stop();
  // a quorum reading the whole votes topic finds no equivocation from it (on 9079b4b: one equivocator, a sticky fork)
  const q = createQuorum({ threshold: 1 }); q.start(0);
  for (const bt of v.sealed) q.announce(bt);
  for (const { value } of await v.log.read(votesTopic(SHARD), 0, Infinity)) await q.vote(value);
  assert.deepEqual(q.equivocators(), [], 'the miner that healed itself equivocated'); assert.equal(q.status().forks, 0);
  const after = await votesOf(v.log, account.address);
  for (const [i, vs] of after) {
    const digests = new Set(vs.map((x) => voteDigestOf(x)));
    assert.equal(digests.size, 1, `batch ${i}: this miner published ${digests.size} different signed votes`);
    assert.equal(new Set(vs.map((x) => x.sig)).size, 1, `batch ${i}: re-sent with a different signature`);
  }
  // what it says about it: the dissent of the first run, classified where both sides were in hand, and the second
  // run's refusal to sign again
  assert.equal(first.get(5)[0].cause, 'fillsRoot'); assert.equal(first.get(5)[0].build, 'robust-test', 'the vote names its build');
  assert.equal(firstStatus.lastDissent.index, 5); assert.equal(firstStatus.lastDissent.cause, 'fillsRoot');
  assert.deepEqual(firstStatus.dissentsBy, { fillsRoot: 1 });
  assert.equal(s.selfContradictions, 1); assert.equal(s.selfContradiction.index, 5); assert.equal(s.selfContradiction.signedOk, false); assert.equal(s.selfContradiction.ok, true);
  assert.equal(s.dissents, 0, 'its answer now agrees; it is not counted as a dissent it published');
  assert.equal(s.lastVote.ok, true);
  assert.ok(said.some((l) => /SELF-CONTRADICTION on 83#5/.test(l)), said.join(' | '));
  // the signing record is beside the journal, and says what it holds
  assert.ok(fs.readdirSync(mdir).some((f) => /^83\.signed-[0-9a-f]{8}\.bin$/.test(f)));
});

test('votes signed and never confirmed in the log are re-sent at boot, byte for byte', async () => {
  // The miner of 9079b4b journalled a vote before sending it, retried from memory, and stop() abandoned the retry
  // queue; a journal replay publishes nothing. So the votes a refusing log held back at a shutdown were lost for good.
  const v = await venue('unsent'); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  let refuse = true;
  const flaky = { ...v.log, kind: 'flaky',
    append: async (t, x) => { if (refuse && t === votesTopic(SHARD)) throw new Error('broker refuses'); return v.log.append(t, x); },
    appendMany: async (t, xs) => { if (refuse && t === votesTopic(SHARD)) throw new Error('broker refuses'); return v.log.appendMany(t, xs); } };
  const signedNow = [];
  const a = minerOn(v, mdir, { account, log: flaky });
  await a.start(); await until(() => a.index === v.last.index, 10000, 'the first run');
  assert.ok(a.status().votesPending > 0, 'the log refused them');
  await a.stop();
  assert.equal((await votesOf(v.log, account.address)).size, 0, 'nothing reached the log');
  refuse = false;
  const said = []; const b = minerOn(v, mdir, { account, said });
  await b.start();
  await until(async () => (await votesOf(v.log, account.address)).size === 12, 5000, 'the re-sent votes');
  // what it signed, from its outbox (the record written BEFORE the send)
  for (const line of fs.readFileSync(fs.readdirSync(mdir).map((f) => path.join(mdir, f)).find((f) => /\.signed-[0-9a-f]{8}\.jsonl$/.test(f)), 'utf8').split('\n')) if (line) { const r = JSON.parse(line); if (r.v) signedNow.push(r.v); }
  assert.equal(signedNow.length, 12);
  assert.equal(b.status().resentAtBoot, 12); assert.equal(b.status().replayed, 12, 'the journal replayed, nothing re-processed');
  assert.ok(said.some((l) => /re-sending 12 vote\(s\)/.test(l)), said.join(' | '));
  const got = await votesOf(v.log, account.address);
  for (const x of signedNow) assert.equal(got.get(Number(x.index))[0].sig, x.sig, `batch ${x.index} was re-signed rather than re-sent`);
  await sleep(20); assert.equal(b.status().signed.unsent, 0, 'and they are confirmed');
  await b.stop();
  // a third start sends nothing again
  const c = minerOn(v, mdir, { account }); await c.start(); await sleep(50);
  assert.equal(c.status().resentAtBoot, 0); await c.stop();
  assert.equal([...(await votesOf(v.log, account.address)).values()].reduce((k, vs) => k + vs.length, 0), 12);
});

/// no two different signed votes from `address` for one index, and a quorum over the whole votes topic finds no equivocator
async function assertNoEquivocation(v, address, tag) {
  for (const [i, vs] of await votesOf(v.log, address)) {
    assert.equal(new Set(vs.map((x) => voteDigestOf(x))).size, 1, `${tag}: batch ${i} has ${new Set(vs.map((x) => voteDigestOf(x))).size} different signed votes from this miner`);
  }
  const q = createQuorum({ threshold: 1 }); q.start(0);
  for (const bt of v.sealed) q.announce(bt);
  for (const { value } of await v.log.read(votesTopic(SHARD), 0, Infinity)) await q.vote(value);
  assert.deepEqual(q.equivocators(), [], `${tag}: the quorum over the votes topic found an equivocator`); assert.equal(q.status().forks, 0, tag);
}
const signedFiles = (mdir) => fs.readdirSync(mdir).filter((f) => /\.signed-[0-9a-f]{8}\./.test(f)).map((f) => path.join(mdir, f));
const tamperAt = (k) => (b, fills) => (Number(b.index) === k ? [] : fills);

test('sign once covers what a build WITHOUT a signing record signed: before anything is signed the votes topic is read for this miner\'s own votes (a journal capped at batch 1, a journal set aside)', async () => {
  // The upgrade restart. A build of 9079b4b dissented on batch 9 and kept no signing record; its votes journal is the
  // only memory of what it signed, and that journal is closed for good at L3_JOURNAL_MAX_BYTES (so the hot shards'
  // stop early) or set aside as .corrupt when it does not replay. Seeding from it alone missed every vote past the
  // cap: the new build, on a book that is right, signed batch 9 again — two votes, one index — and halted the shard.
  for (const variant of ['capped', 'set aside']) {
    const v = await venue(`upgrade-${variant.replace(' ', '')}`); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
    const a = minerOn(v, mdir, { account, tamper: tamperAt(9) });
    await a.start(); await until(() => a.index === v.last.index, 10000, 'the old build');
    await until(async () => (await votesOf(v.log, account.address)).size === 12, 5000, 'its votes'); await a.stop();
    assert.equal((await votesOf(v.log, account.address)).get(9)[0].ok, false);
    // what the older build leaves on the volume: no signing record, and a journal that stopped after batch 1 / was set aside
    for (const f of signedFiles(mdir)) fs.unlinkSync(f);
    for (const kind of ['batches', 'votes']) {
      const f = path.join(mdir, `${SHARD}.${kind}.jsonl`);
      if (variant === 'capped') fs.writeFileSync(f, fs.readFileSync(f, 'utf8').split('\n').slice(0, 2).join('\n') + '\n');
      else fs.renameSync(f, `${f}.corrupt.1`);
    }
    const said = []; const b = minerOn(v, mdir, { account, said });
    await b.start(); await until(() => b.index === v.last.index, 10000, 'the new build'); await sleep(50);
    const s = b.status(); await b.stop();
    await assertNoEquivocation(v, account.address, variant);
    assert.equal(s.selfContradictions, 1, `${variant}: ${said.join(' | ')}`); assert.equal(s.selfContradiction.index, 9);
    assert.ok(s.signed.fromLog >= (variant === 'capped' ? 10 : 12), `${variant}: took ${s.signed.fromLog} vote(s) from the log`);
  }
});

test('…and across a rollback to such a build and forward again: the votes topic is read from where the last boot read to, so what the rolled-back build signed is known', async () => {
  const v = await venue('rollback'); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  // a log whose orders topic shows only batches 0..`upTo` (the venue has sealed all 12; this is how far a run got)
  const upTo = (k) => ({ ...v.log, kind: 'partial', subscribe: (t, from, h) => v.log.subscribe(t, from, (r) => (t === ordersTopic(SHARD) && r.value && Number(r.value.index) > k ? undefined : h(r))) });
  // this build, twice: it signs 0..5, and its second boot reads the votes topic to its end (6 records)
  for (let k = 0; k < 2; k++) { const m = minerOn(v, mdir, { account, log: upTo(5) }); await m.start(); await until(() => m.index === 5, 10000, 'this build'); await sleep(30); await m.stop(); }
  // the fleet is rolled back: a build with no signing record runs the same key (here: on a fresh volume, so it keeps
  // none of this one's), re-sends 0..5 as they were and signs 6..11, dissenting on 9
  const old = minerOn(v, path.join(v.dir, 'rolled-back'), { account, tamper: tamperAt(9) });
  await old.start(); await until(() => old.index === v.last.index, 10000, 'the rolled-back build'); await sleep(30); await old.stop();
  assert.equal((await votesOf(v.log, account.address)).get(9)[0].ok, false);
  // and forward again, on the original volume: its record ends at 5, its journal at 5
  const said = []; const b = minerOn(v, mdir, { account, said });
  await b.start(); await until(() => b.index === v.last.index, 10000, 'forward again'); await sleep(50);
  const s = b.status(); await b.stop();
  await assertNoEquivocation(v, account.address, 'rollback');
  assert.equal(s.selfContradictions, 1, said.join(' | ')); assert.equal(s.selfContradiction.index, 9);
  assert.equal(s.signed.scannedFrom, 6, 'the boot read the votes topic from where the previous boot stopped, not from 0');
  assert.equal(s.signed.fromLog, 6, 'and took the six votes the rolled-back build signed');
});

test('a record in the votes topic that CLAIMS to be this miner and is not signed by it is not taken for its vote: the miner still votes on that batch', async () => {
  const v = await venue('forged', 4); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  const b2 = v.sealed[2];
  const forged = { shard: SHARD, epoch: b2.epoch, index: 2, claimed: b2.batchRoot, batchRoot: ZERO32, ordersRoot: b2.ordersRoot, fillsRoot: b2.fillsRoot, bookHash: b2.bookHash, ok: false, why: 'forged', miner: account.address.toLowerCase(), sig: '0x' + '22'.repeat(65) };
  await v.log.append(votesTopic(SHARD), forged);
  const m = minerOn(v, mdir, { account }); await m.start(); await until(() => m.index === v.last.index, 10000, 'the head'); await sleep(50);
  const s = m.status(); await m.stop();
  const mine = (await votesOf(v.log, account.address)).get(2);
  assert.ok(mine.some((x) => x.ok === true && x.batchRoot === b2.batchRoot), 'the miner did not vote on the batch a forged record named');
  assert.equal(s.selfContradictions, 0); assert.equal(s.signed.fromLog, 0); assert.equal(s.signed.notSigned, 1);
});

test('a crash between the signing record and the send loses no vote: a record with its vote and no ledger entry, or a ledger entry with no vote, is sent at the next boot', async () => {
  for (const torn of ['ledger written, outbox lost', 'outbox written, ledger lost']) {
    const v = await venue(`torn-${torn.split(' ')[0]}`); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
    // the vote for batch 11 is signed and recorded, and never reaches the log
    const holdBack = { ...v.log, kind: 'hold-back',
      append: async (t, x) => { if (t === votesTopic(SHARD) && Number(x.index) === 11) throw new Error('crashed before the send'); return v.log.append(t, x); },
      appendMany: async (t, xs) => { for (const x of xs) await holdBack.append(t, x); return 0; } };
    const a = minerOn(v, mdir, { account, log: holdBack });
    await a.start(); await until(() => a.index === v.last.index, 10000, 'the first run');
    await until(async () => (await votesOf(v.log, account.address)).size === 11, 5000, 'votes 0..10'); await a.stop();
    // the state such a crash leaves, and the journal without batch 11 (it is appended after the record)
    const [ledger] = signedFiles(mdir).filter((f) => f.endsWith('.bin')), [outbox] = signedFiles(mdir).filter((f) => f.endsWith('.jsonl'));
    if (torn.startsWith('ledger')) fs.writeFileSync(outbox, fs.readFileSync(outbox, 'utf8').split('\n').filter((l) => !(l && JSON.parse(l).v && Number(JSON.parse(l).v.index) === 11)).join('\n'));
    else fs.truncateSync(ledger, 11 * 33);
    for (const kind of ['batches', 'votes']) { const f = path.join(mdir, `${SHARD}.${kind}.jsonl`); fs.writeFileSync(f, fs.readFileSync(f, 'utf8').split('\n').filter((l) => l && Number(JSON.parse(l).index) !== 11).join('\n') + '\n'); }
    // the restart computes a DIFFERENT answer for 11 in the second case (a book that healed): the vote in the outbox is
    // what this key signed, so it is what goes out, and nothing new is signed for 11
    const heals = torn.startsWith('outbox');
    const said = []; const b = minerOn(v, mdir, { account, said, ...(heals ? { tamper: tamperAt(11) } : {}) });
    await b.start(); await until(() => b.index === v.last.index, 10000, 'the restart');
    await until(async () => (await votesOf(v.log, account.address)).has(11), 5000, `${torn}: the vote for batch 11 to reach the log (${said.join(' | ')})`);
    await sleep(30); await b.stop();
    await assertNoEquivocation(v, account.address, torn);
    assert.equal(b.status().alreadyInLog, 0, `${torn}: a vote that never reached the log was taken for one that had`);
    if (heals) { assert.equal(b.status().selfContradictions, 1, torn); assert.equal(b.status().signed.repaired, 1, torn); assert.equal((await votesOf(v.log, account.address)).get(11)[0].ok, true); }
    else assert.equal(b.status().resigned, 1, `${torn}: the vote was signed again (the same bytes) and sent`);
  }
});

test('the signing record writes the vote before the ledger entry: an outbox that cannot be written leaves the batch NOT signed, and a ledger that cannot be leaves a vote the next open sends', async () => {
  const dir = tmp('order'); const address = privateKeyToAccount(generatePrivateKey()).address;
  const vote = (i) => ({ shard: SHARD, epoch: 0, index: i, claimed: ZERO32, batchRoot: '0x' + String(i).padStart(2, '0').repeat(32), fillsRoot: ZERO32, bookHash: ZERO32, ok: true, miner: address.toLowerCase(), sig: '0x' + '33'.repeat(65) });
  const a = createSigned({ dir, shard: SHARD, address }).open();
  a.record(0, voteDigestOf(vote(0)), vote(0));
  // a full disk on the outbox: record() throws, and nothing says batch 1 was signed
  fs.unlinkSync(a.files.outbox); fs.mkdirSync(a.files.outbox);
  assert.throws(() => a.record(1, voteDigestOf(vote(1)), vote(1)));
  assert.equal(a.get(1), null, 'a vote that could not be written down was recorded as signed');
  a.close(); fs.rmdirSync(a.files.outbox);
  // the vote written, the ledger entry not (a crash between the two): the next open records it and lists it unsent
  fs.writeFileSync(a.files.outbox, JSON.stringify({ v: vote(2) }) + '\n');
  const b = createSigned({ dir, shard: SHARD, address }).open();
  assert.equal(b.get(2).digest, voteDigestOf(vote(2))); assert.equal(b.stats().repaired, 1);
  assert.deepEqual(b.unsent().map((x) => x.index), [2]);
  assert.equal(b.get(0).digest, voteDigestOf(vote(0)), 'the ledger kept what it had');
  b.close();
});

// ---------------------------------------------------------------------------- what cannot stall a miner any more
test('a malformed batch draws a signed dissent that says why, and the book is untouched; the next batch is voted on; only a gap stalls', async () => {
  const v = await venue('malformed', 4); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  const a = minerOn(v, mdir, { account }); await a.start(); await until(() => a.index === v.last.index, 10000, 'the head');
  const before = { hash: a.state.bookHash(), size: a.state.size };
  // op 0 is a good order, op 1 does not parse: the miner of 9079b4b applied op 0, threw at op 1, voted nothing and
  // stalled for good — on a book holding half a batch
  const good = opOf(USERS[0], true, 41);
  const bad = await append(v.log, { ...emptyAfter(v.last), seqTo: Number(v.last.seqTo) + 2, ops: [good, { t: 'add', hash: '0x' + 'ab'.repeat(32), market: MARKET, outcome: 0, order: { user: 'nobody' }, sig: '0x' }] });
  bad.ordersRoot = ZERO32;   // (the header is the sequencer's word; the miner repeats it in a dissent it cannot compute)
  await until(() => a.index === bad.index, 5000, 'the malformed batch to be voted on');
  assert.equal(a.stalled, null, 'a malformed batch stalled the miner');
  assert.equal(a.state.bookHash(), before.hash, 'half a batch was applied'); assert.equal(a.state.size, before.size);
  const next = await append(v.log, emptyAfter(bad));
  await until(() => a.index === next.index, 5000, 'the batch after it');
  await sleep(30);
  const vs = await votesOf(v.log, account.address);
  const d = vs.get(Number(bad.index))[0];
  assert.equal(d.ok, false); assert.match(d.why, /^malformed batch: op 1/); assert.equal(d.cause, 'malformed'); assert.equal(d.batchRoot, bad.batchRoot, 'it repeats the root it could not compute, and flags it');
  assert.equal(vs.get(Number(next.index))[0].ok, true, 'and agrees with the next one');
  assert.equal(a.status().malformed, 1); assert.equal(a.status().dissentsBy.malformed, 1);
  // a GAP still stops it: the batch between is not in what the log delivered
  await append(v.log, emptyAfter(next, Number(next.index) + 3));
  await until(() => !!a.stalled, 5000, 'the gap to stall');
  assert.match(a.stalled, /skipped from 5 to 8/);
  // and a record that is no batch at all is ignored — even while stalled, it is not what stalled it
  await v.log.append(ordersTopic(SHARD), 42);
  await sleep(30); assert.match(a.stalled, /skipped/);
  await a.stop();
});

// ------------------------------------------------------------------------------------------------- checkpoints
/// the venue's file at boundary batch `at`, as an engine before 2026-11-29 wrote it: `prevRoot` is the batch's PREVROOT
function venueSnap(v, at) {
  const st = createShardState({});
  for (const b of v.sealed) { if (Number(b.index) > at) break; for (const op of b.ops) st.apply(op); }
  const b = v.sealed[at]; assert.notEqual(b.bookHash, ZERO32, `batch ${at} is no epoch boundary`);
  const snap = checkpoint.snapshot(st, { shard: SHARD, index: at, epoch: Number(b.epoch), prevRoot: b.prevRoot, offset: at, bookHash: b.bookHash });
  return JSON.parse(JSON.stringify(snap));
}
async function serving(body) {
  const hits = [];
  const srv = http.createServer((req, res) => { hits.push(req.url); if (!body) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}`, hits, close: () => srv.close() };
}

test('a venue checkpoint is resumed with the chain root the LOG gives for its batch, not the file\'s: no dissent on the next batch', async () => {
  const v = await venue('cproot');
  const srv = await serving(venueSnap(v, 7));                     // 7 is a boundary; 8..11 follow it
  const said = [], votes = []; const a = minerOn(v, path.join(v.dir, 'j'), { said, onVote: (x) => votes.push(x), env: { L3_CHECKPOINT_BATCHES: '200', L3_CHECKPOINT_URL: srv.url } });
  try {
    await a.start();
    assert.equal(a.status().checkpoint.source, 'venue', said.join(' | '));
    assert.ok(said.some((l) => /resumed from a checkpoint at batch 7 \(the venue's/.test(l)), said.join(' | '));
    await until(() => a.index === v.last.index && votes.length === 4, 10000, 'the head');
    // the miner of 9079b4b resumed on the file's word — batch 7's prevRoot — and dissented on 8: "prevRoot … does not follow …"
    assert.deepEqual(votes.map((x) => [x.index, x.ok, x.why || null]), [[8, true, null], [9, true, null], [10, true, null], [11, true, null]]);
    assert.equal(a.status().dissents, 0, `it dissented after the venue's checkpoint: ${JSON.stringify(a.status().lastDissent)}`);
  } finally { await a.stop(); srv.close(); }
});

test('a venue checkpoint that passes the log check and will not restore does not cost the miner its own: it falls back to it', async () => {
  const v = await venue('cpfallback'); const mdir = path.join(v.dir, 'm'); fs.mkdirSync(mdir, { recursive: true });
  // its own file, at batch 5 — no epoch boundary, so the log cannot vouch for it and the venue is asked first
  const st = createShardState({}); for (const b of v.sealed.slice(0, 6)) for (const op of b.ops) st.apply(op);
  checkpoint.write(mdir, SHARD, checkpoint.snapshot(st, { shard: SHARD, index: 5, epoch: Number(v.sealed[5].epoch), prevRoot: v.sealed[5].batchRoot, offset: 5 }));
  // the venue's: the right bookHash (the log confirms it), a resting count its rows do not reproduce
  const bad = venueSnap(v, 7); bad.resting += 1;
  const srv = await serving(bad);
  const said = []; const a = minerOn(v, mdir, { said, env: { L3_CHECKPOINT_BATCHES: '200', L3_CHECKPOINT_URL: srv.url } });
  try {
    await a.start();
    const c = a.status().checkpoint;
    assert.equal(c.ownVerdict, 'unknown'); assert.equal(srv.hits.length, 1, 'the venue was asked');
    assert.equal(c.refused, 1, 'the venue file failed its own check');
    assert.equal(c.loaded, 1, `it did not fall back to its own checkpoint: ${said.join(' | ')}`); assert.equal(c.source, 'own-unverified');
    assert.ok(said.some((l) => /resumed from a checkpoint at batch 5/.test(l)));
    assert.equal(a.status().replayed, 0, 'it replayed the log from 0 instead');
    await until(() => a.index === v.last.index, 10000, 'the head');
    assert.equal(a.status().dissents, 0);
    assert.ok(fs.existsSync(checkpoint.fileOf(mdir, SHARD)), 'its own checkpoint was deleted');
  } finally { await a.stop(); srv.close(); }
});

test('a miner\'s own checkpoint is clean iff the log\'s batch commits to its book: the dissent label no longer decides', async () => {
  const v = await venue('cpclean'); const mdir = path.join(v.dir, 'm'); const account = privateKeyToAccount(generatePrivateKey());
  const a = minerOn(v, mdir, { account, env: { L3_CHECKPOINT_BATCHES: '4' } });
  await a.start(); await until(() => a.index === v.last.index, 10000, 'the first run'); await a.stop();
  const own = checkpoint.read(mdir, SHARD);
  assert.equal(own.index, 11, 'written at the last boundary it agreed with'); assert.equal(own.boundary, true); assert.equal(own.batchRoot, v.sealed[11].batchRoot);
  const srv = await serving(null);
  const boot = async () => { rmJournalOnly(mdir); const said = []; const m = minerOn(v, mdir, { account, said, env: { L3_CHECKPOINT_BATCHES: '4', L3_CHECKPOINT_URL: srv.url } }); await m.start(); const s = m.status(); await m.stop(); return { s, said }; };
  try {
    // clean: used first, the venue not asked
    let r = await boot();
    assert.equal(r.s.checkpoint.ownVerdict, 'clean'); assert.equal(r.s.checkpoint.source, 'own'); assert.equal(srv.hits.length, 0); assert.equal(r.s.index, 11);
    // a file whose label says it was written with dissents on record (and one from a build that wrote no label): the
    // label used to make it "tainted" for the life of the process. The log says it is the venue's book: clean.
    for (const dissents of [5, undefined]) {
      const f = { ...checkpoint.read(mdir, SHARD), dissents }; checkpoint.write(mdir, SHARD, f); try { fs.unlinkSync(checkpoint.fileOf(mdir, SHARD) + '.bak'); } catch { }
      r = await boot();
      assert.equal(r.s.checkpoint.ownVerdict, 'clean', `dissents ${dissents}`); assert.equal(srv.hits.length, 0, `a label of ${dissents} made it ask the venue`);
    }
    // a file from before this rule (no batchRoot, no boundary): still readable, still judged by the log
    { const f = { ...checkpoint.read(mdir, SHARD) }; delete f.batchRoot; delete f.boundary; checkpoint.write(mdir, SHARD, f); }
    r = await boot(); assert.equal(r.s.checkpoint.ownVerdict, 'clean'); assert.equal(r.s.index, 11);
    // a book the log's batch does NOT commit to: the venue is asked first
    { const f = { ...checkpoint.read(mdir, SHARD), bookHash: '0x' + '5e'.repeat(32) }; checkpoint.write(mdir, SHARD, f); try { fs.unlinkSync(checkpoint.fileOf(mdir, SHARD) + '.bak'); } catch { } }
    r = await boot();
    assert.equal(r.s.checkpoint.ownVerdict, 'differs'); assert.equal(srv.hits.length, 1, 'the venue was not asked');
    assert.ok(r.said.some((l) => /is not known to be the venue's book \(batch 11 commits to/.test(l)), r.said.join(' | '));
  } finally { srv.close(); }
});
const rmJournalOnly = (mdir) => { for (const f of fs.readdirSync(mdir)) if (/\.(batches|votes)\.jsonl$/.test(f)) fs.unlinkSync(path.join(mdir, f)); };

// ---------------------------------------------------------------------------------------------- observability
test('/livez answers 200 once the miner has started, whatever /healthz says; status and the vote carry the build', async () => {
  const v = await venue('livez', 4); const account = privateKeyToAccount(generatePrivateKey());
  const a = minerOn(v, path.join(v.dir, 'm'), { account, build: 'b-123', tamper: (b, fills) => (Number(b.index) === 3 ? [] : fills) });
  const srv = a.serve(0, '127.0.0.1'); await new Promise((r) => srv.once('listening', r)); const port = srv.address().port;
  try {
    assert.equal((await fetch(`http://127.0.0.1:${port}/livez`)).status, 503, 'not started');
    await a.start(); await until(() => a.index === 3, 10000, 'the head');
    const live = await fetch(`http://127.0.0.1:${port}/livez`); assert.equal(live.status, 200); assert.equal((await live.json()).build, 'b-123');
    assert.equal((await fetch(`http://127.0.0.1:${port}/healthz`)).status, 503, 'a dissenting miner is unsound, and says so on /healthz only');
    assert.equal(a.status().build, 'b-123'); assert.equal(a.status().lastVote.cause, 'fillsRoot');
    assert.match(await (await fetch(`http://127.0.0.1:${port}/metrics`)).text(), /rolla_l3_self_contradictions_total\{shard="83"/);
  } finally { await a.stop(); }
});
