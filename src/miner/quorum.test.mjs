// node --test engine/l3/miner/quorum.test.mjs — what the quorum tracker holds, and what it lets through to attest.
//
// Two changes of 2026-11-29, each of which must not move a finality decision on a shard that is working:
//
//   MEMORY. A quorum that could not advance kept a slot for every batch sealed after the one it was stuck on:
//   ~4.6 KB each, 233,712 of them on the live engine (≈1 GB) and enough on each miner to abort it (exit 134).
//   Above finalIndex the tracker now keeps the first blocking slot and the newest `pending` indices.
//
//   VOTE INTAKE. `finalSig` and `fills` are not covered by a vote's signature, and `finalSig` was regex-checked
//   only: one wrong one made every attest of its batch revert. With a finalDomain the signature must recover to the
//   voter over the L3Final the batch implies, and a published copy of a vote cannot replace a stored good one.
//
// The first test is the pin: the tracker of commit 9079b4b is kept verbatim as quorum.ref.js, and both trackers are
// run over the same random schedules — every return value, every onFinal, every fork and the final standing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hashTypedData } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createQuorum, finalDigestOf, dissentCause, NO_FILLS_ROOT } from './quorum.js';
import { createQuorum as createOldQuorum } from './quorum.ref.js';
import { batchRootOf, voteDigestOf, fillLeaf, merkleRoot, shardId, ZERO32 } from './merkle.js';
import { signDigest, createVerifier } from './verify.js';
import { BOOK_DOMAIN, L3_FINAL_TYPES, l3FinalMessage, signL3Final } from '../desk.js';

const SHARD = 'q';
const FILL = { seq: 1, makerHash: '0x' + 'ab'.repeat(32), takerHash: '0x' + 'cd'.repeat(32), maker: '0x' + '11'.repeat(20), taker: '0x' + '22'.repeat(20), price: 5n * 10n ** 17n, size: 10n ** 18n, takerBuys: true };
const fillsRootOfN = (n, salt = 0) => merkleRoot(Array.from({ length: n }, (_, k) => fillLeaf({ ...FILL, seq: 1 + k + salt * 1000 })));
/// a chain of n batches; `fills(i)` says how many fills batch i has (its fillsRoot is a real root over that many)
function chainOf(n, { fills = () => 1, epochBatches = 4, shard = SHARD } = {}) {
  const out = []; let prev = ZERO32;
  for (let i = 0; i < n; i++) {
    const nf = fills(i);
    const b = { shard, epoch: Math.floor(i / epochBatches), index: i, seqFrom: i * 10 + 1, seqTo: i * 10 + 10, prevRoot: prev, ordersRoot: fillLeaf({ ...FILL, seq: 7000 + i }),
      fillsRoot: fillsRootOfN(nf, i), bookHash: (i + 1) % epochBatches === 0 ? fillLeaf({ ...FILL, seq: 9000 + i }) : ZERO32, sig: '0x', nf };
    b.batchRoot = batchRootOf(b); prev = b.batchRoot; out.push(b);
  }
  return out;
}
const voteOf = (miner, b, o = {}) => ({ shard: b.shard, epoch: b.epoch, index: b.index, claimed: b.batchRoot, batchRoot: b.batchRoot, ordersRoot: b.ordersRoot, fillsRoot: b.fillsRoot, bookHash: b.bookHash,
  fills: b.nf, ok: true, why: null, miner, sig: '0x', ...o });
const wrongRoot = (b, salt) => batchRootOf({ ...b, fillsRoot: fillsRootOfN(b.nf + 1, 500 + salt) });

// ----------------------------------------------------------------------------------- 1 · the differential pin
/// one random schedule on a HEALTHY shard: every batch reaches the threshold, and nothing is ever more than a
/// couple of dozen batches late — but inside that, everything a live shard does to a tracker: votes before their
/// batch, votes long after finality, copies, dissents the quorum absorbs (same wrong root, different wrong roots —
/// the second raises "miners disagree with each other", which the threshold then resolves), flagged votes whose
/// roots match, strangers, garbage, and one miner that signs two roots.
function schedule(seed) {
  // an LCG seeded with 1, 2, 3 … answers nearly the same first draws for each — every schedule came out as three
  // miners with haltAfter 99 — so the seed is scrambled and the generator run in before anything is drawn from it
  let s = Math.imul(seed, 2654435761) >>> 0; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  for (let k = 0; k < 8; k++) rnd();
  const pick = (n) => Math.floor(rnd() * n);
  const nMiners = 3 + pick(3), threshold = 2 + pick(2), allowlist = rnd() < 0.6, haltAfter = rnd() < 0.5 ? 1 : 99, keep = 16 + pick(3) * 8, n = 220 + pick(120);
  const miners = Array.from({ length: nMiners }, (_, k) => '0x' + String(k + 1).padStart(2, '0').repeat(20));
  const bs = chainOf(n, { fills: (i) => (i * 7 + seed) % 4 });
  const ev = [];                                             // { t, kind, ... }
  const equivocator = haltAfter === 99 && nMiners - 1 >= threshold + 1 && rnd() < 0.5 ? miners[nMiners - 1] : null;
  for (const b of bs) {
    ev.push({ t: b.index + (rnd() < 0.15 ? 1 + rnd() * 2 : rnd() * 0.5), kind: 'announce', b });
    if (rnd() < 0.03) ev.push({ t: b.index + 3 + rnd() * 5, kind: 'announce', b });                      // announced again (a re-read)
    // how many may dissent and the batch still be final — one fewer with an equivocator in the set: its votes stop
    // counting on EVERY batch once it has signed twice, including earlier batches its vote had not yet arrived for
    const spare = nMiners - threshold - (equivocator ? 1 : 0);
    const dissenters = rnd() < 0.2 ? 1 + pick(Math.max(1, spare)) : 0;
    const order = [...miners].sort(() => rnd() - 0.5);
    order.forEach((m, k) => {
      if (m === equivocator && b.index % 37 === 5) {         // signs one root, then another: sticky, and it stops counting
        ev.push({ t: b.index + rnd(), kind: 'vote', v: voteOf(m, b) }, { t: b.index + 1 + rnd(), kind: 'vote', v: voteOf(m, b, { batchRoot: wrongRoot(b, 9), ok: false }) });
        return;
      }
      const at = b.index + (rnd() < 0.1 ? -1 - rnd() : rnd() * 12);
      let v;
      if (k < dissenters && k < spare) {
        const kind = pick(3);
        v = kind === 0 ? voteOf(m, b, { ok: false, why: 'op 3: signature does not recover' })                                   // flagged, roots equal
          : voteOf(m, b, { batchRoot: wrongRoot(b, kind === 1 ? 0 : k + 1), fillsRoot: fillsRootOfN(b.nf + 1, 500), ok: false, why: 'roots differ' });   // the same wrong root, or one of its own
      } else v = voteOf(m, b);
      ev.push({ t: at, kind: 'vote', v });
      if (rnd() < 0.12) ev.push({ t: at + rnd() * 6, kind: 'vote', v: { ...v } });                        // the same vote again
      if (rnd() < 0.04) ev.push({ t: at + 30 + rnd() * 40, kind: 'vote', v: { ...v } });                  // and long after it is final and pruned
    });
    if (rnd() < 0.05) ev.push({ t: b.index + rnd() * 3, kind: 'vote', v: voteOf('0x' + 'ee'.repeat(20), b) });   // a stranger
    if (rnd() < 0.02) ev.push({ t: b.index + rnd(), kind: 'vote', v: { index: 'x' } }, { t: b.index + rnd(), kind: 'vote', v: null });
  }
  ev.sort((a, b) => a.t - b.t);
  return { nMiners, threshold, miners: allowlist ? miners : null, haltAfter, keep, ev, n };
}
/// run one schedule through a tracker and write down everything it says
async function transcript(make, sc, extra = {}) {
  const out = [];
  const strip = (f) => { const { at, cause, bookHash, build, resolvedAt, ...rest } = f; return rest; };      // timestamps, and the evidence fields added on 2026-11-29
  const q = make({ threshold: sc.threshold, miners: sc.miners, haltAfter: sc.haltAfter, keep: sc.keep, verify: async (v) => String(v.miner).toLowerCase(),
    onFinal: (f) => out.push(['final', f.index, f.epoch, f.fills, f.batchRoot, f.votes, [...f.miners].sort(), f.finalSigs, f.batch]),
    onFork: (f) => out.push(['fork', strip(f)]), ...extra });
  for (const e of sc.ev) {
    if (e.kind === 'announce') out.push(['announce', e.b.index, q.announce(e.b).ok]);
    else out.push(['vote', e.v && e.v.index, e.v && e.v.miner, await q.vote(e.v)]);
    out.push([q.finalIndex, q.head, q.halted]);
  }
  const st = q.status();
  const standing = { threshold: st.threshold, finalIndex: st.finalIndex, head: st.head, halted: st.halted, forks: st.forks, resolvedForks: st.resolvedForks, lastFork: st.lastFork && strip(st.lastFork),
    equivocators: st.equivocators, tracked: st.tracked, pending: st.pending, batches: st.batches, votes: st.votes, dissents: st.dissents, dissentsAbsorbed: st.dissentsAbsorbed,
    stale: st.stale, unknown: st.unknown, bad: st.bad, finalized: st.finalized, forksResolved: st.forksResolved };
  const slots = []; for (let i = 0; i < sc.n; i++) slots.push(q.at(i));
  return { out, standing, slots, forks: q.forks().map(strip), dissents: q.dissents().map(strip), resolved: q.resolvedForks().map(strip), finalSigs: [sc.n - 1, sc.n - 5].map((i) => q.finalSigsOf(i)), st };
}

test('on a healthy shard the bounded tracker decides exactly what the tracker of 9079b4b decided: 80 random schedules, every return value, every onFinal, every fork', async () => {
  let finals = 0, forks = 0, resolved = 0, dissents = 0, equivocations = 0, stale = 0;
  for (let seed = 1; seed <= 80; seed++) {
    const sc = schedule(seed);
    const a = await transcript(createOldQuorum, sc);
    // `pending: 48` — a window the schedule's lateness (≤ ~45 batches for a late copy, ≤ ~15 for a first vote) stays
    // inside, so this is the bounded code path's NO-OP case being proven a no-op, not a tracker with the bound far away
    const b = await transcript(createQuorum, sc, { pending: 48 });
    const tag = `seed ${seed} (${sc.nMiners} miners, threshold ${sc.threshold}, ${sc.miners ? 'allowlist' : 'open'}, haltAfter ${sc.haltAfter}, keep ${sc.keep})`;
    assert.equal(b.st.dropped, 0, `${tag}: the schedule left the healthy regime (dropped)`); assert.equal(b.st.ahead, 0, tag); assert.equal(b.st.untracked, 0, tag); assert.equal(b.st.crowded, 0, tag);
    assert.deepEqual(b.out, a.out, `${tag}: the transcripts differ`);
    assert.deepEqual(b.standing, a.standing, `${tag}: the final standing differs`);
    assert.deepEqual(b.slots, a.slots, `${tag}: a slot differs`);
    assert.deepEqual(b.forks, a.forks, tag); assert.deepEqual(b.dissents, a.dissents, tag); assert.deepEqual(b.resolved, a.resolved, tag); assert.deepEqual(b.finalSigs, a.finalSigs, tag);
    finals += a.out.filter((x) => x[0] === 'final').length; forks += a.out.filter((x) => x[0] === 'fork').length; resolved += a.standing.forksResolved; dissents += a.standing.dissents; stale += a.standing.stale;
    equivocations += a.standing.equivocators.length;
  }
  // the schedules did what they claim: a pin over runs in which nothing happened would pin nothing
  const seen = { finals, forks, resolved, dissents, equivocations, stale };
  if (process.env.L3_TEST_VERBOSE) console.log('differential coverage', seen);
  assert.ok(finals > 15000 && forks > 100 && resolved > 50 && dissents > 2000 && equivocations > 5 && stale > 300, `thin coverage: ${JSON.stringify(seen)}`);
});

// ------------------------------------------------------------------------------------------- 2 · the bound
/// a shard two of whose three miners hold another book from batch `bad` on: every later batch gets its three votes,
/// one agreeing and two not — the live shape of the 14 halted shards
async function stuck(make, { n, bad = 5, extra = {} } = {}) {
  const recovered = { n: 0 };
  const q = make({ threshold: 2, miners: ['0xa', '0xb', '0xc'], keep: 64, verify: async (v) => { recovered.n++; return v.miner; }, ...extra });
  const bs = chainOf(n);
  for (const b of bs) {
    q.announce(b);
    await q.vote(voteOf('0xa', b));
    for (const m of ['0xb', '0xc']) await q.vote(b.index < bad ? voteOf(m, b) : voteOf(m, b, { batchRoot: wrongRoot(b, 1), ok: false, why: 'roots differ' }));
  }
  return { q, bs, recovered };
}

test('a halted quorum holds the first blocking slot and the newest window, not one slot per batch since the halt (it held 6,000 of 6,000; the engine held 233,712)', async () => {
  const N = 6000, PENDING = 512;
  const old = await stuck(createOldQuorum, { n: N });
  assert.equal(old.q.halted, true); assert.equal(old.q.finalIndex, 4);
  assert.ok(old.q.status().tracked >= N - 70, `the tracker of 9079b4b held ${old.q.status().tracked} slots — the leak this test is about`);

  const { q, bs, recovered } = await stuck(createQuorum, { n: N, extra: { pending: PENDING } });
  const st = q.status();
  assert.equal(q.halted, true); assert.equal(q.finalIndex, 4, 'the halt is the same halt');
  assert.ok(st.tracked <= 64 + 1 + PENDING, `still holding ${st.tracked} slots`);
  assert.equal(st.forks, old.q.status().forks, 'every fork is still COUNTED');
  assert.ok(q.forks().length <= 32 && st.forks > 256, 'and the list of them is bounded');
  // the slot finality is waiting on is the diagnosis, and it is still there with its votes
  assert.deepEqual(q.at(5), { index: 5, root: bs[5].batchRoot, final: false, agree: ['0xa'], dissent: ['0xb', '0xc'], votes: 3 });
  assert.deepEqual(st.pending[0], { index: 5, agree: 1, dissent: 2, has: true });
  // and so is what the miners say about the batches being sealed NOW
  assert.equal(q.at(N - 1).votes, 3); assert.equal(q.at(N - PENDING).votes, 3); assert.equal(q.at(N - PENDING - 1), null); assert.equal(q.at(6), null);
  assert.deepEqual(st.hole, { from: 6, to: N - 1 - PENDING, reached: false });
  assert.equal(st.dropped, N - 1 - PENDING - 5);
  // a vote for a dropped batch is refused BEFORE its signature is recovered, and opens no slot
  const before = recovered.n;
  const r = await q.vote(voteOf('0xa', bs[1000]));
  assert.equal(r.ok, false); assert.equal(r.untracked, true); assert.equal(recovered.n, before, 'a signature was recovered for a vote that is thrown away'); assert.equal(q.at(1000), null);
  assert.equal(q.announce(bs[1000]).untracked, true, 'a batch deep in the hole was brought back to sit there'); assert.equal(q.at(1000), null);
  // an equivocation on a CURRENT batch is still caught
  const eq = await q.vote(voteOf('0xa', bs[N - 1], { batchRoot: wrongRoot(bs[N - 1], 3), ok: false }));
  assert.equal(eq.why, 'equivocation');
});

test('a quorum that is not halted but waits on a batch nobody completes is bounded the same way, and finality stops AT the hole and says so', async () => {
  // no allowlist (a miner's own quorum): a dissent is always "absorbed", so nothing ever halts — it just waits
  const said = [];
  const q = createQuorum({ threshold: 2, keep: 16, pending: 100, verify: async (v) => v.miner, logger: (m) => said.push(m) });
  const bs = chainOf(400);
  for (const b of bs) { q.announce(b); if (b.index !== 3) { await q.vote(voteOf('0xa', b)); await q.vote(voteOf('0xb', b)); } }
  assert.equal(q.finalIndex, 2); assert.equal(q.halted, false);
  assert.ok(q.status().tracked <= 16 + 1 + 100, `holding ${q.status().tracked}`);
  assert.equal(said.filter((l) => /NO LONGER TRACKED/.test(l)).length, 1, 'said once, when the hole opened');
  // the batch it waited on arrives after all: finality moves through what is held and stands at the hole
  await q.vote(voteOf('0xa', bs[3])); await q.vote(voteOf('0xb', bs[3]));
  assert.equal(q.finalIndex, 3);
  assert.deepEqual(q.status().hole, { from: 4, to: 299, reached: true });
  // the FRONT of the hole can be refilled by a caller that re-reads the log: batches first, then their votes
  for (const b of bs.slice(4, 300)) q.announce(b);
  assert.equal(q.status().untracked, 296 - 100, 'only the next `pending` indices are taken back');
  for (const b of bs.slice(4, 104)) { await q.vote(voteOf('0xa', b)); await q.vote(voteOf('0xb', b)); }
  assert.equal(q.finalIndex, 103);
});

test('hold(): a replay in progress is not bounded — every batch since the last attestation is pending until its votes are read — and is bounded when it ends', async () => {
  const final = [];
  const q = createQuorum({ threshold: 2, keep: 16, pending: 64, verify: async (v) => v.miner, onFinal: (f) => final.push(f.index) });
  const bs = chainOf(3000);
  q.start(0); q.hold(true);
  for (const b of bs) q.announce(b);                                    // the rig's boot: the whole history first
  assert.equal(q.status().tracked, 3000); assert.equal(q.status().held, true);
  for (const b of bs.slice(0, 2500)) { await q.vote(voteOf('0xa', b)); await q.vote(voteOf('0xb', b)); }   // then the votes topic
  assert.equal(q.finalIndex, 2499, 'a boot with more pending than the window finalized nothing past it'); assert.equal(final.length, 2500);
  q.hold(false);
  assert.ok(q.status().tracked <= 16 + 1 + 64, `after the hold: ${q.status().tracked}`);
  assert.equal(q.status().hole.from, 2501);
  // the same boot WITHOUT the hold is the failure it exists to prevent
  const q2 = createQuorum({ threshold: 2, keep: 16, pending: 64, verify: async (v) => v.miner });
  q2.start(0); for (const b of bs) q2.announce(b);
  for (const b of bs.slice(0, 2500)) { await q2.vote(voteOf('0xa', b)); await q2.vote(voteOf('0xb', b)); }
  assert.equal(q2.finalIndex, 0);
});

/// More forks than the tracker holds the evidence of (FORK_KEEP, 256), each of which the quorum later SETTLES: four
/// miners, no allowlist, threshold 2. On every batch A agrees and B and C dissent with different roots ("miners
/// disagree with each other"); then D, which was down, catches up and agrees on every batch. The votes topic is
/// replayed in that order at every boot, under hold — so a tracker that counted the forks it no longer held, and
/// could not resolve them, halted for good on a shard whose every batch had two agreeing votes.
function manyForks(n, { dAgrees = () => true } = {}) {
  const miners = ['0x' + 'a1'.repeat(20), '0x' + 'b1'.repeat(20), '0x' + 'c1'.repeat(20), '0x' + 'd1'.repeat(20)];
  const bs = chainOf(n), ev = [];
  for (const b of bs) {
    ev.push({ kind: 'announce', b }, { kind: 'vote', v: voteOf(miners[0], b) });
    ev.push({ kind: 'vote', v: voteOf(miners[1], b, { batchRoot: wrongRoot(b, 1), ok: false, why: 'roots differ' }) });
    ev.push({ kind: 'vote', v: voteOf(miners[2], b, { batchRoot: wrongRoot(b, 2), ok: false, why: 'roots differ' }) });
  }
  for (const b of bs) if (dAgrees(b.index)) ev.push({ kind: 'vote', v: voteOf(miners[3], b) });
  return { threshold: 2, miners: null, haltAfter: 1, keep: 64, ev, n };
}
test('forks the tracker no longer holds the evidence of are still RESOLVED when their batch reaches the threshold: 300 settled forks finalize all 300 batches, as the tracker of 9079b4b did', async () => {
  const held = (make) => (o) => { const q = make(o); if (q.hold) q.hold(true); return q; };
  for (const [name, opts] of [['every batch settled', {}], ['some batches never settled', { dAgrees: (i) => i % 97 !== 60 }], ['the last one never settled', { dAgrees: (i) => i !== 299 }]]) {
    const sc = manyForks(300, opts);
    const a = await transcript(held(createOldQuorum), sc);
    const b = await transcript(held(createQuorum), sc);
    if (name === 'every batch settled') {
      assert.equal(a.standing.finalIndex, 299); assert.equal(a.standing.halted, false); assert.equal(a.standing.forksResolved, 300);
    } else assert.equal(a.standing.halted, true, `${name}: the reference should stay halted`);
    assert.deepEqual(b.standing, a.standing, `${name}: the final standing differs`);
    assert.deepEqual(b.out, a.out, `${name}: the transcripts differ`);
    assert.ok(b.st.forksEvidenceDropped > 0, `${name}: the schedule never let evidence go, so it proves nothing`);
  }
});
test('a fork whose evidence was let go still counts towards the halt until its own batch reaches the threshold, and then resolves like one that is held', async () => {
  const q = createQuorum({ threshold: 2, keep: 64, verify: async (v) => v.miner });
  q.hold(true);
  const sc = manyForks(300, { dAgrees: () => false });
  for (const e of sc.ev) { if (e.kind === 'announce') q.announce(e.b); else await q.vote(e.v); }
  assert.equal(q.status().forks, 300); assert.equal(q.halted, true); assert.equal(q.finalIndex, -1);
  // D agrees on every batch but 40 — one of whose forks is no longer held (the first 32 and the newest are)
  const bs = chainOf(300), D = '0x' + 'd1'.repeat(20);
  for (const b of bs) if (b.index !== 40) await q.vote(voteOf(D, b));
  assert.equal(q.status().forks, 1, 'exactly the fork at 40 is left'); assert.equal(q.halted, true); assert.equal(q.finalIndex, -1);
  await q.vote(voteOf(D, bs[40]));
  assert.equal(q.status().forks, 0); assert.equal(q.halted, false); assert.equal(q.finalIndex, 299);
  assert.equal(q.status().forksResolved, 300);
});

test('a vote far past the head is refused, cheaply, and says so; one miner cannot park votes at index 10^9, and an open quorum caps the signers of a batch', async () => {
  let recovered = 0;
  const q = createQuorum({ threshold: 2, keep: 16, pending: 32, maxVoters: 5, verify: async (v) => { recovered++; return v.miner; } });
  const bs = chainOf(200);
  q.start(100);                                                         // a miner resumed from a checkpoint at batch 99: nothing announced yet
  assert.equal((await q.vote(voteOf('0xa', bs[50]))).why, 'stale (that batch is pruned)');
  assert.equal((await q.vote(voteOf('0xa', bs[110]))).ok, true, 'a vote just ahead of the batches is what "votes before the batch" has always been');
  const far = await q.vote(voteOf('0xa', bs[160]));
  assert.equal(far.ahead, true); assert.match(far.why, /^ahead/); assert.equal(recovered, 1);
  assert.equal((await q.vote({ ...voteOf('0xa', bs[0]), index: 1e9 })).ahead, true);
  assert.equal(q.status().tracked, 1); assert.equal(q.status().ahead, 2);
  for (const b of bs.slice(100, 130)) q.announce(b);
  assert.equal((await q.vote(voteOf('0xa', bs[160]))).ok, true, 'and it is taken once the head has come within the window');
  // an open quorum: anyone who signs counts, but not any NUMBER of them on one batch
  for (let k = 0; k < 5; k++) assert.equal((await q.vote(voteOf(`0xf${k}`, bs[120], { batchRoot: wrongRoot(bs[120], k), ok: false }))).ok, true);
  assert.match((await q.vote(voteOf('0xf9', bs[120]))).why, /too many voters/);
  assert.equal(q.at(120).votes, 5);
});

// ------------------------------------------------------------------------------- 3 · the finality signature
const CHAIN = 46630, BOOK_L3 = '0x' + 'b3'.repeat(20), OTHER_BOOK = '0x' + 'b4'.repeat(20);
const finalDomain = BOOK_DOMAIN(CHAIN, BOOK_L3);
/// a vote signed for real, with its L3Final under `book` (null: none) for `fills` fills
async function signedVote(account, b, { book = BOOK_L3, fills = b.nf, tamper = null } = {}) {
  const v = voteOf(account.address.toLowerCase(), b, { fills, at: 1 });
  v.sig = await signDigest(account, voteDigestOf(v));
  if (book) {
    v.final = { book, chainId: CHAIN, shardId: shardId(b.shard), index: b.index, batchRoot: b.batchRoot, prevRoot: b.prevRoot, fillsRoot: b.fillsRoot, fills };
    v.finalSig = await signL3Final(account, BOOK_DOMAIN(CHAIN, book), v.final);
  }
  return tamper ? tamper(v) : v;
}

test('finalDigestOf is RollaBookL3.finalDigest: byte for byte viem\'s hashTypedData over L3_FINAL_TYPES', () => {
  for (const [i, b] of chainOf(6, { fills: (k) => k * 3 }).entries()) {
    const a = { shardId: shardId(b.shard), index: b.index + i * 1e6, batchRoot: b.batchRoot, prevRoot: b.prevRoot, fillsRoot: b.fillsRoot, fills: b.nf };
    assert.equal(finalDigestOf(finalDomain, a), hashTypedData({ domain: finalDomain, types: L3_FINAL_TYPES, primaryType: 'L3Final', message: l3FinalMessage(a) }));
  }
  assert.equal(NO_FILLS_ROOT, fillsRootOfN(0));
});

test('a finalSig for another book, for another fill count, or mangled is counted and never handed to attest; the vote still counts towards finality', async () => {
  const [A, B, C] = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey()));
  const allow = [A, B, C].map((x) => x.address);
  const [b0, b1, b2, b3] = chainOf(4, { fills: (i) => [2, 3, 0, 1][i] });
  for (const mode of ['in this thread', 'in the pool']) {
    const verifier = mode === 'in the pool' ? createVerifier({ domain: finalDomain, workers: 1 }) : null;
    try {
      const finals = [];
      const q = createQuorum({ threshold: 2, miners: allow, finalDomain, verifier, onFinal: (f) => finals.push(f) });
      // batch 0 — miner A is still configured for the book of the last version (a stale PREDICT_BOOK_L3)
      q.announce(b0);
      await q.vote(await signedVote(A, b0, { book: OTHER_BOOK }));
      await q.vote(await signedVote(B, b0));
      assert.equal(q.finalIndex, 0, `${mode}: a vote with a bad finalSig stopped counting towards finality`);
      assert.deepEqual(finals[0].miners.sort(), [A, B].map((x) => x.address.toLowerCase()).sort());
      assert.deepEqual(finals[0].finalSigs.map((x) => x.miner), [B.address.toLowerCase()], `${mode}: the wrong-book signature was handed to attest`);
      assert.equal(q.status().badFinalSig, 1);
      await q.vote(await signedVote(C, b0));                               // the third miner completes the set, later
      const now = q.finalSigsOf(0);
      assert.deepEqual(now.sigs.map((x) => x.miner), [B, C].map((x) => x.address.toLowerCase()).sort()); assert.equal(now.fills, 2);
      // every signature handed over recovers to its miner over the Final the engine will send (root.js finalOf)
      const { recoverTypedDataAddress } = await import('viem');
      for (const s of now.sigs) assert.equal((await recoverTypedDataAddress({ domain: finalDomain, types: L3_FINAL_TYPES, primaryType: 'L3Final', message: l3FinalMessage({ shardId: shardId(SHARD), index: 0, batchRoot: b0.batchRoot, prevRoot: b0.prevRoot, fillsRoot: b0.fillsRoot, fills: now.fills }), signature: s.sig })).toLowerCase(), s.miner);

      // batch 1 — the count is told at announce (the rig sealed it): a vote signed over another count is refused by name
      q.announce(b1, { fills: 3 });
      await q.vote(await signedVote(A, b1, { book: BOOK_L3, fills: 4 }));    // validly signed, over the wrong number
      await q.vote(await signedVote(B, b1));
      assert.equal(q.finalIndex, 1); assert.deepEqual(q.finalSigsOf(1).sigs.map((x) => x.miner), [B.address.toLowerCase()]); assert.equal(q.finalSigsOf(1).fills, 3);
      assert.equal(q.status().badFills, 1);

      // batch 2 — no fills: the empty fillsRoot gives the count away, nobody has to say it
      q.announce(b2);
      await q.vote(await signedVote(A, b2, { fills: 0 }));
      await q.vote(await signedVote(B, b2, { fills: 0, tamper: (v) => ({ ...v, fills: 7 }) }));   // the unsigned field altered in flight
      assert.equal(q.finalIndex, 2); assert.equal(q.finalSigsOf(2).fills, 0); assert.deepEqual(q.finalSigsOf(2).sigs.map((x) => x.miner), [A.address.toLowerCase()]);
      assert.equal(q.status().badFills, 2);

      // batch 3 — count unknown to the quorum, one miner signs over a number of its own: the count two verified signatures agree on wins
      await q.vote(await signedVote(A, b3, { fills: 9 }));                  // before the batch: judged when it is announced
      q.announce(b3);
      assert.equal(q.finalSigsOf(3).fills, 9, 'alone, its count is all there is');
      await q.vote(await signedVote(B, b3)); await q.vote(await signedVote(C, b3));
      assert.equal(q.finalIndex, 3); assert.equal(q.finalSigsOf(3).fills, 1);
      assert.deepEqual(q.finalSigsOf(3).sigs.map((x) => x.miner), [B, C].map((x) => x.address.toLowerCase()).sort());
      // a mangled signature: right length, wrong bytes
      const b4 = { ...chainOf(5, { fills: (i) => [2, 3, 0, 1, 1][i] })[4] };
      q.announce(b4);
      await q.vote(await signedVote(A, b4, { tamper: (v) => ({ ...v, finalSig: v.finalSig.slice(0, 20) + (v.finalSig[20] === 'a' ? 'b' : 'a') + v.finalSig.slice(21) }) }));
      assert.equal(q.finalSigsOf(4).sigs.length, 0); assert.equal(q.status().badFinalSig, 2);
      assert.equal(q.status().finalityChecked, true);
    } finally { if (verifier) await verifier.close(); }
  }
});

test('the tracker of 9079b4b hands the wrong-book signature on (the attest revert); without a finalDomain the new one still does, as a miner\'s own quorum may', async () => {
  const [A, B] = [0, 1].map(() => privateKeyToAccount(generatePrivateKey()));
  const [b0] = chainOf(1, { fills: () => 2 });
  for (const make of [createOldQuorum, createQuorum]) {
    const q = make({ threshold: 2 });
    q.announce(b0);
    await q.vote(await signedVote(A, b0, { book: OTHER_BOOK })); await q.vote(await signedVote(B, b0));
    assert.equal(q.finalSigsOf(0).sigs.length, 2);
  }
});

test('a published copy of a vote cannot replace the stored one — not its finalSig, not its fill count — but may bring a finality signature where none is held', async () => {
  const [A, B, C] = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey()));
  const [b0, b1] = chainOf(2, { fills: () => 2 });
  const good = await signedVote(A, b0), goodB = await signedVote(B, b0);
  const forged = { ...good, fills: 5, finalSig: (await signedVote(C, b0)).finalSig, final: { ...good.final, book: OTHER_BOOK } };   // A's vote, signature intact, the unsigned half swapped
  // (a) checked: the stored good one stays whatever arrives
  const q = createQuorum({ threshold: 2, finalDomain });
  q.announce(b0); await q.vote(good); await q.vote(goodB);
  const before = JSON.stringify(q.finalSigsOf(0));
  assert.equal((await q.vote(forged)).ok, true, 'it is a valid vote of A — a copy');
  assert.equal(JSON.stringify(q.finalSigsOf(0)), before, 'the copy replaced the stored vote');
  assert.equal(q.status().badFinalSig, 0, 'a good one is held, so the copy\'s was not even recovered');
  // (b) checked, the other order: the forgery lands first, and the real one still gets through
  const q2 = createQuorum({ threshold: 2, finalDomain });
  q2.announce(b0); await q2.vote(forged); await q2.vote(goodB);
  assert.deepEqual(q2.finalSigsOf(0).sigs.map((x) => x.miner), [B.address.toLowerCase()]);
  await q2.vote(good);
  assert.equal(JSON.stringify(q2.finalSigsOf(0)), before, 'a good finality signature could not take the place of a bad one');
  // (c) a vote sent without a finalSig (PREDICT_BOOK_L3 unset), then again with one
  const q3 = createQuorum({ threshold: 2, finalDomain });
  q3.announce(b1);
  const bare = await signedVote(A, b1, { book: null }), full = await signedVote(A, b1);
  await q3.vote(bare); assert.equal(q3.finalSigsOf(1).sigs.length, 0);
  await q3.vote(full); assert.equal(q3.finalSigsOf(1).sigs.length, 1);
  // (d) unchecked (no finalDomain): the old tracker took the copy's word; the first vote now stands
  const old = createOldQuorum({ threshold: 2 }); old.announce(b0); await old.vote(good); await old.vote(goodB); await old.vote(forged);
  assert.equal(old.finalSigsOf(0).sigs.find((x) => x.miner === A.address.toLowerCase()).sig, forged.finalSig, 'the reference no longer shows the fault this pins');
  const q4 = createQuorum({ threshold: 2 }); q4.announce(b0); await q4.vote(good); await q4.vote(goodB); await q4.vote(forged);
  assert.equal(q4.finalSigsOf(0).sigs.find((x) => x.miner === A.address.toLowerCase()).sig, good.finalSig);
  assert.equal(q4.finalSigsOf(0).fills, 2);
});

// --------------------------------------------------------------------------------------- 4 · why it dissents
test('a dissent is classified from its two sides — ordersRoot, fillsRoot, bookHash, prevRoot, signature, malformed — counted by class, and kept with the miner\'s bookHash and build', async () => {
  const bs = chainOf(8);
  const b = bs[3];                                                        // an epoch boundary: it carries a bookHash
  assert.notEqual(b.bookHash, ZERO32);
  const other = fillLeaf({ ...FILL, seq: 424242 });
  const cases = {
    ordersRoot: voteOf('0xb', b, { ordersRoot: other, fillsRoot: other, batchRoot: other, ok: false, why: 'roots differ' }),   // other ops: everything downstream differs too
    fillsRoot: voteOf('0xb', b, { fillsRoot: other, bookHash: other, batchRoot: other, ok: false, why: 'roots differ' }),
    bookHash: voteOf('0xb', b, { bookHash: other, batchRoot: other, ok: false, why: 'roots differ' }),
    prevRoot: voteOf('0xb', b, { ok: false, why: `prevRoot ${b.prevRoot} does not follow ${other}` }),
    signature: voteOf('0xb', b, { ok: false, why: 'op 3: signature does not recover' }),
    malformed: voteOf('0xb', b, { ok: false, why: 'malformed batch: op 2: order.price is not a number' }),
    header: voteOf('0xb', b, { batchRoot: other, ok: false, why: 'roots differ' }),
    flagged: voteOf('0xb', b, { ok: false, why: 'something a newer build says' }),
  };
  for (const [want, v] of Object.entries(cases)) assert.equal(dissentCause(v, b), want);
  const q = createQuorum({ threshold: 2, miners: ['0xa', '0xb', '0xc'], verify: async (v) => v.miner });
  for (const x of bs) q.announce(x);
  await q.vote(voteOf('0xb', bs[3], { ...cases.bookHash, build: 'rolla-miner@1.4.2' }));
  await q.vote(voteOf('0xb', bs[4], { fillsRoot: other, batchRoot: other, ok: false, why: 'roots differ' }));   // a vote from a build that says neither `cause` nor `build`
  const [d3, d4] = q.dissents();
  assert.equal(d3.cause, 'bookHash'); assert.equal(d3.bookHash, other); assert.equal(d3.build, 'rolla-miner@1.4.2');
  assert.equal(d4.cause, 'fillsRoot'); assert.equal(d4.build, null);
  assert.deepEqual(q.status().dissentsBy, { bookHash: 1, fillsRoot: 1 });
});

// ------------------------------------------------------------------------------------- 5 · the hop stamps
// miner.js stamps every vote it sends with t6 (the batch handed to it) and t7 (the vote handed to the log), unsigned,
// in µs of its own clock; the quorum stamps each agreeing vote's first arrival (rx) on its own, and onFinal hands
// them over in arrival order — the threshold-th is the deciding vote (docs/L3-SCORECARD.md, the multi-host section).
test('onFinal carries the agreeing votes\' hop stamps in arrival order; a copy is not re-stamped; a fleet without stamps gets null and an unchanged decision', async () => {
  const [b0, b1] = chainOf(2);
  const finals = [];
  const q = createQuorum({ threshold: 2, miners: ['0xa', '0xb', '0xc'], verify: async (v) => v.miner, onFinal: (f) => finals.push(f) });
  q.announce(b0); q.announce(b1);
  const T = 1_800_000_000_000_000;
  await q.vote(voteOf('0xb', b0, { t6: T + 10, tq: T + 300, t7: T + 900 }));
  await q.vote(voteOf('0xb', b0, { t6: T + 11, tq: T + 301, t7: T + 901 }));                 // a resend: same signed statement
  await q.vote(voteOf('0xc', b0, { t6: T + 5, t7: T + 400, t9: 'x' }));
  assert.equal(finals.length, 1);
  const s = finals[0].stamps;
  assert.deepEqual(s.map((x) => [x.miner, x.t6, x.tq, x.t7]), [['0xb', T + 10, T + 300, T + 900], ['0xc', T + 5, null, T + 400]], 'arrival order, the first copy\'s stamps (tq when the miner sent one)');
  assert.ok(s.every((x) => Number.isSafeInteger(x.rx) && x.rx > 1.6e15) && s[0].rx <= s[1].rx);
  assert.equal(q.status().stamped, 2);
  // unstamped votes, and garbage where a stamp should be: no stamps, and the batch finalizes all the same
  await q.vote(voteOf('0xa', b1)); await q.vote(voteOf('0xc', b1, { t6: -4, t7: 'soon' }));
  assert.equal(finals.length, 2); assert.equal(finals[1].stamps, null);
  // a stamp is outside the vote digest (it rides the wire beside the signature)
  assert.equal(voteDigestOf(voteOf('0xa', b0, { t6: T, tq: T, t7: T + 1 })), voteDigestOf(voteOf('0xa', b0)));
});
