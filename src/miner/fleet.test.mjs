// node --test engine/l3/miner/fleet.test.mjs — the multi-shard fleet member: the shard list behind /v1/l3/markets,
// reconciling miners against a static list plus a moving engine list, a failed poll that changes nothing, the
// combined health, and a real miner per shard over a FileLog (two shards sequenced, both mined by one fleet).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createFleet, parseShards, shardsOfMarkets } from './fleet.js';
import { createFileLog, ordersTopic } from './log.js';
import { createMiner } from './miner.js';
import { createVerifier } from './verify.js';
import { batchRootOf, ZERO32, ordersRootOf, fillsRootOf } from './merkle.js';
import { signDigest } from './verify.js';
import { BOOK_DOMAIN } from '../desk.js';

const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3-fleet-${tag}-`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 3000) => { const t = Date.now(); while (!f()) { if (Date.now() - t > ms) throw new Error('timeout'); await sleep(10); } };

test('parseShards and shardsOfMarkets name shards the way the sequencer does', () => {
  assert.deepEqual(parseShards(' 13805, 13839,,13805 '), ['13805', '13839']);
  assert.deepEqual(parseShards(''), []); assert.deepEqual(parseShards(undefined), []);
  const markets = [{ market: 13884, outcome: 0 }, { market: 9784, outcome: 0 }, { market: 13884, outcome: 1 }, { market: 'x' }, null, { id: 7 }];
  assert.deepEqual(shardsOfMarkets(markets), ['7', '9784', '13884']);                                       // a market is one shard whatever its books
  assert.deepEqual(shardsOfMarkets(markets, { byOutcome: true }), ['7-0', '9784-0', '13884-0', '13884-1']);  // L3_SHARD_BY=outcome: a shard per book
  assert.deepEqual(shardsOfMarkets(undefined), []); assert.deepEqual(shardsOfMarkets('nope'), []);
});

test('shard generations: a row naming its shard is followed when it is a generation of the market\'s OWN base; a foreign or malformed one falls back to the legacy name', () => {
  const rows = [{ market: 19102, outcome: 0, shard: '19102.g2' }, { market: 19102, outcome: 1, shard: '19102.g2' }, { market: 20105, outcome: 0 }, { market: 19260, outcome: 0, shard: '19261.g2' },
    { market: 19261, outcome: 0, shard: '19261.g1' }, { market: 7, outcome: 0, shard: 7 }, { market: 8, outcome: 0, shard: '8' }];
  assert.deepEqual(shardsOfMarkets(rows), ['7', '8', '19102.g2', '19260', '19261', '20105']);
  // by outcome: the engine names `market-outcome.gN`; since the per-market layout (§7.8) a market-wide name of the row's
  // own market is followed too (an engine whose markets mix the layouts), but never another outcome's base
  assert.deepEqual(shardsOfMarkets([{ market: 5, outcome: 1, shard: '5-1.g3' }, { market: 5, outcome: 0, shard: '5.g2' }], { byOutcome: true }), ['5-1.g3', '5.g2']);
  assert.deepEqual(shardsOfMarkets([{ market: 5, outcome: 0, shard: '5-1.g3' }], { byOutcome: true }), ['5-0']);
});

test('per-market layout (§7.8): a row naming its OWN outcome shard is followed whatever byOutcome says; another outcome\'s or another market\'s is not', () => {
  const rows = [{ market: 19102, outcome: 0, shard: '19102-0.g2' }, { market: 19102, outcome: 1, shard: '19102-1.g2' }, { market: 20105, outcome: 0, shard: '20105' },
    { market: 300, outcome: 0, shard: '300-0' }, { market: 300, outcome: 1, shard: '300-1' },               // created with the outcome layout: generation 1
    { market: 9, outcome: 0, shard: '9-1.g2' }, { market: 10, outcome: 1, shard: '11-1.g2' }];               // the wrong outcome, the wrong market
  assert.deepEqual(shardsOfMarkets(rows), ['9', '10', '300-0', '300-1', '19102-0.g2', '19102-1.g2', '20105']);
  assert.deepEqual(shardsOfMarkets(rows, { byOutcome: true }), ['9-0', '10-1', '300-0', '300-1', '19102-0.g2', '19102-1.g2', '20105']);
});

test('shard generations: the engine re-anchors a market — the fleet starts `<base>.g2` at the next poll and lets the sealed generation go', async () => {
  const { make } = fakeMiners(); const made = new Map();
  let answer = { markets: [{ market: 19102, outcome: 0, shard: '19102', gen: 1 }, { market: 20105, outcome: 0 }] };
  const fleet = createFleet({ newMiner: (s) => { const m = make(s); made.set(s, m); return m; }, engineUrl: 'http://engine.test', pollMs: 0, stopAfter: 1, fetchImpl: async () => ({ ok: true, json: async () => answer }), logger: () => {} });
  await fleet.start();
  assert.deepEqual(fleet.shards().sort(), ['19102', '20105']);
  answer = { markets: [{ market: 19102, outcome: 0, shard: '19102.g2', gen: 2 }, { market: 20105, outcome: 0 }] };
  await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['19102.g2', '20105']); assert.ok(made.get('19102').stopped); assert.ok(made.get('19102.g2').started);
  await fleet.stop();
});

/// a fake miner that records its life and answers status() like miner.js does
const fakeMiners = () => {
  const log = [];
  const make = (shard, st = {}) => {
    const m = { shard, started: false, stopped: false, s: { index: -1, epoch: 0, offset: -1, stalled: null, batches: 0, votes: 0, dissents: 0, resting: 0, lagSeconds: -1, votesPending: 0, voteFailures: 0, voteRetried: 0, errors: 0, ...st },
      async start() { m.started = true; log.push(`start ${shard}`); }, async stop() { m.stopped = true; log.push(`stop ${shard}`); }, status: () => ({ shard, ...m.s }), get stalled() { return m.s.stalled; }, quorum: { finalIndex: -1, halted: false } };
    return m;
  };
  return { log, make };
};

test('the fleet mines the static list plus what the engine lists, stops what is absent from 3 good polls, and keeps the last answer on a failed, empty or unloaded poll', async () => {
  const { log, make } = fakeMiners(); const made = new Map();
  let answer = { markets: [{ market: 100, outcome: 0 }, { market: 100, outcome: 1 }, { market: 200, outcome: 0 }] }; let fail = false; let polls = 0;
  const fetchImpl = async (url) => { polls++; assert.match(url, /\/v1\/l3\/markets$/); if (fail) throw new Error('ECONNREFUSED'); return { ok: true, json: async () => answer }; };
  const fleet = createFleet({ newMiner: (s) => { const m = make(s); made.set(s, m); return m; }, static: ['7'], engineUrl: 'http://engine.test/', pollMs: 0, fetchImpl, logger: () => {} });
  await fleet.start();
  assert.deepEqual(fleet.shards().sort(), ['100', '200', '7']);
  assert.equal(fleet.status().engine.url, 'http://engine.test');
  assert.deepEqual(fleet.status().engine.listed, ['100', '200']);
  // the engine drops 200 and adds 300: 300 starts at once, 200 stays until it has been absent from 3 good polls
  answer = { markets: [{ market: 100, outcome: 0 }, { market: 300, outcome: 0 }] };
  await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['100', '200', '300', '7']);
  assert.ok(made.get('300').started && !made.get('200').stopped);
  assert.equal(fleet.status().shards['200'].missingPolls, 1);
  // the engine is unreachable: nothing changes, the error is counted and named, and absence is not counted
  fail = true; await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['100', '200', '300', '7']);
  assert.equal(fleet.status().engine.pollErrors, 1); assert.match(fleet.status().engine.lastPollError, /ECONNREFUSED/);
  assert.equal(fleet.status().shards['200'].missingPolls, 1);
  // the engine ANSWERS an empty list, then one taken with its market cache unloaded (2026-11-28: a booting engine's
  // answers stopped live shards and started hundreds of dead ones): both keep the last good list, neither counts
  fail = false; answer = { markets: [] }; await fleet.reconcile();
  answer = { loaded: 0, markets: [{ market: 100 }, ...Array.from({ length: 40 }, (_, i) => ({ market: 5000 + i }))] }; await fleet.reconcile();
  answer = { markets: 'nope' }; await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['100', '200', '300', '7']);
  assert.equal(fleet.status().engine.badPolls, 3); assert.match(fleet.status().engine.lastBadPoll.why, /no markets list/);
  assert.equal(fleet.status().engine.pollErrors, 1);
  assert.deepEqual(fleet.status().engine.listed, ['100', '300']);
  assert.equal(fleet.status().shards['200'].missingPolls, 1);
  // two more good polls without 200: the third lets it go
  answer = { loaded: 12, markets: [{ market: 100, outcome: 0 }, { market: 300, outcome: 0 }] };
  await fleet.reconcile(); assert.ok(fleet.shards().includes('200'));
  await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['100', '300', '7']); assert.ok(made.get('200').stopped);
  // a sighting clears the count: 300 missing once, listed again, missing twice more — still running
  answer = { markets: [{ market: 100 }] }; await fleet.reconcile();
  answer = { markets: [{ market: 100 }, { market: 300 }] }; await fleet.reconcile();
  answer = { markets: [{ market: 100 }] }; await fleet.reconcile(); await fleet.reconcile();
  assert.deepEqual(fleet.shards().sort(), ['100', '300', '7'], 'absences that were not in a row');
  await fleet.stop();
  assert.ok(made.get('7').stopped && made.get('100').stopped && made.get('300').stopped);
  assert.equal(polls, 12);
  assert.deepEqual(log.filter((l) => l.startsWith('start')).sort(), ['start 100', 'start 200', 'start 300', 'start 7']);
});

test('the fleet of 9079b4b obeyed every answer: a partial list stopped live shards, an unloaded one started every book (the old rule, pinned by stopAfter 1 and no cap)', async () => {
  // what the new defaults replace, shown with the knobs that reproduce the old behaviour: stopAfter 1 and maxStarts 0
  // (no cap) and an unloaded answer accepted — one booting-engine poll then moves the whole fleet
  const { make } = fakeMiners();
  let answer = { markets: [{ market: 1 }, { market: 2 }, { market: 3 }] };
  const fleet = createFleet({ newMiner: (s) => make(s), engineUrl: 'http://e', pollMs: 0, logger: () => {}, stopAfter: 1, maxStarts: 0, acceptUnloaded: true, fetchImpl: async () => ({ ok: true, json: async () => answer }) });
  await fleet.start();
  answer = { markets: [{ market: 1 }] }; await fleet.reconcile();
  assert.deepEqual(fleet.shards(), ['1'], 'one partial answer stopped two live shards');
  answer = { loaded: 0, markets: Array.from({ length: 50 }, (_, i) => ({ market: 100 + i })) }; await fleet.reconcile();
  assert.equal(fleet.shards().length, 50, 'and one unloaded answer started fifty dead ones');
  await fleet.stop();
});

test('new shard starts per poll are capped; the rest start on the following polls; static shards are never held back', async () => {
  const { make } = fakeMiners();
  const many = Array.from({ length: 40 }, (_, i) => ({ market: 9000 + i }));
  const fleet = createFleet({ newMiner: (s) => make(s), static: ['1', '2'], engineUrl: 'http://e', pollMs: 0, logger: () => {}, maxStarts: 16, fetchImpl: async () => ({ ok: true, json: async () => ({ markets: many }) }) });
  await fleet.start();
  assert.equal(fleet.shards().length, 18, '2 static + the first 16 listed');
  assert.equal(fleet.status().engine.startsDeferred, 24);
  await fleet.reconcile(); assert.equal(fleet.shards().length, 34);
  await fleet.reconcile(); assert.equal(fleet.shards().length, 42);
  assert.equal(fleet.status().engine.maxStarts, 16);
  await fleet.stop();
});

test('a stalled shard is re-armed with backoff — stopped and started again — and a clean run resets the backoff', async () => {
  const { log, make } = fakeMiners(); const made = []; let t = 1_000_000;
  const fleet = createFleet({ newMiner: (s) => { const m = make(s); made.push(m); return m; }, static: ['a', 'b'], logger: () => {}, now: () => t, rearmMs: 1000, rearmMaxMs: 4000, rearmCheckMs: 3600000 });
  await fleet.start();
  const cur = () => made.filter((m) => m.shard === 'a').at(-1);
  cur().s.stalled = 'the log skipped from 3 to 5';
  await fleet.rearmPass();                                 // the stall is seen: a wait is armed, nothing restarted yet
  assert.equal(made.filter((m) => m.shard === 'a').length, 1);
  assert.ok(fleet.status().shards.a.nextRearmAt);
  t += 999; await fleet.rearmPass(); assert.equal(made.filter((m) => m.shard === 'a').length, 1, 'not before its wait');
  t += 1; await fleet.rearmPass();
  assert.equal(made.filter((m) => m.shard === 'a').length, 2, 're-armed: a fresh miner for the shard');
  assert.ok(made[0].stopped && cur().started); assert.equal(fleet.status().rearms, 1); assert.equal(fleet.status().shards.a.rearms, 1);
  // it stalls again: the wait doubles (2 s), then doubles again (4 s, the max), and stays at the max
  const waits = [];
  for (let k = 0; k < 3; k++) {
    cur().s.stalled = 'the log skipped again'; await fleet.rearmPass();
    const at = Date.parse(fleet.status().shards.a.nextRearmAt); waits.push(at - t); t = at; await fleet.rearmPass();
  }
  assert.deepEqual(waits, [2000, 4000, 4000]);
  assert.equal(fleet.status().rearms, 4);
  // b never stalled and was never touched
  assert.equal(made.filter((m) => m.shard === 'b').length, 1);
  // a long clean run forgets the backoff: the next stall waits the base again
  await fleet.rearmPass(); t += 3600000; await fleet.rearmPass();
  cur().s.stalled = 'once more'; await fleet.rearmPass();
  assert.equal(Date.parse(fleet.status().shards.a.nextRearmAt) - t, 1000);
  await fleet.stop();
  assert.ok(log.includes('stop a') && log.filter((l) => l === 'start a').length === 5);
});

test('/livez is 200 once the fleet has started whatever the soundness; /healthz is the soundness report and may be 503; status says why a shard dissents and which build runs', async () => {
  const { make } = fakeMiners(); const miners = new Map();
  const fleet = createFleet({ newMiner: (s) => { const m = make(s); miners.set(s, m); return m; }, static: ['a'], logger: () => {}, build: 'abc1234' });
  assert.equal(fleet.live().ok, false, 'not started: not live');
  await fleet.start();
  miners.get('a').s.lastVote = { index: 9, ok: false, why: 'roots differ', cause: 'fillsRoot' };
  miners.get('a').s.dissentsBy = { fillsRoot: 1 };
  const server = fleet.serve(0, '127.0.0.1'); await new Promise((r) => server.once('listening', r));
  const port = server.address().port;
  try {
    const live = await fetch(`http://127.0.0.1:${port}/livez`); assert.equal(live.status, 200);
    const lj = await live.json(); assert.equal(lj.ok, true); assert.equal(lj.build, 'abc1234');
    const health = await fetch(`http://127.0.0.1:${port}/healthz`); assert.equal(health.status, 503, 'the soundness report answers 503 for a disagreeing shard');
    const hj = await health.json();
    assert.equal(hj.build, 'abc1234'); assert.equal(hj.shards.a.cause, 'fillsRoot'); assert.deepEqual(hj.shards.a.dissentsBy, { fillsRoot: 1 });
    assert.match(fleet.metricsText(), /rolla_l3_build_info\{miner="",build="abc1234"\} 1/);
  } finally { server.close(); await fleet.stop(); }
  assert.equal(fleet.live().ok, false, 'stopping is not live');
});

test('health: starting is not broken, an idle shard is fine, a dissent it recovered from is fine; disagreeing now, a stall or a vote backlog is not; a miner that fails to start is retried', async () => {
  const { make } = fakeMiners(); const miners = new Map(); let boom = true;
  const fleet = createFleet({ newMiner: (s) => { if (s === 'bad' && boom) throw new Error('no leader yet'); const m = make(s); miners.set(s, m); return m; }, static: ['a', 'b', 'bad'], logger: () => {} });
  assert.equal(fleet.healthy(), false);                                   // not started: we do not know what to mine yet
  await fleet.start();
  assert.deepEqual(fleet.shards().sort(), ['a', 'b']);
  assert.equal(fleet.stats.startFailures, 1);
  assert.equal(fleet.healthy(), true);                                    // idle (lagSeconds -1, no batches) is healthy
  boom = false; await fleet.reconcile();                                  // the next pass picks the failed shard up
  assert.deepEqual(fleet.shards().sort(), ['a', 'b', 'bad']);
  miners.get('a').s.lagSeconds = 7200; assert.equal(fleet.healthy(), true, 'a quiet shard is not ill health');
  // A dissent in the PAST is not ill health. The test used to be the cumulative counter, so one dissent ever marked
  // the shard unhealthy for the life of the process — and after the volumes filled on 2026-11-11 every shard that
  // had replayed a truncated journal carried one, so the fleet could never report healthy again however well it ran.
  miners.get('a').s.dissents = 1; assert.equal(fleet.healthy(), true, 'a dissent it has since recovered from');
  assert.equal(fleet.status().shards.a.dissents, 1, 'still reported, just not a verdict');
  // disagreeing with the sequencer about the batch it just processed IS
  miners.get('a').s.lastVote = { index: 9, ok: false };
  assert.equal(fleet.healthy(), false); assert.equal(fleet.status().shards.a.ok, false); assert.equal(fleet.status().shards.a.disagreeing, true);
  miners.get('a').s.lastVote = { index: 10, ok: true }; miners.get('a').s.dissents = 0;
  assert.equal(fleet.healthy(), true, 'it agrees again');
  miners.get('b').s.stalled = 'the log skipped from 3 to 5'; assert.equal(fleet.healthy(), false); miners.get('b').s.stalled = null;
  miners.get('b').s.voteFailures = 3; miners.get('b').s.voteRetried = 1; assert.equal(fleet.healthy(), false); assert.equal(fleet.status().shards.b.voteBacklog, 2);
  miners.get('b').s.voteRetried = 3; assert.equal(fleet.healthy(), true);
  const text = fleet.metricsText();
  assert.match(text, /rolla_l3_fleet_shards\{miner=""\} 3/); assert.match(text, /rolla_l3_index\{shard="a",miner=""\} -1/); assert.match(text, /rolla_l3_fleet_start_failures_total\{miner=""\} 1/);
  await fleet.stop();
  assert.equal(fleet.shards().length, 0);
});

test('one fleet, two shards, real miners over a FileLog: each shard is replayed by its own book and voted on, both healthy', async () => {
  const dir = tmp('two'); const log = createFileLog({ dir: path.join(dir, 'log') });
  const seqKey = generatePrivateKey(); const seq = privateKeyToAccount(seqKey);
  const account = privateKeyToAccount(generatePrivateKey());
  const domain = BOOK_DOMAIN(46630, '0x' + '11'.repeat(20));
  const verifier = createVerifier({ domain, workers: 0 });
  const fleet = createFleet({
    static: ['41', '42'], address: account.address, logger: () => {},
    newMiner: (shard) => createMiner({ shard, log, account, domain, dir: path.join(dir, 'journal'), verifier, sequencers: [seq.address], threshold: 1, watchVotes: true, env: { CHAIN_ID: '46630' }, logger: () => {} }),
  });
  await fleet.start();
  assert.deepEqual(fleet.shards().sort(), ['41', '42']);
  // an empty batch per shard, sealed by the allowed sequencer (no orders: nothing to verify, the roots are of the empty lists)
  const last = {};   // shard → the previous batchRoot: a batch chains to it (the miner dissents on a broken chain)
  const seal = async (shard, index) => {
    const b = { shard, epoch: 0, index, seqFrom: 0, seqTo: 0, prevRoot: last[shard] || ZERO32, ordersRoot: ordersRootOf([]), fillsRoot: fillsRootOf([]), bookHash: ZERO32, ops: [] };
    b.batchRoot = batchRootOf(b); b.sig = await signDigest(seq, b.batchRoot); last[shard] = b.batchRoot;
    await log.append(ordersTopic(shard), b);
  };
  await seal('41', 0); await seal('42', 0); await seal('42', 1);
  await until(() => fleet.status().shards['41']?.index === 0 && fleet.status().shards['42']?.index === 1, 5000);
  const s = fleet.status();
  assert.equal(s.ok, true, JSON.stringify(s.shards)); assert.equal(s.shards['41'].votes, 1); assert.equal(s.shards['42'].votes, 2); assert.equal(s.shards['42'].dissents, 0);
  await until(() => fleet.status().shards['42']?.finalIndex === 1, 5000);   // its own votes reach its own quorum (threshold 1)
  // A batch from a STRANGER is not a batch: it is ignored and counted, and the shard goes on with the sequencer's next.
  // It used to stall the shard — for good, since nothing re-armed a stall — so one record written to orders.<shard> by
  // anyone who could reach the broker took every miner off that shard without a vote or a dissent to show for it.
  const stranger = privateKeyToAccount(generatePrivateKey());
  const bad = { shard: '41', epoch: 0, index: 1, seqFrom: 0, seqTo: 0, prevRoot: last['41'], ordersRoot: ordersRootOf([]), fillsRoot: fillsRootOf([]), bookHash: ZERO32, ops: [] };
  bad.batchRoot = batchRootOf(bad); bad.sig = await signDigest(stranger, bad.batchRoot);
  await log.append(ordersTopic('41'), bad);
  await log.append(ordersTopic('41'), 'not even an object'); await log.append(ordersTopic('41'), { shard: '41', hello: 'world' });
  await until(() => fleet.status().shards['41'].ignored === 3, 5000);
  assert.equal(fleet.status().shards['41'].stalled, null, 'a record nobody signed stalled the shard'); assert.equal(fleet.healthy(), true);
  assert.match(fleet.status().shards['41'].lastIgnored.why, /carries no batch index and root/);
  await seal('41', 1);                                           // the real batch 1, after the forgery of it
  await until(() => fleet.status().shards['41']?.index === 1, 5000);
  assert.equal(fleet.status().shards['41'].votes, 2); assert.equal(fleet.status().shards['41'].dissents, 0);
  assert.match(fleet.metricsText(), /rolla_l3_ignored_records_total\{shard="41",miner="0x[0-9a-f]+"\} 3/);
  assert.match(fleet.metricsText(), /rolla_l3_stalled\{shard="41",miner="0x[0-9a-f]+"\} 0/);
  await fleet.stop(); await log.close(); await verifier.close();
  // the journals are per shard, under one directory
  assert.ok(fs.existsSync(path.join(dir, 'journal', '41.batches.jsonl')) && fs.existsSync(path.join(dir, 'journal', '42.batches.jsonl')));
});

// ---- the journal sweep -----------------------------------------------------------------------------------------------
// A miner journals every batch it signs and every vote it casts, per shard, and nothing ever removed those files: 458
// of them holding 958 MB on a 1 GB volume by 2026-11-11, all three fleet machines at 100 %, so every append failed
// with ENOSPC and no miner could record what it had signed. 798 MB of it belonged to shards whose markets had left
// the engine's snapshot entirely.
//
// A journal is read in exactly one place — replayJournal(), when a miner for THAT shard starts — so a shard the fleet
// does not mine has no reader. These pin that the sweep removes only those, and only once they are old.
test('the journal sweep removes the journals of unmined shards, keeps the mined ones, and respects the age window', async () => {
  const dir = tmp('sweep'); const jdir = path.join(dir, 'journal'); fs.mkdirSync(jdir, { recursive: true });
  const old = Date.now() - 30 * 86400000, fresh = Date.now() - 60000;
  const put = (name, when) => { const f = path.join(jdir, name); fs.writeFileSync(f, '{}\n'); fs.utimesSync(f, when / 1000, when / 1000); return f; };
  // two shards the fleet mines, two it does not, one of those only just dropped, plus a corrupt spill-over
  put('41.batches.jsonl', old); put('41.votes.jsonl', old);
  put('42.batches.jsonl', old); put('42.votes.jsonl', old);
  put('900.batches.jsonl', old); put('900.votes.jsonl', old);
  put('901.batches.jsonl', fresh);
  put('902.batches.jsonl.corrupt.123', old);
  put('notajournal.txt', old);

  const fleet = createFleet({
    static: ['41', '42'], address: '0x' + '11'.repeat(20), logger: () => {},
    journalDir: jdir, journalRetainDays: 7,
    newMiner: (shard) => ({ start: async () => {}, stop: async () => {}, status: () => ({ shard, ok: true, index: 0, stalled: null, voteFailures: 0, voteRetried: 0 }) }),
  });
  await fleet.start();
  const r = fleet.sweepJournals();
  const left = fs.readdirSync(jdir).sort();
  // mined shards keep theirs, however old
  assert.ok(left.includes('41.batches.jsonl') && left.includes('41.votes.jsonl'), 'a mined shard keeps its journal');
  assert.ok(left.includes('42.batches.jsonl'), 'and the second mined shard');
  // an unmined, old shard loses both files, and its corrupt spill-over too
  assert.equal(left.includes('900.batches.jsonl'), false);
  assert.equal(left.includes('900.votes.jsonl'), false);
  assert.equal(left.includes('902.batches.jsonl.corrupt.123'), false, 'a corrupt copy is journal data too');
  // an unmined shard dropped only moments ago keeps its journal: it may be re-listed and resume by replay
  assert.ok(left.includes('901.batches.jsonl'), 'inside the age window it is kept');
  // and nothing that is not a journal is touched
  assert.ok(left.includes('notajournal.txt'));
  assert.equal(r.removed, 3); assert.ok(r.freedBytes > 0);
  assert.equal(fleet.status().journals.removed, 3);
  await fleet.stop();
});

test('the sweep is inert without a journal dir, and survives a dir that is not there', async () => {
  const mk = (journalDir) => createFleet({
    static: ['41'], address: '0x' + '22'.repeat(20), logger: () => {}, journalDir,
    newMiner: (shard) => ({ start: async () => {}, stop: async () => {}, status: () => ({ shard, ok: true, index: 0, stalled: null, voteFailures: 0, voteRetried: 0 }) }),
  });
  const a = mk(null); await a.start();
  assert.equal(a.status().journals, null, 'no dir, nothing reported');
  assert.equal(a.sweepJournals().removed, 0);
  await a.stop();
  const b = mk(path.join(tmp('gone'), 'nope')); await b.start();
  const r = b.sweepJournals();
  assert.equal(r.removed, 0); assert.ok(r.error, 'it reports rather than throwing');
  await b.stop();
});

test('the sweep waits for the engine listing, and keeps a shard it is about to mine', async () => {
  const dir = tmp('intent'); const jdir = path.join(dir, 'journal'); fs.mkdirSync(jdir, { recursive: true });
  const old = Date.now() - 30 * 86400000;
  const put = (name) => { const f = path.join(jdir, name); fs.writeFileSync(f, '{}\n'); fs.utimesSync(f, old / 1000, old / 1000); };
  put('700.batches.jsonl'); put('800.batches.jsonl');
  // an engine that lists 700 but is slow to answer: before the first poll nothing may be deleted, because the target
  // set is unknown and 700's journal is about to be needed
  let answer = null;
  const fetchImpl = async () => { if (!answer) throw new Error('engine down'); return { ok: true, json: async () => answer }; };
  const fleet = createFleet({
    engineUrl: 'http://engine.invalid', pollMs: 0, address: '0x' + '33'.repeat(20), logger: () => {},
    journalDir: jdir, journalRetainDays: 7, journalSweepMs: 0, fetchImpl,
    newMiner: (shard) => ({ start: async () => {}, stop: async () => {}, status: () => ({ shard, ok: true, index: 0, stalled: null, voteFailures: 0, voteRetried: 0 }) }),
  });
  await fleet.start();
  assert.equal(fleet.sweepJournals().removed, 0, 'no successful poll yet: nothing is judged');
  assert.deepEqual(fs.readdirSync(jdir).sort(), ['700.batches.jsonl', '800.batches.jsonl']);
  // now the engine answers with 700 only
  answer = { markets: [{ id: 700, outcomes: 2 }] };
  await fleet.reconcile();
  const r = fleet.sweepJournals();
  assert.equal(r.removed, 1, 'only the shard the engine does not list');
  assert.deepEqual(fs.readdirSync(jdir), ['700.batches.jsonl'], '700 is kept because it is intended, started or not');
  await fleet.stop();
});

test('a fleet still bringing its shards up answers 200, not 503', async () => {
  // `ok` used to be `ready`, which only turns true after the FIRST reconcile — and a reconcile starts shards one at a
  // time, each replaying its journal op by op, so on the live fleet's 101 shards it runs for over an hour. Every
  // `fly deploy` of a miner therefore failed its health check ("timeout reached waiting for health checks to pass")
  // while the machine underneath was perfectly fine, which is how the three miners ended up on three images.
  const { make } = fakeMiners();
  let release; const gate = new Promise((r) => { release = r; });
  const fleet = createFleet({
    // a shard that takes its time to come up: on the live fleet that is a journal replayed op by op, ~1 min each
    newMiner: (s) => { const m = make(s); const real = m.start; m.start = async () => { await gate; return real(); }; return m; },
    engineUrl: 'http://engine', pollMs: 0, logger: () => {},
    fetchImpl: async () => ({ ok: true, json: async () => ({ markets: [{ market: 1 }, { market: 2 }] }) }),
  });
  const starting = fleet.start();
  await new Promise((r) => setTimeout(r, 20));
  const s = fleet.status();
  assert.equal(s.ok, true, 'a fleet mid-reconcile is healthy');
  assert.equal(s.starting, true, 'and says so');
  assert.equal(s.ready, false);
  release(); await starting;
  assert.equal(fleet.status().starting, false, 'once every shard is up it is no longer starting');
  assert.equal(fleet.healthy(), true);
  await fleet.stop();
});

test('an engine the fleet has never reached is still a 503: it does not know what to mine', async () => {
  const { make } = fakeMiners();
  const fleet = createFleet({
    newMiner: (s) => make(s), engineUrl: 'http://engine', pollMs: 0, logger: () => {},
    fetchImpl: async () => { throw new Error('ECONNREFUSED'); },
  });
  await fleet.start();
  assert.equal(fleet.healthy(), false, 'no listing has ever arrived');
  assert.equal(fleet.status().starting, false);
  await fleet.stop();
});

// ------------------------------------------------------------------ dividing the shards between the fleet
// Why this matters more than it looks: with every miner running every shard, the replication factor IS the miner
// count, so venue capacity — (cores x per-core verify rate) / replication — does not move when a miner is added.
// A fourth miner verifies everything a fourth time and the venue goes no faster. Holding R fixed and dividing the
// shards is what turns a new machine into throughput.
const ADDRS = Array.from({ length: 9 }, (_, i) => '0x' + String(i + 1).padStart(2, '0').repeat(20));

/// a fleet that only pretends to mine, so the shard SET is what is under test
function listFleet({ me, roster, replicas, shards, assign, fixed = [] }) {
  const made = new Map();
  const fetchImpl = async () => ({ ok: true, json: async () => ({ markets: shards.map((s) => ({ market: Number(s), outcome: 0 })), miners: roster, replicas }) });
  const fleet = createFleet({
    newMiner: (s) => { const m = { start: async () => m, stop: async () => {}, status: () => ({ index: -1, votes: 0, dissents: 0, resting: 0, lagSeconds: 0, votesPending: 0, batches: 0, stalled: null, errors: 0 }), metrics: () => ({}), quorum: null };
      made.set(s, m); return m; },
    static: fixed, engineUrl: 'http://engine.test/', pollMs: 0, address: me, fetchImpl, logger: () => {}, maxStarts: 0,   // the SET is under test, not the pacing of its starts
    env: { L3_SHARD_ASSIGN: assign ? '1' : '0', L3_SHARD_REPLICAS: String(replicas) },
  });
  return fleet;
}

test('assignment off: the fleet wants every shard the engine lists, as it always has', async () => {
  const shards = Array.from({ length: 30 }, (_, i) => String(19000 + i));
  const fleet = listFleet({ me: ADDRS[0], roster: ADDRS, replicas: 3, shards, assign: false });
  await fleet.reconcile();
  assert.equal(fleet.shards().length, 30);
  assert.equal(fleet.status().assign.on, false);
  await fleet.stop();
});

test('assignment on with a roster of 9 and R=3: this miner takes about a third of the shards', async () => {
  const shards = Array.from({ length: 30 }, (_, i) => String(19000 + i));
  const fleet = listFleet({ me: ADDRS[0], roster: ADDRS, replicas: 3, shards, assign: true });
  await fleet.reconcile();
  const mine = fleet.shards().length;
  const a = fleet.status().assign;
  assert.equal(a.on, true);
  assert.equal(a.roster, 9);
  assert.equal(a.everyone, false, 'a roster bigger than R must divide');
  // ideal is 3*30/9 = 10, capped a little above
  assert.ok(mine >= 5 && mine <= 14, `took ${mine} of 30, expected around 10`);
  assert.equal(a.under, 0, 'every shard is still covered three times');
  await fleet.stop();
});

test('every shard is covered exactly R times across the whole roster, and none is orphaned', async () => {
  const shards = Array.from({ length: 30 }, (_, i) => String(19000 + i));
  const counts = new Map(shards.map((s) => [s, 0]));
  for (const me of ADDRS) {
    const fleet = listFleet({ me, roster: ADDRS, replicas: 3, shards, assign: true });
    await fleet.reconcile();
    for (const s of fleet.shards()) counts.set(s, counts.get(s) + 1);
    await fleet.stop();
  }
  for (const [s, n] of counts) assert.equal(n, 3, `shard ${s} is covered ${n} time(s), not 3`);
  // 90 placements over 9 miners, and the venue verifies each order 3 times rather than 9
});

test('a roster no bigger than R divides nothing: three miners is exactly today', async () => {
  const shards = Array.from({ length: 29 }, (_, i) => String(19000 + i));
  const three = ADDRS.slice(0, 3);
  for (const me of three) {
    const fleet = listFleet({ me, roster: three, replicas: 3, shards, assign: true });
    await fleet.reconcile();
    assert.equal(fleet.shards().length, 29, 'every shard, as the live fleet does now');
    assert.equal(fleet.status().assign.everyone, true);
    await fleet.stop();
  }
});

test('a miner not on the roster keeps mining everything rather than nothing', async () => {
  const shards = Array.from({ length: 20 }, (_, i) => String(19000 + i));
  const fleet = listFleet({ me: '0x' + 'ee'.repeat(20), roster: ADDRS, replicas: 3, shards, assign: true });
  await fleet.reconcile();
  assert.equal(fleet.shards().length, 20, 'an unknown miner must not silently stop working');
  await fleet.stop();
});

test('L3_SHARDS is never divided away: an explicitly named shard stays', async () => {
  const shards = Array.from({ length: 30 }, (_, i) => String(19000 + i));
  // '7' is not in the engine's list and is named statically; it must survive the assignment
  const fleet = listFleet({ me: ADDRS[0], roster: ADDRS, replicas: 3, shards, assign: true, fixed: ['7'] });
  await fleet.reconcile();
  assert.ok(fleet.shards().includes('7'), 'the operator asked for this one by name');
  await fleet.stop();
});

// ---- the signing-record catch-ups of a fleet's first start ---------------------------------------------------------
// A miner's first start on the sign-once build reads its shard's whole votes topic (signed.js catchUp) before it may
// vote; inside start(), one shard after another, that was ~40 minutes for 25 shards on 2026-11-29. The fleet now runs
// those reads L3_CATCHUP_CONCURRENCY (4) at a time — and no shard may vote, or even subscribe, before its OWN record is
// complete. These pin both, and that a later start reads only what was written since.
import { votesTopic } from './log.js';
import { voteDigestOf } from './merkle.js';
import { accountFromKey, signDigest as signFast } from './sign.js';

/// `n` votes this key signed for indexes far above anything sealed here (so none of them is a batch it meets again),
/// and `others` records of other miners, interleaved, in the votes topic of `shard`
async function seedVotes(log, shard, account, { n, others }) {
  const rows = []; const me = account.address.toLowerCase(); const every = Math.ceil((n + others) / n); let mine = 0;
  for (let k = 0; k < n + others; k++) {
    const own = k % every === 0 && mine < n;
    const v = { shard, epoch: 0, index: 100000 + k, claimed: '0x' + '0a'.repeat(32), batchRoot: '0x' + '0a'.repeat(32), ordersRoot: '0x' + '0b'.repeat(32), fillsRoot: '0x' + '0c'.repeat(32), bookHash: ZERO32,
      seqTo: 0, fills: 0, ops: 0, ok: true, why: null, at: 1, miner: own ? me : '0x' + (k % 3 + 1).toString(16).padStart(2, '0').repeat(20), sig: '0x' + '11'.repeat(65) };
    if (own) { v.sig = await signFast(account, voteDigestOf(v)); mine++; }
    rows.push(v);
  }
  await log.appendMany(votesTopic(shard), rows);
  return mine;
}

test('a fleet\'s first start runs the signing-record catch-ups 4 at a time, and no shard subscribes or votes before its OWN record is complete; a slow one holds back only itself; a later start reads only what is new', async () => {
  const dir = tmp('catchup'); const base = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  const seq = privateKeyToAccount(generatePrivateKey());
  const key = generatePrivateKey(); const account = accountFromKey(key);
  const domain = BOOK_DOMAIN(46630, '0x' + '11'.repeat(20));
  const verifier = createVerifier({ domain, workers: 0 });
  const SHARDS = ['61', '62', '63', '64', '65', '66', '67', '68'], HELD = '62';
  const high = {};
  for (const s of SHARDS) {
    assert.equal(await seedVotes(base, s, account, { n: 40, others: 4200 }), 40);    // three pages of 2000 each
    high[s] = (await base.range(votesTopic(s))).high;
    const b = { shard: s, epoch: 0, index: 0, seqFrom: 0, seqTo: 0, prevRoot: ZERO32, ordersRoot: ordersRootOf([]), fillsRoot: fillsRootOf([]), bookHash: ZERO32, ops: [] };
    b.batchRoot = batchRootOf(b); b.sig = await signDigest(seq, b.batchRoot);
    await base.append(ordersTopic(s), b);
  }
  // the log every miner is handed: a votes-topic page takes 15 ms (a broker's round trip), HELD's pages wait for a
  // gate, and every subscription and vote is checked against that shard's signing record at the moment it happens
  const made = new Map(), violations = [], events = [];
  let inflight = 0, peakReads = 0, release; const gate = new Promise((r) => { release = r; });
  const shardOf = (t) => String(t).split('.').slice(1).join('.');
  const complete = (s) => { const m = made.get(s); return !!(m && m.prepared && m.status().signed.scannedTo >= high[s]); };
  const voted = (t) => { const s = shardOf(t); if (String(t).startsWith('votes.')) { events.push(`vote ${s}`); if (!complete(s)) violations.push(`${s} voted before its signing record was complete`); } };
  const log = { ...base,
    async read(t, from, limit, opts = {}) {
      if (String(t).startsWith('votes.') && opts.exact) {
        inflight++; peakReads = Math.max(peakReads, inflight);
        try { await sleep(15); if (shardOf(t) === HELD) await gate; return await base.read(t, from, limit, opts); } finally { inflight--; }
      }
      return base.read(t, from, limit, opts);
    },
    async subscribe(t, from, h, o) { const s = shardOf(t); events.push(`sub ${s}`); if (!complete(s)) violations.push(`${s} subscribed to ${t} before its signing record was complete`); return base.subscribe(t, from, h, o); },
    async append(t, msg) { voted(t); return base.append(t, msg); },
    async appendMany(t, msgs) { voted(t); return base.appendMany(t, msgs); },
  };
  const newMiner = (shard) => { const m = createMiner({ shard, log, account, domain, dir: path.join(dir, 'journal'), verifier, sequencers: [seq.address], threshold: 1, watchVotes: true, env: { CHAIN_ID: '46630', L3_CHECKPOINT_BATCHES: '0' }, logger: () => {} }); made.set(shard, m); return m; };
  const fleet = createFleet({ static: SHARDS, address: account.address, logger: () => {}, env: {}, newMiner });
  const starting = fleet.start();
  // every shard but HELD comes up and votes on its batch while HELD's read is still waiting
  const others = SHARDS.filter((s) => s !== HELD);
  await until(() => others.every((s) => fleet.status().shards[s]?.votes === 1), 30000);
  assert.equal(fleet.shards().includes(HELD), false, 'the shard whose catch-up is not done was started');
  assert.equal(events.some((e) => e.endsWith(` ${HELD}`)), false, `the held shard touched its log: ${events.join(', ')}`);
  assert.equal(made.get(HELD).prepared, false);
  release(); await starting;
  await until(() => fleet.status().shards[HELD]?.votes === 1, 10000);
  const st = fleet.status();
  assert.deepEqual(violations, [], violations.join('\n'));
  assert.equal(st.catchup.concurrency, 4, 'the default concurrency is 4');
  assert.ok(st.catchup.peak <= 4 && peakReads <= 4, `more than 4 catch-ups at once (pool ${st.catchup.peak}, reads ${peakReads})`);
  assert.ok(st.catchup.peak >= 2 && peakReads >= 2, `the catch-ups did not overlap (pool ${st.catchup.peak}, reads ${peakReads})`);
  assert.equal(st.catchup.done, SHARDS.length); assert.equal(st.catchup.failed, 0);
  for (const s of SHARDS) {
    const sg = made.get(s).status().signed;
    assert.equal(sg.scannedFrom, 0); assert.equal(sg.scanned, high[s]); assert.equal(sg.fromLog, 40, `${s}: took ${sg.fromLog} of its 40 votes from the log`);
  }
  await fleet.stop();

  // a later start: the record is on disk, so each catch-up reads what was written since (the one vote per shard)
  made.clear(); violations.length = 0; events.length = 0; peakReads = 0;
  for (const s of SHARDS) high[s] = (await base.range(votesTopic(s))).high;
  const again = createFleet({ static: SHARDS, address: account.address, logger: () => {}, env: { L3_CATCHUP_CONCURRENCY: '2' }, newMiner });
  await again.start();
  for (const s of SHARDS) {
    const sg = made.get(s).status().signed;
    assert.equal(sg.existed, true);
    assert.ok(sg.scannedFrom >= high[s] - 1 && sg.scanned <= 1, `${s}: the later start read ${sg.scanned} record(s) from ${sg.scannedFrom} (the topic ends at ${high[s]})`);
    assert.equal(sg.fromLog, 0);
  }
  assert.deepEqual(violations, []);
  assert.ok(again.status().catchup.peak <= 2, 'L3_CATCHUP_CONCURRENCY is the bound');
  await again.stop(); await base.close(); await verifier.close();
});

test('a fleet stopped while catch-ups are running stops the miners it made and never started', async () => {
  const { make } = fakeMiners();
  const made = []; let release; const gate = new Promise((r) => { release = r; });
  const fleet = createFleet({ static: ['a', 'b', 'c', 'd', 'e', 'f'], logger: () => {}, env: {}, catchupConcurrency: 2,
    newMiner: (s) => { const m = make(s); m.prepared = false; m.prepare = async () => { await gate; m.prepared = true; }; const st = m.start; m.start = async () => { assert.equal(m.prepared, true, `${s} started before its prepare ended`); return st(); }; made.push(m); return m; } });
  const starting = fleet.start();
  await sleep(20);
  assert.equal(fleet.status().catchup.running, 2);
  const stopping = fleet.stop(); release(); await stopping; await starting;
  assert.ok(made.every((m) => m.stopped || !m.started), 'a miner it made was left running');
  assert.ok(made.filter((m) => !m.started).every((m) => m.stopped), 'a miner made and never started was not stopped');
});

test('the rule does not rest on the fleet: a miner\'s own start() subscribes to nothing and sends nothing until its signing record has caught up', async () => {
  const dir = tmp('own-start'); const base = createFileLog({ dir: path.join(dir, 'log'), pollMs: 2 });
  const seq = privateKeyToAccount(generatePrivateKey()); const account = accountFromKey(generatePrivateKey());
  const domain = BOOK_DOMAIN(46630, '0x' + '11'.repeat(20)); const verifier = createVerifier({ domain, workers: 0 });
  await seedVotes(base, '71', account, { n: 5, others: 50 });
  const b = { shard: '71', epoch: 0, index: 0, seqFrom: 0, seqTo: 0, prevRoot: ZERO32, ordersRoot: ordersRootOf([]), fillsRoot: fillsRootOf([]), bookHash: ZERO32, ops: [] };
  b.batchRoot = batchRootOf(b); b.sig = await signDigest(seq, b.batchRoot); await base.append(ordersTopic('71'), b);
  const touched = []; let release; const gate = new Promise((r) => { release = r; });
  const log = { ...base,
    async read(t, from, limit, opts = {}) { if (String(t).startsWith('votes.') && opts.exact) await gate; return base.read(t, from, limit, opts); },
    async subscribe(t, from, h, o) { touched.push(`sub ${t}`); return base.subscribe(t, from, h, o); },
    async append(t, msg) { touched.push(`append ${t}`); return base.append(t, msg); },
    async appendMany(t, msgs) { touched.push(`append ${t}`); return base.appendMany(t, msgs); },
  };
  const m = createMiner({ shard: '71', log, account, domain, dir: path.join(dir, 'journal'), verifier, sequencers: [seq.address], threshold: 1, watchVotes: true, env: { CHAIN_ID: '46630', L3_CHECKPOINT_BATCHES: '0' }, logger: () => {} });
  const starting = m.start();
  await sleep(150);
  assert.deepEqual(touched, [], 'the miner touched its log before its signing record was complete');
  assert.equal(m.prepared, false);
  release(); await starting;
  assert.equal(m.prepared, true); assert.equal(m.status().signed.fromLog, 5);
  await until(() => m.status().votes === 1, 5000);
  await m.stop(); await base.close(); await verifier.close();
});
