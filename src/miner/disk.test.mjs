// node --test engine/l3/miner/disk.test.mjs — a miner whose disk is nearly full STOPS VOTING rather than forking.
//
// On 2026-11-11 the miners' volumes filled: every journal append and signing record failed with ENOSPC, the miners
// came back replaying truncated journals, and 8 shards forked for good. Now (disk.js, miner.js, fleet.js):
//   · the probe reads statfs, caches it, and an unknown disk is never taken for a full one;
//   · under L3_MINER_DISK_FLOOR_MB a miner applies nothing and signs nothing — it stalls, and says why — while the
//     other miners finalize without it (no fork, no dissent);
//   · the fleet's /healthz is 503 with the reason, an EMERGENCY sweep removes the files of unmined shards whatever
//     their age (never a signing record), and a disk-stalled shard is re-armed — without backoff — once there is room.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { parseEther } from 'viem';
import { createDiskProbe, floorOf, below, MB } from './disk.js';
import { createFleet } from './fleet.js';
// The engine's test harness (engine/l3/harness.mjs) runs a real engine beside the miners. It exists in the main repo only:
// the public miner repo carries engine/l3/miner/* without it, so there the one test that needs an engine is skipped, with
// the reason, rather than failing on a missing import.
let harness = null; try { harness = await import('../harness.mjs'); } catch { }
const NEEDS_ENGINE = harness ? false : 'needs the engine harness (engine/l3/harness.mjs), which only the main repo has';

const G = 1024 ** 3;
const probe = (state) => ({ check: () => ({ ok: !state.error, dir: 'x', free: state.free, total: 3 * G, used: 3 * G - state.free, usedPct: Math.round((1 - state.free / (3 * G)) * 1000) / 10, at: Date.now(), error: state.error || null }) });

test('the probe: statfs → free / used, cached; a statfs that fails is unknown, never full; floorOf reads MB', () => {
  let calls = 0, t = 0;
  const p = createDiskProbe({ dir: '/x', ttlMs: 1000, now: () => t, statfs: () => { calls++; return { bsize: 4096, blocks: 1000, bfree: 300, bavail: 250 }; } });
  const d = p.check(); assert.equal(d.free, 250 * 4096); assert.equal(d.total, 1000 * 4096); assert.equal(d.usedPct, 70); p.check(); assert.equal(calls, 1);
  t = 1500; p.check(); assert.equal(calls, 2);
  const bad = createDiskProbe({ dir: '/x', statfs: () => { throw Object.assign(new Error('nope'), { code: 'EIO' }); } }).check();
  assert.equal(bad.ok, false); assert.equal(below(bad, 1), false, 'unknown is not full');
  assert.equal(below({ ok: true, free: 10 }, 11), true); assert.equal(below({ ok: true, free: 10 }, 0), false, 'a floor of 0 is off');
  assert.equal(floorOf({ X: '512' }, 'X', 1), 512 * MB); assert.equal(floorOf({}, 'X', 64), 64 * MB); assert.equal(floorOf({ X: '0' }, 'X', 64), 0);
  const real = createDiskProbe({ dir: os.tmpdir() }).check(); assert.equal(real.ok, true); assert.ok(real.free > 0 && real.total >= real.free);
});

test('a miner under its disk floor applies and signs nothing — it stalls and says why — and the other two finalize: no fork, no dissent', { skip: NEEDS_ENGINE }, async () => {
  const { runtime, until } = harness;
  const low = { free: 50 * MB };
  const rt = await runtime({ env: { L3_DISK_FLOOR_MB: '0' }, minerOpts: (i) => (i === 0 ? { disk: probe(low), env: { CHAIN_ID: '46630', L3_MINER_DISK_FLOOR_MB: '128' } } : {}) });
  try {
    const a = rt.user(), b = rt.user();
    await rt.place(a, { postOnly: true, price: parseEther('0.40') });
    await rt.place(b, { buy: false, price: parseEther('0.40'), size: parseEther('2') });
    await until(() => { const q = rt.l3.status().miners.shards['5001']; return q && q.quorum.finalIndex >= 0 && q.quorum.finalIndex === q.sequencer.index - 1; }, 20000, 'the two other miners to finalize');
    const s = rt.fleet[0].status();
    assert.equal(s.stalledDisk, true); assert.match(s.stalled, /disk nearly full: 50 MB free .* under the floor of 128 MB .*nothing is signed/);
    assert.equal(s.votes, 0); assert.equal(s.batches, 0, 'it applied nothing');
    assert.equal(rt.l3.status().forks, 0); assert.equal(rt.fleet.reduce((n, m) => n + m.status().dissents, 0), 0);
    assert.ok(rt.fleet.slice(1).every((m) => m.status().votes >= 1));
  } finally { await rt.stop(); }
});

test('the fleet: /healthz is 503 with the reason, the emergency sweep takes unmined shards\' files whatever their age (never a signing record), and a disk-stalled shard is re-armed once there is room', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'l3-fleet-disk-')); const jdir = path.join(dir, 'journal'); fs.mkdirSync(jdir);
  const fresh = Date.now() - 60000;
  const put = (name) => { const f = path.join(jdir, name); fs.writeFileSync(f, '{}\n'); fs.utimesSync(f, fresh / 1000, fresh / 1000); };
  put('41.batches.jsonl'); put('41.votes.jsonl'); put('900.batches.jsonl'); put('900.votes.jsonl'); put('900.checkpoint.json'); put('900.signed-453a4cda.bin'); put('900.signed-453a4cda.jsonl');
  const disk = { free: 3 * G };
  const made = [];
  const fleet = createFleet({
    static: ['41'], address: '0x' + '11'.repeat(20), logger: () => {}, journalDir: jdir, journalRetainDays: 2, journalSweepMs: 0, rearmCheckMs: 1000000, disk: probe(disk),
    env: { L3_MINER_DISK_FLOOR_MB: '128' },
    newMiner: (shard) => { const m = { shard, starts: 0, stalled: null, stalledDisk: false, start: async () => { m.starts++; m.stalled = null; m.stalledDisk = false; }, stop: async () => {}, status: () => ({ shard, ok: true, index: 0, stalled: m.stalled, stalledDisk: m.stalledDisk, voteFailures: 0, voteRetried: 0 }) }; made.push(m); return m; },
  });
  try {
    await fleet.start();
    assert.equal(fleet.status().ok, true); assert.equal(fleet.status().disk.low, false);
    assert.ok(fs.existsSync(path.join(jdir, '900.batches.jsonl')), 'a normal sweep keeps a recently dropped shard');
    // the disk fills: the miner of 41 stalls on it
    disk.free = 40 * MB; const m41 = made[0]; m41.stalled = 'disk nearly full: …'; m41.stalledDisk = true;
    const s = fleet.status(); assert.equal(s.ok, false); assert.equal(s.disk.low, true); assert.match(s.disk.why, /40 MB free, under the floor of 128 MB/);
    assert.equal(s.shards['41'].stalledDisk, true);
    await fleet.rearmPass();
    const left = fs.readdirSync(jdir).sort();
    assert.deepEqual(left, ['41.batches.jsonl', '41.votes.jsonl', '900.signed-453a4cda.bin', '900.signed-453a4cda.jsonl'], 'the emergency took 900\'s journals and checkpoint, kept its signing record and everything of 41');
    assert.equal(fleet.status().journals.emergencies, 1);
    assert.equal(m41.starts, 1, 'not re-armed while the disk is still under its floor');
    // room again: re-armed at once, no backoff
    disk.free = 2 * G; await fleet.rearmPass();
    assert.equal(made.filter((m) => m.shard === '41').length, 2, 'a fresh miner for 41'); assert.equal(fleet.status().ok, true);
    assert.ok(/disk_low/.test(fleet.metricsText()));
  } finally { await fleet.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});
