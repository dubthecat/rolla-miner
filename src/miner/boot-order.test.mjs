// node --test engine/l3/miner/boot-order.test.mjs — THE BOOT ORDER (sequencer.js createSequencerRig, bootSlot).
//
// At the deploy of 2026-11-29 the first shards to ask for a boot slot (L3_BOOT_CONCURRENCY 4) were big HALTED ones,
// each replaying a long log, and the small live shards the venue was trading on queued behind them: for ~12 minutes
// the markets that were actually trading refused every order ("the L3 sequencer is not ready"). These pin the fix:
// a slot goes to the best-ranked waiting shard — an order waiting on it first (with extra slots of its own), then not
// halted at the last run, then recent activity, then the smaller log — and the rig leaves boot-hints.json behind for
// the next boot to rank by.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createFileLog } from './log.js';
import { createSequencerRig } from './sequencer.js';
import { writeState, readState } from '../state-file.js';

const OPERATOR = privateKeyToAccount(generatePrivateKey());
const ENV = { L3_LOG: 'file', L3_THRESHOLD: '1', L3_BATCH_MS: '60000', L3_RETIRE: '0', CHAIN_ID: '46630', L3_BOOT_REARM: '0', L3_BOOT_PROBE_AFTER_MS: '-1' };
const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `l3order-${tag}-`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const bookOf = (market) => ({ market, outcome: 0, m: { orders: () => [] }, trades: [] });

test('the queue is ranked, not first come first served: an order\'s shard, then live and recent, then the rest, the halted last', async () => {
  const dir = tmp('rank'); const logDir = path.join(dir, 'log'); fs.mkdirSync(logDir, { recursive: true });
  const now = Date.now();
  writeState(path.join(logDir, 'boot-hints.json'), { v: 1, at: now, shards: {
    9001: { halted: true, index: 50000, lastOpAt: now - 60000, at: now },        // big and halted: what blocked the deploy
    9002: { halted: false, index: 3, lastOpAt: now - 5000, at: now },            // small and trading
    9003: { halted: false, index: 120, lastOpAt: now - 86400000, at: now },      // quiet for a day
    9005: { halted: false, index: 9, lastOpAt: now - 86400000, at: now },        // quiet too, and smaller than 9003
  } });
  const rig = createSequencerRig({ env: { ...ENV, L3_BOOT_CONCURRENCY: '1', L3_BOOT_URGENT_EXTRA: '0' }, dir: logDir, log: createFileLog({ dir: logDir }), account: OPERATOR, logger: () => { }, onFinal: () => { }, onFork: () => { } });
  try {
    // asked for in the worst order: the halted one first, as book.js's boot loop happened to on 2026-11-29
    const up = await Promise.all([rig.prepare(bookOf(9001)), rig.prepare(bookOf(9003)), rig.prepare(bookOf(9005)), rig.prepare(bookOf(9002)), rig.prepare(bookOf(9004), { order: true })]);
    assert.deepEqual(up, ['9001', '9003', '9005', '9002', '9004']);
    const st = rig.status().boots;
    assert.deepEqual(st.order, ['9004', '9002', '9005', '9003', '9001'], 'an order\'s shard, the trading one, the smaller quiet one, the bigger quiet one, the halted one');
    assert.equal(st.urgentGranted, 1); assert.equal(st.peak, 1, 'still one at a time'); assert.equal(st.hints, 4);
  } finally { await rig.stop(); }
  // and the rig leaves its own hints for the next boot: every shard it loaded, with its index and whether it was halted
  const { data } = readState(path.join(logDir, 'boot-hints.json'), null);
  for (const k of ['9001', '9002', '9003', '9004', '9005']) { assert.ok(data.shards[k], k); assert.equal(data.shards[k].halted, false, `${k} booted live this time`); assert.equal(data.shards[k].index, 0); }
  assert.equal(data.shards['9002'].lastOpAt, now - 5000, 'what it knew of a shard with no op this run is kept');
});

test('an order never waits out a long replay: its shard takes one of L3_BOOT_URGENT_EXTRA slots beyond the concurrency', async () => {
  const dir = tmp('extra'); const logDir = path.join(dir, 'log'); const base = createFileLog({ dir: logDir });
  let release = null; const gate = new Promise((r) => { release = r; });
  // shard 9101's replay is long: its log's range() does not answer until the test says so
  const slow = { ...base, range: async (t) => { if (t.endsWith('.9101') || t.endsWith('9101')) await gate; return base.range(t); } };
  const rig = createSequencerRig({ env: { ...ENV, L3_BOOT_CONCURRENCY: '1', L3_BOOT_URGENT_EXTRA: '1', L3_PREPARE_WAIT_MS: '3000' }, dir: logDir, log: slow, account: OPERATOR, logger: () => { }, onFinal: () => { }, onFork: () => { } });
  try {
    const long = rig.prepare(bookOf(9101));
    await sleep(30);
    assert.equal(rig.status().boots.running, 1, 'the long replay holds the only slot');
    const quiet = rig.prepare(bookOf(9102));                      // no order: it waits for the slot
    const t0 = Date.now(); const ordered = await rig.prepare(bookOf(9103), { order: true });
    assert.equal(ordered, '9103', 'up while the long replay still runs'); assert.ok(Date.now() - t0 < 1500, `${Date.now() - t0} ms`);
    assert.equal(rig.status().boots.queued, 1, 'the shard nobody is trading on still waits its turn');
    release();
    assert.equal(await long, '9101'); assert.equal(await quiet, '9102');
    assert.deepEqual(rig.status().boots.order, ['9101', '9103', '9102']);
  } finally { release(); await rig.stop(); }
});
