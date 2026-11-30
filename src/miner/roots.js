// engine/l3/miner/roots.js — the batch's orders root, computed off the event loop.
//
// This WAS the venue's throughput wall (docs/L3-MINERS.md §6: apply 7.4 ms · ordersRoot 57.8 ms per 500-op batch),
// and this header used to say there was nothing left to shave: "a keccak through the native binding is ~7 µs for 289
// bytes — which IS the floor here". It was the floor of the BINDING — four N-API crossings a hash — not of the hash.
// Re-measured 2026-11-29 (interleaved min/median, 10,000 random ops in batches of 500):
//
//   ordersRootRef   30.5 / 35.6 µs per op   ~3.7 µs of keccak-f, ~12 µs of crossings, ~9 µs of hex and BigInt glue
//   ordersRootOf     8.7 / 10.3 µs per op   merkle-fast.js: preimages written into a WebAssembly keccak's memory,
//                                           one call a batch — the same root (fast-roots.test.mjs, compat.test.mjs)
//
// So a 500-op root is ~4.4 ms inline, and that is what this pool's inline path now costs. The pool itself is
// unchanged and still off by default: its workers build the REFERENCE leaves (orderLeaf) and the tree is built here
// over what they return, which is the same root by construction. It was worth its hand-off (structuredClone of 500
// ops: 1.78 ms) against 15–19 ms of hashing; against 4.4 ms it mostly is not, and `L3_ROOT_WORKERS=0` is the
// setting to keep unless the event loop, not the CPU, is what is short. What still happens on ONE event loop is
// everything else — the engine sequences every shard in a single process — and that, not the root, is the venue-wide
// ceiling now.
//
// `L3_ROOT_WORKERS=0` (the default) computes inline. Below `L3_ROOT_MIN_OPS` it also computes inline, because for a
// small batch the hand-off is the whole cost. A worker that dies is not fatal: that batch's root is computed inline
// and the pool carries on, because a sequencer that cannot seal is worse than a slow one.
import { isMainThread, parentPort, workerData, Worker } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { orderLeaf, ordersRootOf, merkleRoot } from './merkle.js';

const ROLE = 'l3-roots';

/**
 * createRootPool({ workers, minOps, logger, env })
 *   ordersRoot(ops) → Promise<hex>   identical to ordersRootOf(ops), by construction: the workers run the same
 *                                    orderLeaf and this builds the same tree over the leaves they return
 */
export function createRootPool({ workers = null, minOps = null, logger = null, env = process.env } = {}) {
  const n = Math.max(0, workers == null ? Number(env.L3_ROOT_WORKERS ?? 0) : Number(workers) || 0);
  const MIN = Math.max(1, minOps == null ? Number(env.L3_ROOT_MIN_OPS ?? 64) : Number(minOps) || 1);
  const stats = { calls: 0, inline: 0, parallel: 0, ops: 0, ms: 0, failures: 0 };

  if (!n) {
    return {
      workers: 0, stats: () => ({ ...stats }),
      async ordersRoot(ops) { const t0 = process.hrtime.bigint(); stats.calls++; stats.inline++; stats.ops += ops.length; const r = ordersRootOf(ops); stats.ms += Number(process.hrtime.bigint() - t0) / 1e6; return r; },
      async close() { },
    };
  }

  const pool = [];
  for (let i = 0; i < n; i++) {
    const w = new Worker(fileURLToPath(import.meta.url), { workerData: { role: ROLE }, name: 'l3-roots' });   // the thread's comm (see verify.js)
    const slot = { w, pending: new Map(), busy: 0, next: 1, dead: false };
    w.on('message', (m) => { const r = slot.pending.get(m.id); if (!r) return; slot.pending.delete(m.id); slot.busy--; if (!slot.busy) w.unref(); r(m.out); });
    w.on('error', (e) => { slot.dead = true; stats.failures++; logger && logger(`[l3roots] worker died: ${e.message}`); for (const r of slot.pending.values()) r(null); slot.pending.clear(); slot.busy = 0; });
    w.unref();
    pool.push(slot);
  }
  const ask = (slot, ops) => new Promise((resolve) => {
    const id = slot.next++;
    slot.pending.set(id, resolve);
    if (!slot.busy) slot.w.ref();
    slot.busy++;
    slot.w.postMessage({ id, ops });
  });

  return {
    workers: n, stats: () => ({ ...stats }),
    async ordersRoot(ops) {
      const t0 = process.hrtime.bigint();
      stats.calls++; stats.ops += ops.length;
      const live = pool.filter((s) => !s.dead);
      if (ops.length < MIN || !live.length) {
        stats.inline++;
        const r = ordersRootOf(ops);
        stats.ms += Number(process.hrtime.bigint() - t0) / 1e6;
        return r;
      }
      const per = Math.ceil(ops.length / live.length);
      const jobs = [];
      for (let i = 0, k = 0; i < ops.length; i += per, k++) jobs.push({ at: i, slice: ops.slice(i, i + per), p: ask(live[k % live.length], ops.slice(i, i + per)) });
      const leaves = new Array(ops.length);
      let fellBack = false;
      for (const j of jobs) {
        const res = await j.p;
        // a dead worker is not a reason to fail a seal: hash its slice here instead
        if (!res) { fellBack = true; for (let i = 0; i < j.slice.length; i++) leaves[j.at + i] = orderLeaf(j.slice[i]); continue; }
        for (let i = 0; i < res.length; i++) leaves[j.at + i] = res[i];
      }
      if (fellBack) stats.inline++; else stats.parallel++;
      const root = merkleRoot(leaves);
      stats.ms += Number(process.hrtime.bigint() - t0) / 1e6;
      return root;
    },
    async close() { for (const s of pool) { try { await s.w.terminate(); } catch { } } pool.length = 0; },
  };
}

// --------------------------------------------------------------------------------------------- the worker
// This file IS the worker: re-entered with workerData.role, it turns ops into leaves and nothing else. No state,
// no clock, no I/O — `orderLeaf` is pure, which is the only reason this is safe to move off the main thread.
if (!isMainThread && workerData && workerData.role === ROLE) {
  parentPort.on('message', ({ id, ops }) => {
    let out = null;
    try { out = ops.map(orderLeaf); } catch (e) { out = null; }
    parentPort.postMessage({ id, out });
  });
}
