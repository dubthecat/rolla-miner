// engine/l3/miner/disk.js — how full is the volume a writer is about to append to.
//
// A full /data is the incident class that keeps coming back: 2026-10-08 (the event archive filled a 1 GB volume and
// corrupted every other writer on it), 2026-11-11 (the miners' journals filled their volumes; replays of truncated
// journals forked 8 shards), and 2026-11-30 06:52:48 UTC, when a journal append on the engine failed mid-line while a
// cancel was being applied and shard 23081 forked at the next epoch boundary. ENOSPC is the LAST moment to learn the
// disk is full: by then a write is already half done. So the writers ask first, from a cached statfs, and refuse
// the work they can refuse (a new order, a vote) while there is still room for the work they must finish.
//
//   createDiskProbe({ dir, ttlMs, statfs, now }) → { check(), refresh() }
//     check()  { ok, dir, free, total, used, usedPct, at, error } — `free` is what an unprivileged writer can use
//              (bavail × bsize). Cached for ttlMs (2 s): the order intake asks on every add, statfs is a syscall.
//              ok: false when statfs itself failed (an unknown disk is never treated as a full one by the callers
//              that refuse work: they refuse on a KNOWN shortage only).
//   floorOf(env, name, defMb) → bytes: an `L3_*_MB` knob as bytes (0 turns the guard off).
//
// No imports outside node: this file is copied to the public miner repo with the rest of engine/l3/miner.
import fs from 'node:fs';

export const MB = 1024 * 1024;

export function floorOf(env, name, defMb) {
  const v = env && env[name] != null && env[name] !== '' ? Number(env[name]) : defMb;
  return Number.isFinite(v) && v > 0 ? Math.floor(v * MB) : 0;
}

export function createDiskProbe({ dir, ttlMs = 2000, statfs = null, now = Date.now } = {}) {
  const stat = statfs || ((d) => fs.statfsSync(d));
  let last = null;
  function refresh() {
    const at = now();
    try {
      const s = stat(dir);
      const bsize = Number(s.bsize) || 4096, total = Number(s.blocks) * bsize, free = Number(s.bavail) * bsize;
      const used = Math.max(0, total - Number(s.bfree) * bsize);
      last = { ok: total > 0, dir, free, total, used, usedPct: total > 0 ? Math.round((used / total) * 1000) / 10 : null, at, error: null };
    } catch (e) {
      last = { ok: false, dir, free: null, total: null, used: null, usedPct: null, at, error: e.code || e.message };
    }
    return last;
  }
  function check() { return last && now() - last.at < ttlMs ? last : refresh(); }
  return { check, refresh, get dir() { return dir; } };
}

/// is the disk KNOWN to have less than `floor` bytes free (false when the probe could not read it, or floor is 0)
export const below = (d, floor) => !!(floor > 0 && d && d.ok && d.free < floor);
export const mbOf = (b) => (b == null ? '?' : `${Math.round(b / MB)} MB`);
