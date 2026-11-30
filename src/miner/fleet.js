// engine/l3/miner/fleet.js — one miner PROCESS that mines many shards: the always-on fleet member (docs/L3-MINERS.md §10).
//
// A miner (miner.js) is one shard: one key, one book, one pair of topics. A venue has a shard per L3 market, and
// the markets come and go, so a machine that must mine "whatever the engine sequences" needs a shard list that
// moves. This is that: a set of miners keyed by shard, reconciled against
//
//   - a static list   (`static`, from L3_SHARDS — a shard named here is mined for as long as the process runs), and
//   - the engine's own list (`engineUrl`: `GET <url>/v1/l3/markets` every `pollMs`, the books the engine holds; a
//     shard is the market id, or `market-outcome` when the engine shards by outcome — the same rule as
//     sequencer.js's `shardOf`, mirrored here with `byOutcome`).
//
// A shard that appears gets a miner (started from its own journal, so a restart or a re-listing resumes where it
// left off and the first batches are replayed from the log's beginning); a shard the engine stops listing gets its
// miner stopped, journal kept. A poll that fails changes nothing — the last answer stands — because a flapping
// engine must not take the miners off a shard that is still being sequenced.
//
// And neither does a poll that ANSWERS with a list that is not one (2026-11-28). The fleet obeyed whatever came back
// with HTTP 200, and a booting engine answers twice wrongly before it answers rightly: first with the few books it
// has loaded so far — live shards were STOPPED — and then, while its market cache is still loading (`loaded: 0`),
// with every book it has ever held, unfiltered — hundreds of dead shards were STARTED, each replaying its history
// and re-reading its votes. Miner 1 logged 5,516 starts and 5,400 stops in 36 hours. So: an answer that is empty, or
// was taken with the cache unloaded, keeps the last good list; a shard is stopped only after it has been absent from
// `stopAfter` (3) GOOD polls in a row; and one poll starts at most `maxStarts` (16) new shards.
//
// A STALLED shard is re-armed (2026-11-29). A miner stalls on a gap in the log's index chain and stops applying
// batches; nothing ever started it again, so one delivery that skipped cost the shard its miner until the machine
// was restarted. The fleet now stops and restarts a stalled shard's miner — it resumes from its checkpoint and reads
// the log again — after `rearmMs` (60 s), doubling to `rearmMaxMs` (1 h) for as long as it keeps stalling.
//
// Every miner shares the process's one log connection and ONE signature verifier (the orders of every shard are
// signed under the same book domain), so N shards cost N books and 2N log subscriptions, not N worker pools.
//
// The fleet also answers /healthz and /metrics for all of its miners at once, in the shape miner.js's own server
// uses, with a `shard` label per series. Health is strict about what matters and lenient about what does not: a
// stalled miner, a dissent, or votes the log refuses is 503; an idle shard (no batch for an hour) is fine — the
// engine simply has nothing to sequence there.
//
// /livez IS WHAT AN ORCHESTRATOR'S CHECK MUST ASK; /healthz IS FOR PEOPLE AND ALERTS. /healthz is the SOUNDNESS
// report, and 503 is its honest answer whenever one shard is halted, stalled or disagreeing. Fly's proxy stops
// routing to a machine whose service check fails — so with the check on /healthz (infra/miner/fly.toml in the miner
// repo, as deployed until 2026-11-29) the moment a shard went unsound the report that says WHICH shard, and /metrics
// with it, became unreachable from outside: all three miners' /healthz timed out for days while the processes were
// up, voting, and answering 503 to a check nobody could read. A fleet with an unsound shard is not a dead machine,
// and restarting or unrouting it fixes nothing. /livez answers 200 once the fleet has started (which run.mjs does
// only after the log is connected) and says nothing about soundness; point `[[http_service.checks]] path` at it.
import http from 'node:http';
import { shardsFor } from './assign.js';
import { parseShard } from './generation.js';
import fs from 'node:fs';
import path from 'node:path';
import { createDiskProbe, floorOf, below, mbOf } from './disk.js';

/// `L3_SHARDS=13805,13839` → ['13805', '13839'] (deduplicated, trimmed, in order)
export const parseShards = (s) => [...new Set(String(s || '').split(',').map((x) => x.trim()).filter(Boolean))];

/// the shards behind the engine's /v1/l3/markets answer: [{ market, outcome, shard?, ... }] → unique shard ids, in the
/// sequencer's own naming (a market, or `market-outcome` with byOutcome), sorted numerically.
///
/// SHARD GENERATIONS (generation.js, docs/L3-MINERS.md §7.4): an engine that re-anchored a market names the shard it
/// sequences now — `19102.g2` — in the row's `shard`. It is followed only when it is a generation of the market's OWN
/// base (the engine cannot point a fleet at another market's shard), and a row without it — an engine older than
/// generations — is today's name. A build older than this ignores the field and stays on the sealed generation-1
/// topic, where it sees the seal (a record of another shard, to it) and never votes again.
///
/// PER-MARKET LAYOUT (docs/L3-MINERS.md §7.8): a market the engine sequences as one shard per outcome names
/// `<market>-<outcome>(.gN)` in each of its rows. That is followed too — a row may name a shard of its OWN market,
/// either the market-wide base or its own outcome's base, never another market's or another outcome's — so a fleet
/// follows an engine whose markets mix the two layouts whatever its own `byOutcome` says. The build before this one
/// accepted only the base `byOutcome` implies, so it keeps the market-wide name and idles on the sealed topic.
export function shardsOfMarkets(markets, { byOutcome = false } = {}) {
  const out = new Set();
  for (const m of Array.isArray(markets) ? markets : []) {
    if (m == null) continue;
    const market = Number(typeof m === 'object' ? (m.market ?? m.id) : m);
    if (!Number.isFinite(market) || market < 0) continue;
    const outcome = Number(typeof m === 'object' ? (m.outcome ?? 0) : 0);
    const o = Number.isFinite(outcome) ? outcome : 0;
    const legacy = byOutcome ? `${market}-${o}` : String(market);
    const p = typeof m === 'object' && typeof m.shard === 'string' ? parseShard(m.shard) : null;
    const own = !!p && (p.base === legacy || p.base === String(market) || p.base === `${market}-${o}`);
    out.add(own ? m.shard : legacy);
  }
  return [...out].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}

/**
 * createFleet({ newMiner, static, engineUrl, pollMs, byOutcome, fetchImpl, logger, address })
 *   newMiner(shard)  → a miner (createMiner's api: start/stop/status/metrics/quorum/stalled) — the fleet owns its life
 *   static           shards mined unconditionally (L3_SHARDS)
 *   engineUrl        follow `<engineUrl>/v1/l3/markets` (L3_ENGINE_URL); null = the static list only
 *   pollMs           how often the engine is asked (L3_MARKETS_POLL_MS, default 60 s)
 *   byOutcome        the engine runs L3_SHARD_BY=outcome (a shard per book)
 *   fetchImpl        fetch (tests inject one)
 *   address          the miner's address, for /healthz and the metric labels
 */
export function createFleet({ newMiner, static: staticShards = [], engineUrl = null, pollMs = 60000, byOutcome = false, fetchImpl = globalThis.fetch, logger: logFn = console.log, address = '', pollTimeoutMs = 15000, journalDir = null, journalRetainDays = 7, journalSweepMs = 6 * 3600000, now = Date.now, env = process.env,
  build = null, stopAfter = null, maxStarts = null, acceptUnloaded = null, rearmMs = null, rearmMaxMs = null, rearmCheckMs = null, signedRetainDays = null, catchupConcurrency = null, disk = null } = {}) {
  if (typeof newMiner !== 'function') throw new Error('a fleet needs newMiner(shard)');
  // a shard leaves only after this many GOOD polls in a row without it (L3_MARKETS_STOP_AFTER), and one poll starts at
  // most this many new engine-listed shards (L3_MARKETS_MAX_STARTS; 0: no cap) — see the header for what both stop
  const STOP_AFTER = Math.max(1, Number(stopAfter ?? env.L3_MARKETS_STOP_AFTER ?? 3) || 3);
  const MAX_STARTS = Math.max(0, Number(maxStarts ?? env.L3_MARKETS_MAX_STARTS ?? 16) || 0);
  // an engine with no market cache at all (a dev engine without the keeper) answers `loaded: 0` for ever: say so here
  const ACCEPT_UNLOADED = acceptUnloaded != null ? !!acceptUnloaded : String(env.L3_MARKETS_ACCEPT_UNLOADED ?? '0') === '1';
  const REARM_MS = Math.max(1, Number(rearmMs ?? env.L3_REARM_MS ?? 60000) || 60000);
  const REARM_MAX = Math.max(REARM_MS, Number(rearmMaxMs ?? env.L3_REARM_MAX_MS ?? 3600000) || 3600000);
  const REARM_CHECK = Math.max(1, Number(rearmCheckMs ?? env.L3_REARM_CHECK_MS ?? 15000) || 15000);
  // how many shards of one reconcile read their votes topics for their signing records at once (miner.prepare(), see
  // startMany below): the first start of the sign-once build reads each shard's WHOLE votes topic, 2-4 min a hot shard
  // on the broker and ~40 min a miner for 25 shards one after another (2026-11-29). 1 is the old one-at-a-time path.
  const CATCHUP = Math.max(1, Math.floor(Number(catchupConcurrency ?? env.L3_CATCHUP_CONCURRENCY ?? 4) || 4));
  // the signing record of a shard no longer mined outlives its journal: it is 33 bytes a batch, and it is the one
  // file whose loss can make an honest miner sign twice if the shard is ever listed again
  const SIGNED_RETAIN_DAYS = Math.max(journalRetainDays, Number(signedRetainDays ?? env.L3_SIGNED_RETAIN_DAYS ?? 30) || 0);
  const missing = new Map();      // an engine-listed shard that is running → how many good polls in a row have not listed it
  const rearms = new Map();       // shard → { n, nextAt, lastAt, lastWhy }: the re-arming of a stalled shard
  const url = engineUrl ? String(engineUrl).replace(/\/+$/, '') : null;
  const fixed = parseShards(staticShards.join ? staticShards.join(',') : staticShards);
  const miners = new Map();       // shard → { miner, since, source: 'static' | 'engine' }
  const stats = { polls: 0, pollErrors: 0, lastPoll: 0, lastPollOk: 0, lastPollError: null, listed: [], started: 0, stopped: 0, startFailures: 0, reconciles: 0,
    goodPolls: 0, lastGoodPoll: 0, badPolls: 0, lastBadPoll: null, startsDeferred: 0, rearms: 0 };
  // the signing-record catch-ups of the shards being brought up (startMany): how many at once, now and at most
  const cstats = { concurrency: CATCHUP, running: 0, peak: 0, done: 0, failed: 0, lastMs: 0 };
  // The journal sweep. A miner writes `<shard>.batches.jsonl` and `<shard>.votes.jsonl` for every shard it mines and
  // nothing ever removed them: 458 files holding 958 MB on a 1 GB volume by 2026-11-11, oldest from 2026-10-04, and
  // all three machines of the fleet at 100 % — so every journal append failed with ENOSPC and no miner could record
  // what it had signed. A miner that restarts with no journal re-derives from the log instead of replaying, which is
  // the slow path at best and impossible once the log's own 7-day retention has passed, and it is consistent with the
  // 44 forks the engine was reporting.
  //
  // What makes a journal safe to delete is that nothing can ask for it again. It is read in exactly one place —
  // replayJournal(), when a miner for THAT shard starts — so a shard the fleet does not mine has no reader. 394 of
  // those 458 files, 798 MB of the 958 MB, belonged to shards whose markets had left the engine's snapshot entirely.
  // The age test is the second half: a shard dropped and re-listed within the window keeps its journal and resumes by
  // replay rather than re-reading the log.
  const jstats = { sweeps: 0, removed: 0, freedBytes: 0, kept: 0, lastAt: null, lastRemoved: 0, error: null, emergencies: 0 };
  // THE DISK (disk.js): the volume the journals live on, judged every time it is asked (cached 5 s). Under
  // L3_MINER_DISK_FLOOR_MB the miners stall instead of voting (miner.js) and /healthz says why; the fleet answers with
  // an EMERGENCY SWEEP: the journals, checkpoints and forensic copies of every shard it does not mine go at once, age
  // or not — a shard not mined has no reader, and the cost of being wrong is one log re-read. The signing records are
  // NEVER swept early (losing one is the one way an honest miner can sign twice). L3_MINER_DISK_WARN_PCT (85) marks
  // /healthz `disk.warn` before that.
  const DISK_FLOOR = floorOf(env, 'L3_MINER_DISK_FLOOR_MB', 128);
  const DISK_WARN_PCT = Math.max(1, Number(env.L3_MINER_DISK_WARN_PCT || 85));
  const diskProbe = disk || (journalDir ? createDiskProbe({ dir: journalDir, ttlMs: 5000 }) : null);
  function diskView() {
    if (!diskProbe) return null;
    const d = diskProbe.check();
    return { dir: d.dir, ok: d.ok, free: d.free, total: d.total, usedPct: d.usedPct, floor: DISK_FLOOR, low: below(d, DISK_FLOOR), warn: d.usedPct != null && d.usedPct >= DISK_WARN_PCT, error: d.error };
  }
  function sweepJournals({ emergency = false } = {}) {
    if (!journalDir) return jstats;
    // Judge by INTENT, not by what has started. `miners` fills in one shard at a time and a shard takes the better
    // part of a minute to come up (its journal is replayed op by op), so on a fleet of 163 shards the first reconcile
    // runs for hours — gating the sweep behind it, which is what I did first, means it effectively never runs. The
    // engine's listing plus the static list is the set this fleet means to mine, and it is known as soon as the first
    // poll returns. Until that poll succeeds the sweep does nothing: a half-known target would delete the journal of
    // a shard that is about to be mined, which is the one mistake here that costs a log re-read.
    if (url && !stats.lastPollOk) return jstats;
    const keep = new Set([...fixed.map(String), ...(stats.listed || []).map(String), ...[...miners.keys()].map(String)]);
    const t0 = now(); const cutoff = t0 - Math.max(0, journalRetainDays) * 86400000;
    let removed = 0, freed = 0, kept = 0;
    try {
      for (const f of fs.readdirSync(journalDir)) {
        // every file a miner keeps per shard, not only the two journals: the checkpoint (and its .bak) and the signing
        // record were never matched, so a shard that left kept them for good — small, and without limit
        const m = /^(.+?)\.(batches|votes)\.jsonl(\..*)?$/.exec(f) || /^(.+?)\.(checkpoint)\.json(\.bak)?$/.exec(f) || /^(.+?)\.(signed)-[0-9a-f]{8}\.(?:bin|jsonl)(\.tmp)?$/.exec(f); if (!m) continue;
        const shard = m[1];
        // A `.corrupt.` copy is a journal a miner set aside after a failed replay. Nothing ever reads one again, so
        // it is judged on age alone — the mined/not-mined test does not protect it, and the hot shards each kept one
        // of 78 MB on a 3 GB volume.
        const forensic = /\.corrupt\./.test(f);
        if (!forensic && keep.has(shard)) { kept++; continue; }     // mined, or about to be: its journal is live
        const full = path.join(journalDir, f);
        let st; try { st = fs.statSync(full); } catch { continue; }
        // an emergency (the disk is under its floor) takes what is not mined whatever its age — never a signing record
        if (!(emergency && m[2] !== 'signed') && st.mtimeMs > (m[2] === 'signed' ? t0 - SIGNED_RETAIN_DAYS * 86400000 : cutoff)) { kept++; continue; }   // dropped only recently: it may be re-listed
        try { fs.unlinkSync(full); removed++; freed += st.size; } catch { }
      }
    } catch (e) { jstats.error = e.message; logFn(`[l3fleet] journal sweep failed: ${e.message}`); return jstats; }
    jstats.sweeps++; jstats.removed += removed; jstats.freedBytes += freed; jstats.kept = kept; if (emergency) jstats.emergencies++;
    jstats.lastAt = new Date(t0).toISOString(); jstats.lastRemoved = removed;
    if (removed || emergency) logFn(`[l3fleet] journal sweep${emergency ? ' (EMERGENCY: the disk is under its floor — unmined shards\' files go whatever their age, signing records excepted)' : ''}: ${removed} file(s) of unmined shards${emergency ? '' : ` older than ${journalRetainDays} d`} removed, ${Math.round(freed / 1e6)} MB freed, ${kept} kept`);
    return jstats;
  }
  let timer = null, jtimer = null, rtimer = null, stopping = false, started = false, chain = Promise.resolve(), ready = false;
  // Dividing the shards between the fleet's miners instead of giving every shard to every miner. Off by default:
  // turning it on changes nothing until the roster is bigger than the replication factor (with three miners and
  // R=3 the assignment is "everyone runs everything", which is exactly today), and it is the engine that publishes
  // the roster, so a fleet that cannot see one keeps the old behaviour.
  const ASSIGN = String(env.L3_SHARD_ASSIGN ?? '0') === '1';
  const REPLICAS = Math.max(1, Number(env.L3_SHARD_REPLICAS || 3));
  const astats = { on: ASSIGN, replicas: REPLICAS, roster: 0, everyone: null, mine: 0, held: [], under: 0, lastAt: 0 };

  /// the shards wanted right now: the static list plus the engine's last GOOD list, plus what is running and has not
  /// yet been absent from enough good polls to be let go
  async function wanted() {
    const set = new Set(fixed);
    if (url) {
      stats.polls++;
      try {
        const r = await fetchImpl(`${url}/v1/l3/markets`, { signal: AbortSignal.timeout(pollTimeoutMs), headers: { accept: 'application/json' } });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = await r.json();
        stats.lastPollOk = Date.now(); stats.lastPollError = null;      // the engine ANSWERED; whether with a list is next
        const listed = shardsOfMarkets(d?.markets, { byOutcome });
        // `loaded` is how many markets the engine's keeper has read (engine/l3/mineable.js): 0 means the cache is
        // still loading and NOTHING was filtered — the answer is every book the engine holds, or however few it has
        // restored so far. An engine that does not send the field (one older than it) is taken at its word.
        const bad = !Array.isArray(d?.markets) ? 'it carries no markets list' : !listed.length ? 'its list is empty'
          : (Number(d.loaded) === 0 && d.loaded != null && !ACCEPT_UNLOADED) ? `it was taken while the engine's market cache was still loading (loaded: 0, ${listed.length} shard(s) unfiltered)` : null;
        if (bad) {
          stats.badPolls++; stats.lastBadPoll = { at: Date.now(), why: bad, listed: listed.length };
          logFn(`[l3fleet] ${url}/v1/l3/markets answered, but ${bad} — keeping the last good list (${stats.listed.length} shard(s)${stats.lastGoodPoll ? '' : '; there has been none yet'})`);
        } else {
          stats.listed = listed; stats.goodPolls++; stats.lastGoodPoll = Date.now();
          stats.roster = Array.isArray(d?.miners) ? d.miners.map((a) => String(a).toLowerCase()).filter(Boolean) : [];
          if (Number(d?.replicas) > 0) astats.replicas = Math.max(1, Number(d.replicas));
          // absence is counted against GOOD polls only, and one sighting clears it
          const here = new Set(listed);
          for (const [shard, e] of miners) { if (e.source !== 'engine') continue; if (here.has(shard)) missing.delete(shard); else missing.set(shard, (missing.get(shard) || 0) + 1); }
        }
      } catch (e) {
        stats.pollErrors++; stats.lastPollError = e?.message || String(e);
        logFn(`[l3fleet] ${url}/v1/l3/markets: ${stats.lastPollError} — keeping the last answer (${stats.listed.length} shard(s))`);
      }
      stats.lastPoll = Date.now();
      for (const s of stats.listed) set.add(s);
      // still running, not listed, and not yet absent long enough: it stays
      for (const [shard, e] of miners) if (e.source === 'engine' && !set.has(shard) && (missing.get(shard) || 0) < STOP_AFTER) set.add(shard);
    }
    if (!ASSIGN) return set;
    // Our slice of them. `fixed` (L3_SHARDS) is never divided: a shard named explicitly is one this operator asked
    // for, and the assignment has no business taking it away.
    const roster = stats.roster || [];
    if (!roster.length || !roster.includes(String(address).toLowerCase())) {
      astats.roster = roster.length; astats.everyone = true; astats.mine = set.size; astats.held = []; astats.lastAt = Date.now();
      return set;                                   // not on the roster, or no roster published: behave as before
    }
    const divisible = [...set].filter((x) => !fixed.includes(String(x)));
    const r = shardsFor(address, { shards: divisible, miners: roster, replicas: astats.replicas, running: [...miners.keys()].filter((x) => !fixed.includes(String(x))) });
    const out = new Set([...fixed, ...r.mine]);
    Object.assign(astats, { roster: roster.length, everyone: r.everyone, mine: out.size, held: r.held, under: r.under.length, lastAt: Date.now() });
    if (r.added.length || r.dropped.length || r.held.length) {
      logFn(`[l3fleet] assignment: ${out.size} of ${set.size} shard(s) are mine across ${roster.length} miner(s) at R=${astats.replicas}` +
        `${r.added.length ? ` · +${r.added.length}` : ''}${r.dropped.length ? ` · -${r.dropped.length}` : ''}` +
        `${r.held.length ? ` · holding ${r.held.length} nobody else covers yet` : ''}${r.under.length ? ` · ${r.under.length} under-replicated` : ''}`);
    }
    return out;
  }

  /// `pre`: a miner startMany made (and may be preparing), and what its making threw — or nothing: make one here
  async function startShard(shard, source, pre = null) {
    let miner = pre ? pre.miner : null;
    try {
      if (pre && pre.error) throw pre.error;
      if (!miner) miner = newMiner(shard);
      await miner.start();
      miners.set(shard, { miner, since: Date.now(), source });
      stats.started++;
      logFn(`[l3fleet] mining ${shard} (${source}) · ${miners.size} shard(s)`);
    } catch (e) {
      stats.startFailures++;
      logFn(`[l3fleet] ${shard}: could not start (${e?.message || e}); retrying on the next poll`);
      try { miner && (await miner.stop()); } catch {}
    }
  }
  /**
   * startMany([{ shard, source }]) — bring up the shards of one reconcile, with their signing-record catch-ups run
   * CATCHUP at a time ahead of the starts.
   *
   * A miner's start begins with prepare(): its signing record is opened and caught up with what the votes topic says
   * its key signed (signed.js catchUp) — the whole topic on the first start of the sign-once build. Done inside each
   * start, one shard after another, that read is the whole of a fleet's first boot: about 40 minutes for 25 shards.
   * So every new miner is made up front, their prepare()s run through a pool of CATCHUP (begun in the shards' order),
   * and the shards are STARTED one at a time as before, each once its own prepare() has ended — which start() awaits
   * again itself, so the rule does not rest on this function: no shard subscribes to its log, sends a held vote or
   * votes on a batch before its own record is complete. A shard whose read is slow holds back only itself. Only the
   * reads overlap; the starts (a journal replayed op by op, a checkpoint restored) stay serial, as they always were,
   * and so do their memory and CPU.
   * A miner without prepare() (an older miner, a test's stand-in) is simply started.
   */
  async function startMany(list) {
    if (!list.length) return;
    const jobs = list.map(({ shard, source }) => { try { return { shard, source, miner: newMiner(shard), error: null, tried: false }; } catch (e) { return { shard, source, miner: null, error: e, tried: false }; } });
    // a job is READY when its prepare has ended (or it has none): ready jobs are started in the order they became so,
    // so one slow catch-up holds back only its own shard
    const ready = []; let wake = null;
    const settle = (j) => { ready.push(j); if (wake) { const w = wake; wake = null; w(); } };
    let next = 0;
    // CATCHUP prepares at a time, begun in the shards' order; one that ends lets the next begin
    const pump = () => {
      while (cstats.running < CATCHUP && next < jobs.length) {
        const j = jobs[next++];
        if (stopping || j.error || !j.miner || typeof j.miner.prepare !== 'function') { settle(j); continue; }
        cstats.running++; cstats.peak = Math.max(cstats.peak, cstats.running);
        const t0 = Date.now();
        Promise.resolve().then(() => j.miner.prepare()).then(() => { cstats.done++; cstats.lastMs = Date.now() - t0; }, () => { cstats.failed++; })
          .finally(() => { cstats.running--; settle(j); pump(); });
      }
    };
    pump();
    try {
      for (let n = 0; n < jobs.length && !stopping; n++) {
        while (!ready.length) await new Promise((r) => { wake = r; });
        const j = ready.shift();
        if (stopping) break;
        j.tried = true;
        await startShard(j.shard, j.source, j);   // start() awaits the same prepare(): a failed one is rethrown there
      }
    } finally {
      // stopping part-way: the miners made and never started are stopped (a prepare in flight ends at its next page)
      for (const j of jobs) if (!j.tried && j.miner) { try { await j.miner.stop(); } catch { } }
    }
  }
  async function stopShard(shard, why) {
    const e = miners.get(shard); if (!e) return;
    miners.delete(shard); missing.delete(shard);
    try { await e.miner.stop(); } catch (err) { logFn(`[l3fleet] ${shard}: stop failed (${err?.message || err})`); }
    stats.stopped++;
    logFn(`[l3fleet] stopped ${shard} (${why}) · ${miners.size} shard(s)`);
  }

  /// one pass: ask, then start what is missing and stop what is gone. Serialised: a slow poll never overlaps the next.
  function reconcile() {
    chain = chain.then(async () => {
      if (stopping) return;
      stats.reconciles++;
      const set = await wanted();
      if (stopping) return;
      // Sweep BEFORE the first shard starts, not after the reconcile finishes. The post-reconcile sweep below is
      // hours late on a large fleet — a shard takes the better part of a minute to replay its journal — and a miner
      // whose volume is already full cannot append what it signs, which is how the last outage went: ENOSPC, then
      // truncated journals, then 2,811 forks. The first successful poll is the earliest moment the keep set is
      // known, and that is the moment the space is needed.
      if (journalDir && !jstats.sweeps) sweepJournals();
      let starts = 0, deferred = 0; const toStart = [];
      for (const s of set) {
        if (miners.has(s)) continue;
        const source = fixed.includes(s) ? 'static' : 'engine';
        // a shard named in L3_SHARDS is the operator's word and is never held back; the engine's list is capped per poll
        if (source === 'engine' && MAX_STARTS && starts >= MAX_STARTS) { deferred++; continue; }
        if (source === 'engine') starts++;
        toStart.push({ shard: s, source });
      }
      await startMany(toStart);
      if (stopping) return;
      if (deferred) { stats.startsDeferred += deferred; logFn(`[l3fleet] ${starts} shard(s) started this poll (L3_MARKETS_MAX_STARTS ${MAX_STARTS}); ${deferred} more wait for the next`); }
      for (const s of [...miners.keys()]) if (!set.has(s)) { await stopShard(s, `not listed by the engine in ${STOP_AFTER} good poll(s) running`); rearms.delete(s); }
      ready = true;
    }).catch((e) => logFn(`[l3fleet] reconcile failed: ${e?.message || e}`));
    return chain;
  }

  /// How long a shard that has stalled `n` times waits before it is started again.
  const rearmWait = (n) => Math.min(REARM_MAX, REARM_MS * 2 ** Math.min(20, Math.max(0, n)));
  /// one pass over the miners: a stalled one whose wait is over is stopped and started again (see the header).
  /// Serialised with reconcile() on the same chain: a shard is never being re-armed and reconciled at once.
  function rearmPass() {
    chain = chain.then(async () => {
      if (stopping) return;
      // under the disk floor: sweep first (once a pass), and leave disk-stalled shards stalled until there is room
      const dv = diskView(); const low = !!(dv && dv.low);
      if (low && journalDir && (!stats.lastEmergencyAt || now() - stats.lastEmergencyAt > 60000)) { stats.lastEmergencyAt = now(); sweepJournals({ emergency: true }); }
      for (const [shard, e] of [...miners]) {
        const why = e.miner.stalled || null;
        if (why && e.miner.stalledDisk) {
          // a DISK stall is not a fault of the shard: no backoff, re-armed as soon as the disk is above its floor again
          if (low || (dv && !dv.ok)) continue;
          stats.rearms++; stats.diskRearms = (stats.diskRearms || 0) + 1; const source = e.source;
          await stopShard(shard, `stalled on a full disk, which has room again — re-arming`); if (stopping) return;
          await startShard(shard, source); continue;
        }
        let r = rearms.get(shard);
        if (!why) {
          // it ran clean for longer than it last waited: the next stall starts the backoff over
          if (r && r.lastAt && now() - r.lastAt > Math.max(600000, 2 * rearmWait(r.n))) rearms.delete(shard);
          else if (r) r.nextAt = 0;
          continue;
        }
        if (!r) { r = { n: 0, nextAt: 0, lastAt: 0, lastWhy: null }; rearms.set(shard, r); }
        if (!r.nextAt) { r.nextAt = now() + rearmWait(r.n); r.lastWhy = why; logFn(`[l3fleet] ${shard} is stalled (${why}) — re-arming it in ${Math.ceil(rearmWait(r.n) / 1000)} s (attempt ${r.n + 1})`); continue; }
        if (now() < r.nextAt) continue;
        r.n++; r.nextAt = 0; r.lastAt = now(); r.lastWhy = why; stats.rearms++;
        const source = e.source;
        await stopShard(shard, `stalled: ${why} — re-arming`);
        if (stopping) return;
        await startShard(shard, source);          // a start that fails leaves the shard for the next reconcile to start
      }
    }).catch((e) => logFn(`[l3fleet] re-arm pass failed: ${e?.message || e}`));
    return chain;
  }

  async function start() {
    if (started) return api; started = true;
    logFn(`[l3fleet] up · ${fixed.length} static shard(s)${fixed.length ? ' (' + fixed.join(', ') + ')' : ''}${url ? ` · following ${url}/v1/l3/markets every ${Math.round(pollMs / 1000)} s` : ' · no engine to follow'}${byOutcome ? ' · shards by outcome' : ''}`);
    // the sweep's own timer starts BEFORE the first reconcile, which can run for hours on a large fleet; it is
    // self-guarding (it does nothing until the engine's listing is known) and judges by intent, not by what is up yet
    if (journalDir && journalSweepMs > 0) { jtimer = setInterval(sweepJournals, journalSweepMs); jtimer.unref?.(); }
    await reconcile();
    if (url && pollMs > 0) { timer = setInterval(() => { reconcile(); }, pollMs); timer.unref?.(); }
    // its own timer: a fleet with only static shards never reconciles again, and its shards stall like any other
    rtimer = setInterval(() => { rearmPass(); }, REARM_CHECK); rtimer.unref?.();
    if (journalDir) sweepJournals();
    return api;
  }
  async function stop() {
    stopping = true;
    if (timer) { clearInterval(timer); timer = null; }
    if (jtimer) { clearInterval(jtimer); jtimer = null; }
    if (rtimer) { clearInterval(rtimer); rtimer = null; }
    try { await chain; } catch {}
    for (const s of [...miners.keys()]) await stopShard(s, 'shutting down');
    if (server) { try { server.close(); } catch {} server = null; }
  }

  // ------------------------------------------------------------- views
  /// one shard's standing. `ok` is what a 503 is about: stalled, disagreeing NOW, halted, or votes the log keeps
  /// refusing. The dissent test used to be the cumulative counter — `dissents === 0` — which made one dissent, ever,
  /// mark the shard unhealthy for the life of the process. After the volumes filled on 2026-11-11 every shard that
  /// had replayed a truncated journal carried one, so the fleet could never report healthy again however well it was
  /// running. What matters is whether this miner disagrees with the sequencer about the batch it just processed; the
  /// count is still reported, it just is not a verdict.
  function shardStatus(shard, e) {
    const s = e.miner.status();
    const voteBacklog = Math.max(0, Number(s.voteFailures || 0) - Number(s.voteRetried || 0));
    const halted = e.miner.quorum ? !!e.miner.quorum.halted : false;
    const disagreeing = !!(s.lastVote && s.lastVote.ok === false);
    // a SEALED chain (the market continues on a later generation) is closed, not broken: its quorum may be the halted
    // one that made the re-anchor necessary, and nothing on it will ever move again (docs/L3-MINERS.md §7.4)
    const ok = s.sealed ? true : !s.stalled && !disagreeing && !halted && voteBacklog === 0;
    // WHY, not just that. A halted shard used to report `halted: true` and a dissent count, and the reason —
    // which decides the remedy, because "roots differ" has four quite different causes — existed only as a log
    // line on the machine. On 2026-11-22 that cost a day of guessing about six live shards.
    // the miner's own words, not a guess: a vote's `why` distinguishes a signature or domain problem from a
    // genuine disagreement about the book, and those want opposite remedies
    const why = s.lastVote && s.lastVote.ok === false ? String(s.lastVote.why || 'no reason recorded') : null;
    // and WHICH side of the batch: ordersRoot (other op bytes, another build), fillsRoot (the book or a counter
    // drifted), bookHash (the resting set or the commitment mode, at a boundary), prevRoot (a checkpoint, a spliced
    // log), signature, malformed — classified at the miner, where its roots and the sequencer's are both in hand
    const cause = s.lastVote && s.lastVote.ok === false ? (s.lastVote.cause || null) : null;
    const r = rearms.get(shard) || null;
    const q = halted && e.miner.quorum ? e.miner.quorum.status() : null;
    const fork = q && q.lastFork ? { index: q.lastFork.index, sticky: !!q.lastFork.sticky, forks: q.forks } : null;
    return { shard, ok, sealed: s.sealed || null, source: e.source, since: e.since, index: s.index, epoch: s.epoch, offset: s.offset, stalled: s.stalled, batches: s.batches, votes: s.votes, dissents: s.dissents, disagreeing, why, cause, fork,
             dissentsBy: s.dissentsBy || {}, lastDissent: s.lastDissent || null,
             // what it passed over (records that were not a batch), what it would not sign twice, and its re-arming
             ignored: s.ignored || 0, lastIgnored: s.lastIgnored || null, malformed: s.malformed || 0,
             selfContradictions: s.selfContradictions || 0, selfContradiction: s.selfContradiction ? { state: 'self-contradiction', ...s.selfContradiction } : null,
             resent: (s.resent || 0) + (s.resentAtBoot || 0), unsent: s.signed ? s.signed.unsent : null,
             rearms: r ? r.n : 0, nextRearmAt: r && r.nextAt ? new Date(r.nextAt).toISOString() : null, missingPolls: missing.get(shard) || 0,
             checkpoint: s.checkpoint ? { source: s.checkpoint.source, ownVerdict: s.checkpoint.ownVerdict, lastIndex: s.checkpoint.lastIndex } : null,
             stalledDisk: !!s.stalledDisk, resting: s.resting, lagSeconds: s.lagSeconds, votesPending: s.votesPending, voteBacklog, journalBytes: s.journalBytes ?? null, journalCapped: s.journalCapped ?? null,
             finalIndex: e.miner.quorum ? e.miner.quorum.finalIndex : null, halted, errors: s.errors };
  }
  function status() {
    // A fleet that has not finished bringing its shards up is STARTING, not broken. `ok` was `ready`, which only
    // turns true after the first reconcile — and a reconcile starts shards one at a time, each replaying its journal
    // op by op, so on 101 shards it runs for over an hour. Every `fly deploy` of a miner therefore failed its health
    // check ("timeout reached waiting for health checks to pass") while the machine underneath was perfectly fine,
    // which is how the fleet ended up on three different images. Not started, or an engine we have never reached, is
    // still a 503: then we genuinely do not know what we are supposed to be mining.
    const up = started && (!url || stats.lastPollOk > 0);
    const disk = diskView();
    const shards = {}; let ok = up && !(disk && disk.low);   // a disk under its floor is a 503: its miners are not voting
    for (const [shard, e] of miners) { const st = shardStatus(shard, e); shards[shard] = st; if (!st.ok) ok = false; }
    // `build`: which code this is (L3_BUILD, else the package version) — a fleet on two images looked like one fleet
    return { ok, starting: up && !ready, miner: address, build: build || null, shards, count: miners.size, static: fixed, assign: { ...astats }, engine: url ? { url, listed: stats.listed, lastPoll: stats.lastPoll, lastPollOk: stats.lastPollOk, polls: stats.polls, pollErrors: stats.pollErrors, lastPollError: stats.lastPollError, pollMs,
               goodPolls: stats.goodPolls, lastGoodPoll: stats.lastGoodPoll, badPolls: stats.badPolls, lastBadPoll: stats.lastBadPoll, stopAfter: STOP_AFTER, maxStarts: MAX_STARTS, startsDeferred: stats.startsDeferred } : null,
             started: stats.started, stopped: stats.stopped, startFailures: stats.startFailures, rearms: stats.rearms, ready, uptime: process.uptime(), catchup: { ...cstats },
             journals: journalDir ? { dir: journalDir, retainDays: journalRetainDays, ...jstats } : null,
             disk: disk ? { ...disk, why: disk.low ? `the disk has ${mbOf(disk.free)} free, under the floor of ${mbOf(disk.floor)} (L3_MINER_DISK_FLOOR_MB): the miners stopped applying and voting rather than risk a record they cannot write; the fleet swept the files of unmined shards and re-arms them once there is room` : disk.warn ? `the disk is ${disk.usedPct}% full` : null } : null };
  }
  const healthy = () => status().ok;
  /// is the PROCESS doing its job — started, which run.mjs does only once the log is connected? Nothing about soundness.
  const live = () => ({ ok: started && !stopping, started, miner: address, build: build || null, shards: miners.size, ready, uptime: process.uptime() });
  /// run the journal sweep now (the timer calls it every journalSweepMs); returns its counters
  const sweepNow = () => sweepJournals();

  /// Prometheus text: miner.js's series with a shard label, from each miner's status(), plus the fleet's own
  function metricsText() {
    const lines = []; const seen = new Set();
    const g = (k, labels, val, help) => { if (!seen.has(k)) { lines.push(`# HELP rolla_l3_${k} ${help}`, `# TYPE rolla_l3_${k} gauge`); seen.add(k); } lines.push(`rolla_l3_${k}{${labels}} ${val}`); };
    const me = `miner="${String(address).toLowerCase()}"`;
    for (const [shard, e] of miners) {
      const s = e.miner.status(); const l = `shard="${shard}",${me}`;
      g('batches_total', l, s.batches, 'batches this miner replayed');
      g('votes_total', l, s.votes, 'batches this miner agreed with');
      g('dissents_total', l, s.dissents, 'batches this miner disagreed with');
      g('bad_signatures_total', l, s.badSigs, 'orders whose signature the miner refused');
      g('unchecked_grants_total', l, s.unchecked, 'session-key orders accepted without a grant check (no RPC)');
      g('orders_total', l, s.orders, 'order signatures verified');
      g('fills_total', l, s.fills, 'fills the miner matched');
      g('gaps_total', l, s.gaps, 'gaps seen in the log');
      g('errors_total', l, s.errors, 'batches that threw');
      g('ignored_records_total', l, s.ignored || 0, 'records in the orders topic that were not a batch of an allowed sequencer');
      g('malformed_batches_total', l, s.malformed || 0, 'batches this miner could not apply and dissented on');
      g('self_contradictions_total', l, s.selfContradictions || 0, 'batches where the recomputed vote differed from the one already signed (nothing new was published)');
      g('votes_resent_total', l, (s.resent || 0) + (s.resentAtBoot || 0), 'votes sent again exactly as first signed');
      g('quorum_tracked', l, s.quorum ? s.quorum.tracked : 0, 'batches this miner\'s own quorum is holding');
      g('index', l, s.index, 'the last batch index applied');
      g('epoch', l, s.epoch, 'the current epoch');
      g('offset', l, s.offset, 'the last log offset applied');
      g('resting_orders', l, s.resting, 'resting orders in the shard');
      g('lag_seconds', l, Number(s.lagSeconds).toFixed?.(1) ?? s.lagSeconds, 'seconds since the last batch (-1: none yet)');
      g('verify_ms_per_order', l, s.perOrderMs, 'milliseconds of signature verification per order');
      g('verify_ms_total', l, Math.round(s.verifyMs), 'wall milliseconds spent verifying signatures');
      g('root_ms_total', l, Math.round(s.rootMs), 'wall milliseconds spent on Merkle roots and book commitments');
      g('apply_ms_total', l, Math.round(s.applyMs), 'wall milliseconds spent replaying ops into the book');
      g('commit_ms_total', l, Math.round(s.commitMs), 'wall milliseconds spent feeding the incremental state commitment (L3_COMMIT=tree)');
      g('votes_pending', l, s.votesPending, 'votes not yet in the log');
      g('stalled', l, s.stalled ? 1 : 0, '1 when the miner stopped applying batches');
      g('final_index', l, e.miner.quorum ? e.miner.quorum.finalIndex : -1, 'the last batch this miner sees as final');
      g('halted', l, e.miner.quorum && e.miner.quorum.halted ? 1 : 0, '1 when this miner sees a fork');
      g('rewards_micro', l, s.rewards?.accrued ?? 0, 'microRolla accrued in the open epoch, not yet in a closed rewardsRoot');
    }
    g('fleet_shards', me, miners.size, 'shards this process is mining');
    { const dv = diskView(); if (dv && dv.ok) { g('disk_free_bytes', me, dv.free, 'bytes free on the journal volume'); g('disk_used_pct', me, dv.usedPct, 'percent of the journal volume used'); g('disk_low', me, dv.low ? 1 : 0, '1 when the volume is under L3_MINER_DISK_FLOOR_MB and the miners stall instead of voting'); } }
    g('fleet_static_shards', me, fixed.length, 'shards pinned by L3_SHARDS');
    g('fleet_listed_shards', me, stats.listed.length, 'shards the engine lists at /v1/l3/markets');
    g('fleet_polls_total', me, stats.polls, 'engine polls');
    g('fleet_poll_errors_total', me, stats.pollErrors, 'engine polls that failed');
    g('fleet_last_poll_ok_seconds', me, stats.lastPollOk ? Math.round((Date.now() - stats.lastPollOk) / 1000) : -1, 'seconds since the engine last answered');
    g('fleet_started_total', me, stats.started, 'miners started');
    g('fleet_stopped_total', me, stats.stopped, 'miners stopped');
    g('fleet_start_failures_total', me, stats.startFailures, 'miners that failed to start');
    g('fleet_ready', me, ready ? 1 : 0, '1 once the first reconcile completed');
    g('fleet_bad_polls_total', me, stats.badPolls, 'engine answers that were not a usable list (empty, or taken with the market cache unloaded)');
    g('fleet_rearms_total', me, stats.rearms, 'stalled shards stopped and started again');
    g('build_info', `${me},build="${String(build || 'unknown').replace(/["\\\n]/g, '')}"`, 1, 'the build this fleet member runs (L3_BUILD, else the package version)');
    g('up', me, 1, 'process up');
    return lines.join('\n') + '\n';
  }

  let server = null;
  /// /livez (200 once started — the orchestrator's check), /healthz (200 while every shard is sound, 503 otherwise —
  /// the report) and /metrics for the whole fleet. See the header for why the first two are not the same question.
  function serve(port = 8080, host = '0.0.0.0') {
    server = http.createServer((req, res) => {
      if (req.url === '/livez') { const l = live(); res.writeHead(l.ok ? 200 : 503, { 'content-type': 'application/json' }); return res.end(JSON.stringify(l)); }
      if (req.url === '/healthz' || req.url === '/') {
        const s = status();
        res.writeHead(s.ok ? 200 : 503, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(s));
      }
      if (req.url === '/metrics') { res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' }); return res.end(metricsText()); }
      res.writeHead(404); res.end();
    });
    server.listen(port, host, () => logFn(`[l3fleet] health on ${host}:${port}`));
    return server;
  }

  const api = { start, stop, reconcile, rearmPass, status, healthy, live, metricsText, serve, shards: () => [...miners.keys()], minerOf: (s) => miners.get(String(s))?.miner || null, sweepJournals: sweepNow, disk: diskView, stats, get ready() { return ready; } };
  return api;
}
