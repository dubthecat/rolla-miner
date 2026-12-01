// engine/l3/miner/log.js — the replicated log the L3 miners read, behind one interface and two implementations.
//
//   append(topic, msg)                         → offset of the appended record
//   appendMany(topic, msgs)                    → offset of the FIRST record
//   read(topic, fromOffset, limit)             → [{ offset, value }]   WHAT IT HAS: a read can come back short
//   read(topic, fromOffset, limit, { exact })  → every offset of [max(from, low), min(from + limit, high)), in order,
//                                                or it throws L3_SHORT_READ { topic, from, want, got }
//   subscribe(topic, fromOffset, handler)      → { close() }   handler({ offset, value }), awaited, in order
//   offset(topic)                              → how many records the topic holds (= the next offset)
//   range(topic)                               → { low, high }: the first offset still held, the next to be written.
//                                                { 0, 0 } is a POSITIVE answer — "the log was asked and holds no such
//                                                topic" — and a log that could not ask THROWS: an empty range is what a
//                                                sequencer starts a chain at index 0 on, so it is never a default
//   close()
//
// An offset is the record's index in the topic, from 0. It is dense and monotonic in both implementations, so a
// miner's journal can say "I am at offset N" and resume from N+1 on either one.
//
// FileLog — one append-only JSONL file per topic under `dir`. This is the test and single-node implementation,
// and it is a complete log: the engine plus three local miners is a working quorum with no broker at all. A
// subscriber tails the file by byte position and only ever dispatches COMPLETE lines, so a reader that catches
// an appender mid-write waits rather than parsing half a record. In-process appends wake the tailers
// immediately (setImmediate) instead of waiting for the poll, which is what makes the cluster test run at the
// speed of the matcher rather than the speed of a timer.
//
// KafkaLog — kafkajs. ONE PARTITION per topic, always: the partition order IS the consensus (docs/L3-MINERS.md
// §2), and a second partition would make "the sequence" ambiguous. The producer runs with acks: -1 (all
// in-sync replicas) because an order the sequencer acked but the log lost is the one failure the design cannot
// tolerate. kafkajs is imported dynamically so that nothing in the engine, the tests or the browser build pays
// for it — and so that `L3_LOG=file` works in an environment where the package is not installed at all.
//
// Both implementations are at-least-once on the consumer side: a handler can see the same offset twice after a
// restart (FileLog cannot, Kafka can, depending on commit timing), so every handler in this directory is
// idempotent by offset. The miner keeps `lastOffset` in its journal and ignores anything it has already applied.
import fs from 'node:fs';
import path from 'node:path';
import { createConnection } from '../kafka/client.js';
import { createReader } from '../kafka/reader.js';

const SAFE = (t) => String(t).replace(/[^a-zA-Z0-9._-]/g, '_');
/// THE encoder of a log record: the one place a batch or a vote becomes the bytes on the wire.
///
/// bigints are everywhere in this codebase (prices, sizes) and JSON.stringify refuses them. The log's records are
/// already built from strings by the sequencer, but a stray bigint should not take the shard down — so a bigint is
/// written as its decimal string. That used to be a replacer on EVERY record, and a replacer function takes
/// JSON.stringify off its native fast path (it is called once per value: ~4 ms for a 500-op batch against 1.6 ms).
/// The bytes are the same either way — a replacer that returns every non-bigint unchanged changes nothing — so the
/// plain encoder runs first and the replacer only when a bigint actually made it throw.
///
/// Exported because the sequencer needs the encoded size to group its appends, and used to get it by stringifying
/// the batch a second time WITHOUT the replacer: twice the work, and a stray bigint threw there, after the chain
/// had already advanced past the batch — the very outage the replacer exists to prevent. It now encodes once, here,
/// and hands the string back through append(topic, msg, { encoded }).
const bigints = (_k, x) => (typeof x === 'bigint' ? x.toString() : x);
export function encodeRecord(v) {
  try { return JSON.stringify(v); }
  catch (e) { if (!(e instanceof TypeError)) throw e; return JSON.stringify(v, bigints); }
}
const enc = encodeRecord;
/// the bytes of msgs[i]: the caller's own encoding of it when it handed one over (a string made by encodeRecord from
/// the same, since unchanged, object), or a fresh one. `encoded` is a string for append and an array for appendMany.
const encodedAt = (encoded, i, m) => { const e = Array.isArray(encoded) ? encoded[i] : (i === 0 ? encoded : undefined); return typeof e === 'string' ? e : enc(m); };

// --------------------------------------------------------------------------------------------- exact reads
// A plain read() answers with what it has. On the Kafka log that is "what arrived within readTimeoutMs", and a
// caller that takes the answer for the whole range builds on a hole without knowing it: on 2026-11-28 the engine's
// boot replay of shard 22863 got a short LAST page, took batch 1000 for the tail of a log that ran to 2528, and
// sealed index 1001 a second time — a second chain in the same topic, and a shard no quorum can finalize again.
// So completeness is something a caller ASKS for and a log either delivers or refuses, never something assumed.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/// the error an exact read throws when the range did not come back whole
export function shortRead(topic, from, want, got) {
  const e = new Error(`short read of ${topic}@${from}: ${got} of ${want} record(s)`);
  e.code = 'L3_SHORT_READ'; e.topic = topic; e.from = from; e.want = want; e.got = got;
  return e;
}
/// `rows` must be every offset of [lo, hi), in order — or L3_SHORT_READ
export function exactRows(rows, topic, lo, hi) {
  const want = Math.max(0, hi - lo);
  let ok = Array.isArray(rows) && rows.length === want;
  for (let i = 0; ok && i < want; i++) if (!rows[i] || Number(rows[i].offset) !== lo + i) ok = false;
  if (!ok) throw shortRead(topic, lo, want, new Set((rows || []).map((r) => Number(r && r.offset)).filter((o) => o >= lo && o < hi)).size);
  return rows;
}
/// a log's range, also for a Log that predates range() (a test's wrapper): then it starts at 0
export async function rangeOf(log, topic) {
  if (typeof log.range === 'function') { const r = await log.range(topic); return { low: Math.max(0, Number(r.low) || 0), high: Math.max(0, Number(r.high) || 0) }; }
  return { low: 0, high: Math.max(0, Number(await log.offset(topic)) || 0) };
}
/**
 * readExact(log, topic, from, limit, { range?, retries?, retryMs?, onRetry? }) → rows
 *
 * The exact read every caller whose correctness depends on completeness goes through. It asks the log for an exact
 * read AND checks the answer itself, so a Log that does not know the option (or a wrapper that drops it) cannot
 * hand back a hole. Retries are bounded, with a linear backoff, and a short read is retried on HALF the page (a
 * page that timed out whole is likelier to arrive in two) — so after a retry the answer may be a PREFIX of the
 * range asked for: always contiguous from max(from, low), never a hole. A caller that pages continues from the
 * last offset + 1.
 */
export async function readExact(log, topic, from, limit, { range = null, retries = 0, retryMs = 0, onRetry = null } = {}) {
  const r = range || await rangeOf(log, topic);
  const at = Math.max(0, Number(from) || 0);
  const lo = Math.max(at, r.low); let hi = Math.min(at + (Number(limit) || 0), r.high);
  if (!(hi > lo)) return [];
  for (let attempt = 0; ; attempt++) {
    try { return exactRows(await log.read(topic, lo, hi - lo, { exact: true }), topic, lo, hi); }
    catch (e) {
      if (attempt >= retries) throw e;
      if (onRetry) onRetry(e, attempt + 1);
      if (retryMs > 0) await sleep(retryMs * (attempt + 1));
      if (e && e.code === 'L3_SHORT_READ' && hi - lo > 1) hi = lo + Math.ceil((hi - lo) / 2);
    }
  }
}
/**
 * readWindow({ subscribe, topic, lo, hi, timeoutMs, exact, maxMs }) → rows — the read KafkaLog builds on a
 * subscription (kafkajs or the native reader, it cannot tell): collect [lo, hi) and return as soon as every offset is
 * in. At `timeoutMs` a plain read returns what it has. An exact one is judged by PROGRESS, not by the clock alone: its
 * window stays open for as long as every `timeoutMs` brought at least one more record of the range (up to `maxMs`,
 * eight windows by default), and it throws L3_SHORT_READ when one passes with nothing new — a page that is arriving
 * slowly from a busy broker is not a page that is not arriving, and throwing it away to ask again is what multiplied
 * the load that made it slow. Exported so the wrapper can be pinned by a test with a fake reader, without a broker.
 */
export async function readWindow({ subscribe, topic, lo, hi, timeoutMs = 15000, exact = false, maxMs = null, logger = null }) {
  const want = hi - lo; if (!(want > 0)) return [];
  const out = []; const seen = new Set(); let sub = null, done = false, timer = null;
  const cap = exact ? Math.max(timeoutMs, Number(maxMs) || timeoutMs * 8) : timeoutMs;
  await new Promise((resolve, reject) => {
    const finish = () => { if (done) return; done = true; if (timer) clearTimeout(timer); resolve(); };
    Promise.resolve().then(() => subscribe(topic, lo, async ({ offset, value }) => {
      if (done || offset < lo || offset >= hi || seen.has(offset)) return;
      seen.add(offset); out.push({ offset, value, topic }); if (out.length >= want) finish();
    })).then((s) => {
      sub = s; if (done) return;
      const t0 = Date.now(); let had = out.length;
      const close = () => {
        timer = null; if (done) return;
        const spent = Date.now() - t0;
        if (exact && out.length > had && spent < cap) { had = out.length; timer = setTimeout(close, Math.min(timeoutMs, cap - spent)); return; }
        logger && logger(`[l3log] read ${topic}@${lo}: ${out.length}/${want} record(s) within ${exact ? spent : timeoutMs} ms${exact ? ` (none in the last ${timeoutMs} ms, or past the ${cap} ms cap)` : ''}`);
        finish();
      };
      timer = setTimeout(close, timeoutMs);
    }, reject);
  });
  if (sub) {
    const closing = Promise.resolve().then(() => sub.close()).catch(() => {});
    // An exact read is one page of many, and the next page subscribes to the SAME topic: under kafkajs that is the
    // same consumer group, and a member joining while the last one is still leaving is a rebalance — the very delay
    // that made the pages short. So the page is not done until its subscription is (bounded: a close cannot hang it).
    if (exact) { let t = null; await Promise.race([closing, new Promise((r) => { t = setTimeout(r, 5000); t.unref?.(); })]); clearTimeout(t); }
  }
  out.sort((a, b) => a.offset - b.offset);
  if (exact && out.length !== want) throw shortRead(topic, lo, want, out.length);
  return out;
}

// ------------------------------------------------------------------------------------------------- FileLog
export function createFileLog({ dir, pollMs = 5, fsync = false, logger = null } = {}) {
  if (!dir) throw new Error('FileLog needs a dir');
  fs.mkdirSync(dir, { recursive: true });
  const topics = new Map();   // topic → { file, fd, count, bytes }
  const fileOf = (topic) => path.join(dir, `${SAFE(topic)}.jsonl`);
  const tails = new Set();    // live subscriptions
  let timer = null, closed = false;

  // `create` false makes this a pure reader: a topic nobody has written does not come into being because someone
  // looked at it. That is not a nicety — a shard's log is deleted when its market resolves and its quorum has
  // finalised every index, and a reader that creates on open resurrects the topic (empty, still holding the
  // broker's per-topic floor) the moment any miner sweeps it. See ensureTopic below: the shard's owner creates.
  function open(topic, create = true) {
    const key = SAFE(topic); let t = topics.get(key);
    if (!t) {
      const file = path.join(dir, `${key}.jsonl`);
      let count = 0, bytes = 0, found = false;
      try { const buf = fs.readFileSync(file); bytes = buf.length; found = true; for (let i = 0; i < buf.length; i++) if (buf[i] === 10) count++; } catch {}
      if (!found && !create) return null;
      t = { file, fd: fs.openSync(file, 'a'), count, bytes };
      topics.set(key, t);
    }
    return t;
  }
  function write(topic, msgs, encoded = null) {
    const t = open(topic);
    let s = ''; for (let i = 0; i < msgs.length; i++) s += encodedAt(encoded, i, msgs[i]) + '\n';
    const buf = Buffer.from(s, 'utf8');
    fs.writeSync(t.fd, buf);
    if (fsync) fs.fsyncSync(t.fd);
    const first = t.count; t.count += msgs.length; t.bytes += buf.length;
    wake();
    return first;
  }
  const wake = () => { for (const tl of tails) setImmediate(() => pump(tl)); };

  /// one tail: a byte position, a line counter and a serialised handler. `busy` guarantees the handler is never
  /// re-entered, so a slow miner simply reads later — it never sees two batches at once or out of order.
  function makeTail(topic, fromOffset, handler, create = false) {
    const t = open(topic, create);
    // A topic that does not exist yet still gets a tail: it resolves its file on the first poll that finds one. That
    // is what lets a reader WAIT without creating — the engine's quorum subscribes to a shard's votes topic before
    // any miner has voted, and a dead handle there would starve finality for good.
    const file = t ? t.file : path.join(dir, `${SAFE(topic)}.jsonl`);
    return { topic, file, pos: 0, offset: 0, from: Math.max(0, fromOffset | 0), rest: '', busy: false, closed: false, handler, errors: 0, waiting: !t };
  }
  async function pump(tl) {
    if (tl.busy || tl.closed || closed) return;
    tl.busy = true;
    try {
      for (;;) {
        let stat; try { stat = fs.statSync(tl.file); } catch { break; }   // not there yet: a waiting tail just idles
        if (tl.waiting) tl.waiting = false;
        if (stat.size <= tl.pos) break;
        const len = Math.min(stat.size - tl.pos, 1 << 20);
        const buf = Buffer.allocUnsafe(len);
        let got = 0;
        const fd = fs.openSync(tl.file, 'r');
        try { got = fs.readSync(fd, buf, 0, len, tl.pos); } finally { fs.closeSync(fd); }
        if (got <= 0) break;
        tl.pos += got;
        tl.rest += buf.subarray(0, got).toString('utf8');
        let nl;
        while ((nl = tl.rest.indexOf('\n')) >= 0) {
          const line = tl.rest.slice(0, nl); tl.rest = tl.rest.slice(nl + 1);
          const offset = tl.offset++;
          if (offset < tl.from || !line) continue;
          let value; try { value = JSON.parse(line); } catch { tl.errors++; logger && logger(`[l3log] ${tl.topic}@${offset}: unparseable record skipped`); continue; }
          try { await tl.handler({ offset, value, topic: tl.topic }); } catch (e) { tl.errors++; logger && logger(`[l3log] handler failed on ${tl.topic}@${offset}: ${e.message}`); }
          if (tl.closed) return;
        }
      }
    } finally { tl.busy = false; }
  }

  return {
    kind: 'file', dir,
    async append(topic, msg, { encoded = null } = {}) { return write(topic, [msg], encoded); },
    async appendMany(topic, msgs, { encoded = null } = {}) { return msgs.length ? write(topic, msgs, encoded) : (open(topic, false)?.count ?? 0); },
    async offset(topic) { return open(topic, false)?.count ?? 0; },
    /// the file's own count, not this handle's: a second FileLog on the same dir (a miner beside the engine) sees
    /// what the writer wrote. Only COMPLETE lines count, so a reader that catches the appender mid-write waits.
    /// "No such file" is the ONLY thing that reads as an empty topic: any other failure to read it (EMFILE on a
    /// process out of descriptors, EIO) THROWS — `{ 0, 0 }` is what a sequencer starts index 0 on.
    async range(topic) {
      let buf; try { buf = fs.readFileSync(fileOf(topic)); } catch (e) { if (e && e.code === 'ENOENT') return { low: 0, high: 0 }; throw e; }
      let n = 0; for (let i = 0; i < buf.length; i++) if (buf[i] === 10) n++;
      return { low: 0, high: n };
    },
    async read(topic, fromOffset = 0, limit = Infinity, { exact = false } = {}) {
      const out = [];
      let buf;
      if (exact) { try { buf = fs.readFileSync(fileOf(topic), 'utf8'); } catch (e) { if (e && e.code === 'ENOENT') return out; throw e; } }
      else { const t = open(topic, false); if (!t) return out; try { buf = fs.readFileSync(t.file, 'utf8'); } catch { return out; } }
      const lines = buf.split('\n');
      // exact: every complete line of the range, and a record that does not parse is a HOLE, not a skip
      const from = Math.max(0, Number(fromOffset) || 0);
      if (exact) lines.pop();                                  // what follows the last newline is a write in progress
      let i = 0;
      for (const line of lines) {
        if (!line) { continue; }
        const offset = i++;
        if (offset < fromOffset) continue;
        if (out.length >= limit) { if (!exact) break; continue; }   // exact keeps counting: the count is the high mark
        try { out.push({ offset, value: JSON.parse(line), topic }); } catch {}
      }
      return exact ? exactRows(out, topic, from, Math.min(from + limit, i)) : out;
    },
    exists(topic) { return !!open(topic, false); },
    async topics() { try { return fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl')).map((f) => f.slice(0, -6)); } catch { return []; } },
    /// delete a topic: a shard's log, once its market has resolved and its quorum has finalised every index
    async drop(topic) { const key = SAFE(topic); const t = topics.get(key); if (t) { try { fs.closeSync(t.fd); } catch { } topics.delete(key); } try { fs.unlinkSync(path.join(dir, `${key}.jsonl`)); } catch { } return true; },
    /// the shard's OWNER creates its topics, explicitly, once. Readers never do (see open).
    async ensureTopic(topic) { open(topic, true); return true; },
    async subscribe(topic, fromOffset, handler, { create = false } = {}) {
      const tl = makeTail(topic, fromOffset, handler, create);
      tails.add(tl);
      if (!timer) { timer = setInterval(() => { for (const x of tails) pump(x); }, pollMs); timer.unref?.(); }
      await pump(tl);
      return { waiting: !!tl.waiting, topic, close() { tl.closed = true; tails.delete(tl); if (!tails.size && timer) { clearInterval(timer); timer = null; } }, stats: () => ({ offset: tl.offset, errors: tl.errors, waiting: !!tl.waiting }) };
    },
    async close() {
      closed = true;
      for (const tl of tails) tl.closed = true; tails.clear();
      if (timer) { clearInterval(timer); timer = null; }
      for (const t of topics.values()) { try { fs.closeSync(t.fd); } catch {} }
      topics.clear();
    },
  };
}

// ------------------------------------------------------------------------------------------------ KafkaLog
/// brokers: 'host:9092,host2:9092' or an array. clientId identifies this process in the broker's logs.
/// groupPrefix keeps two miners on one broker from sharing a consumer group — every miner must see EVERY record,
/// not a share of them (this is a replicated log, not a work queue; the earlier concept's `group.id: 'validators'`
/// load-balanced orders across validators, which is exactly what must NOT happen here). So it must be STABLE and
/// unique per consumer: pass the miner's address, or the engine's. It used to carry a random suffix per
/// subscription, which made a new consumer group every time anything subscribed to anything — 20,230 groups
/// against 307 topics on the live broker by 2026-11-21, each one a coordinator the broker keeps running. That is
/// why a fleet took days to bring up 101 shards: `startShard` awaits the subscription, and the subscription was
/// waiting on a coordinator buried under twenty thousand dead groups.
export async function createKafkaLog({ brokers, clientId = 'rolla-l3', groupPrefix = 'rolla-l3', ssl = undefined, sasl = undefined, logger = null, partitions = 1, replication = 1, acks = -1, connectionTimeout = 10000, retries = 2, readTimeoutMs = 15000, pollWaitMs = 15000,
  maxPart = 2 << 20, maxFetch = 4 << 20, reader: readerKind = 'kafkajs', readMaxMs = null,
  kafkajs = null,  // a stand-in for the kafkajs module ({ Kafka, logLevel }): a test's broker, so the admin's failures can be staged without one
  rebuildMs = 15000   // the least time between two rebuilds of the broker clients (rebuildClients below)
} = {}) {
  const list = Array.isArray(brokers) ? brokers : String(brokers || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!list.length) throw new Error('KafkaLog needs L3_KAFKA_BROKERS');
  let Kafka, logLevel;
  try { ({ Kafka, logLevel } = kafkajs || await import('kafkajs')); }
  catch (e) { throw new Error(`kafkajs is not installed (npm i kafkajs) — use L3_LOG=file instead: ${e.message}`); }
  // a bounded retry: an engine booting against a dead broker must fail in seconds and say so, not spend half a
  // minute in kafkajs's exponential backoff before anyone learns the log is unavailable
  const kafka = new Kafka({ clientId, brokers: list, ssl, sasl, connectionTimeout, logLevel: logLevel.ERROR, retry: { retries: Number(retries) } });
  let producer = kafka.producer({ allowAutoTopicCreation: true, idempotent: true, maxInFlightRequests: 1 });
  await producer.connect();
  let admin = kafka.admin(); await admin.connect();
  // A POISONED CLIENT (2026-12-01). kafkajs keeps, per admin and per producer, every topic it ever asked about or wrote
  // to, refreshes the metadata of ALL of them together, and throws for the whole answer when ANY of them is gone
  // (protocol/requests/metadata/v0/response.js). So when the engine's retirement sweep deleted 32 resolved shards'
  // topics, every miner's client failed every later metadata refresh: a new shard's fetchTopicOffsets kept answering
  // "This server does not host this topic-partition" (236+ start failures a miner, catch-up pool full), and new
  // markets got no finality until the miners were restarted. The cure is the restart's: a fresh admin and producer,
  // whose target sets hold only what is asked of them from then on. withLeader() asks for it when a topic the broker
  // LISTS still fails like that; at most once per CLIENT_REBUILD_MS.
  // The admin (the half a miner's offset questions poison) is rebuilt first and swapped on its own, so a producer that
  // cannot connect (a broker still loading refuses InitProducerId) does not keep the poisoned admin in place; whatever
  // was half-made is disconnected; a failed rebuild arms the same interval as a good one. A replaced client can be
  // reconnected by a kafkajs retrier that was still running on it, so the replaced ones are kept and disconnected
  // again a little later, and by close(). Nothing is rebuilt after close().
  const CLIENT_REBUILD_MS = Math.max(0, Number(rebuildMs) || 0);
  const POISON = /does not host this topic-partition|UNKNOWN_TOPIC_OR_PARTITION/i;
  const cstats = { rebuilds: 0, failed: 0, lastRebuildAt: 0, lastRebuildWhy: null, lastError: null };
  let rebuilding = null, closed = false; const retired = new Set();
  const retire = (c) => { if (!c) return; retired.add(c); c.disconnect().catch(() => { });
    const t = setTimeout(() => { c.disconnect().catch(() => { }); }, 10000); t.unref?.(); };
  async function fresh(make) { const c = make(); try { await c.connect(); return c; } catch (e) { try { await c.disconnect(); } catch { } throw e; } }
  function rebuildClients(why) {
    if (closed) return Promise.resolve(false);
    if (rebuilding) return rebuilding;
    if (Date.now() - cstats.lastRebuildAt < CLIENT_REBUILD_MS) return Promise.resolve(false);
    cstats.lastRebuildAt = Date.now();
    rebuilding = (async () => {
      let did = false;
      try { const a2 = await fresh(() => kafka.admin()); if (closed) { await a2.disconnect().catch(() => { }); return false; } const old = admin; admin = a2; retire(old); did = true; }
      catch (e) { cstats.failed++; cstats.lastError = `admin: ${e.message}`; logger && logger(`[l3log] rebuilding the broker admin failed: ${e.message}`); }
      try { const p2 = await fresh(() => kafka.producer({ allowAutoTopicCreation: true, idempotent: true, maxInFlightRequests: 1 })); if (closed) { await p2.disconnect().catch(() => { }); return did; } const old = producer; producer = p2; retire(old); did = true; }
      catch (e) { cstats.failed++; cstats.lastError = `producer: ${e.message}`; logger && logger(`[l3log] rebuilding the broker producer failed: ${e.message}`); }
      if (did) { cstats.rebuilds++; cstats.lastRebuildWhy = why; logger && logger(`[l3log] rebuilt the broker clients (${why}): a client that once touched a deleted topic fails every metadata refresh`); }
      return did;
    })().finally(() => { rebuilding = null; });
    return rebuilding;
  }
  /// `fn` once more after a rebuild when it failed like a poisoned client (an exact sign for calls that do not need the
  /// topic to exist: createTopics of a NEW topic, deleteTopics); otherwise its error as it was
  async function curing(what, fn) {
    try { return await fn(); }
    catch (e) { if (!POISON.test(e?.message || '') || !(await rebuildClients(what).catch(() => false))) throw e; return fn(); }
  }
  const known = new Set(); const consumers = new Set();
  // The native reader, when asked for: one connection and no consumer group for every topic this process follows
  // (engine/l3/kafka/reader.js). Produce and admin stay on kafkajs — they are rare and cost nothing — so this is a
  // swap of the read path only. `L3_LOG_READER=kafkajs` puts it back.
  let native = null, nativeConn = null;
  if (readerKind === 'native') {
    if (ssl || sasl) logger && logger('[l3log] L3_LOG_READER=native does not speak SSL or SASL yet — staying on kafkajs');
    else {
      const [h, p0] = String(list[0]).split(':');
      nativeConn = createConnection({ host: h, port: Number(p0 || 9092), clientId, logger });
      native = createReader({ conn: nativeConn, logger, partitionMaxBytes: maxPart, maxBytes: maxFetch, missingWaitMs: pollWaitMs });
      logger && logger(`[l3log] reading natively from ${h}:${p0 || 9092} — one connection, no consumer groups`);
    }
  }
  /// does the broker hold this topic? `known` is only ever a positive cache — a topic that is absent must be
  /// re-checked, because the shard's owner may create it at any moment.
  async function exists(topic) {
    if (known.has(topic)) return true;
    try { const list = await admin.listTopics(); if (list.includes(topic)) { known.add(topic); return true; } } catch { }
    return false;
  }
  /// The same question for a caller that will BUILD on the answer (range(), and through it every exact read): here
  /// "absent" is a positive answer — the broker listed its topics and this one is not among them — and a metadata
  /// request that FAILED throws. exists() above swallows the failure, which is right for a reader that waits and
  /// wrong for the boot replay: a listTopics that threw (a broker restarting, an admin timeout during a busy boot)
  /// read as "no such topic", the range as { 0, 0 }, the shard's log as empty — and a sequencer resumed on an empty
  /// log seals index 0 with prevRoot zero onto the end of a chain that is thousands of batches long.
  async function present(topic) {
    if (known.has(topic)) return true;
    const list = await admin.listTopics();
    if (!Array.isArray(list)) throw new Error(`the broker's topic list could not be read (asked for ${topic})`);
    if (list.includes(topic)) { known.add(topic); return true; }
    return false;
  }

  /// one partition, always. If the topic exists with more, say so loudly rather than sequencing into ambiguity.
  async function ensure(topic) {
    if (known.has(topic)) return;
    try { await curing(`create ${topic}`, () => admin.createTopics({ topics: [{ topic, numPartitions: partitions, replicationFactor: replication }], waitForLeaders: true })); } catch {}
    try {
      const md = await admin.fetchTopicMetadata({ topics: [topic] });
      const n = md.topics[0]?.partitions?.length || 1;
      if (n !== 1) throw new Error(`topic ${topic} has ${n} partitions; the L3 log needs exactly 1 (the partition order is the consensus)`);
    } catch (e) { if (/needs exactly 1/.test(e.message)) throw e; return; }   // not known yet: asked again next time
    known.add(topic);
  }
  /// a topic that was just auto-created has no leader for a moment and the broker answers "This server does not
  /// host this topic-partition" (or LEADER_NOT_AVAILABLE); a fresh shard's first offset/append/subscribe lands
  /// exactly there, so those wait for leadership instead of failing the shard
  // kafkajs's fetchTopicOffsets destructures `low.pop()` without checking it: when the broker's ListOffsets answer for
  // the low watermark comes back empty — seen once on shard 19092 at the 2026-11-29 boot, four shards replaying at once —
  // it throws a TypeError, "Cannot destructure property 'partitions' of 'low.pop(...)'". The same question a second
  // later answers. It is retried here like a leader that is not there yet; one that never clears still throws.
  const NO_LEADER = /does not host this topic-partition|LEADER_NOT_AVAILABLE|NOT_LEADER|UNKNOWN_TOPIC_OR_PARTITION|not the leader|Cannot destructure property 'partitions'/i;
  async function withLeader(what, fn, attempts = 20, topic = null) {
    for (let i = 0; ; i++) {
      try { return await fn(); }
      catch (e) {
        if (!NO_LEADER.test(e.message || '') || i >= attempts - 1) throw e;
        if (i === 0) logger && logger(`[l3log] ${what}: waiting for the partition leader (${e.message.slice(0, 60)})`);
        // past a fresh topic's first seconds without a leader: if the broker LISTS the topic, the client's view is what
        // is wrong (a poisoned target set, above) — a fresh client, then the same question again
        if (topic && i >= 2 && !closed && POISON.test(e.message || '')) {
          let listed = false; try { listed = (await admin.listTopics()).includes(topic); } catch { }
          if (listed) { try { await rebuildClients(`${what}: the broker lists ${topic} but the client cannot see it`); } catch (e2) { logger && logger(`[l3log] rebuilding the broker clients failed: ${e2.message}`); } }
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
  }
  async function send(topic, msgs, encoded = null) {
    await ensure(topic);
    const r = await withLeader(`produce ${topic}`, () => producer.send({ topic, acks, messages: msgs.map((m, i) => ({ key: String(m.shard ?? m.index ?? ''), value: encodedAt(encoded, i, m) })) }), 20, topic);
    const base = r?.[0]?.baseOffset ?? r?.[0]?.offset;
    return base != null ? Number(base) : -1;
  }

  const self = {
    kind: 'kafka', brokers: list,
    async append(topic, msg, { encoded = null } = {}) { return send(topic, [msg], encoded); },
    async appendMany(topic, msgs, { encoded = null } = {}) { return msgs.length ? send(topic, msgs, encoded) : self.offset(topic); },
    async offset(topic, { create = false } = {}) {
      if (create) await ensure(topic);
      else if (!(await exists(topic))) return 0;
      const o = await withLeader(`offsets ${topic}`, () => admin.fetchTopicOffsets(topic), 20, topic);
      return Number(o?.[0]?.high ?? 0);
    },
    exists,
    /// every topic the broker holds (the retirement sweep's input; '' on failure rather than a throw)
    async topics() { try { return await admin.listTopics(); } catch { return []; } },
    /// the native reader's counters, or null when this log reads through kafkajs
    readerStats: () => (native ? native.stats() : null),
    /// how often the admin/producer were rebuilt because their metadata was poisoned (see rebuildClients)
    clientStats: () => ({ ...cstats }),
    /// the shard's OWNER creates its topics, explicitly, once — readers never do
    async ensureTopic(topic) { await ensure(topic); known.add(topic); return true; },
    /// watermark-driven: the records the topic holds NOW from `fromOffset` (at most `limit`), returned as soon as
    /// they are all in — not after a fixed window. A new consumer group's first rebalance can take seconds on a
    /// broker (group.initial.rebalance.delay), longer than the 3 s this used to wait: the sequencer's tail read
    /// (resume()) came back empty and a restarted shard would have started a second chain from index 0. Verified
    /// against the Fly broker by log-kafka.test.mjs. A read that is still short at readTimeoutMs returns what it has.
    ///
    /// `{ exact: true }` is the read for a caller that will BUILD on the answer (the engine's boot replay, the
    /// sequencer's tail): the range is clamped to what the topic holds — [max(from, low), min(from + limit, high)),
    /// so a page below a front that retention trimmed is not waited for — and a window that closes short THROWS
    /// L3_SHORT_READ instead of returning. Without it nothing changes.
    async read(topic, fromOffset = 0, limit = 500, { exact = false } = {}) {
      const from = Math.max(0, Number(fromOffset) || 0);
      if (exact) {
        const { low, high } = await self.range(topic);
        return readWindow({ subscribe: self.subscribe, topic, lo: Math.max(from, low), hi: Math.min(from + (Number(limit) || 0), high), timeoutMs: readTimeoutMs, maxMs: readMaxMs, exact: true, logger });
      }
      const high = await self.offset(topic);
      const want = Math.min(Number(limit) || 0, Math.max(0, high - from)); if (want <= 0) return [];
      return readWindow({ subscribe: self.subscribe, topic, lo: from, hi: from + want, timeoutMs: readTimeoutMs, exact: false, logger });
    },
    /// { low, high }: the first offset the broker still holds (retention moves it — `orders.19085` begins at 3,103)
    /// and the next one to be written. A topic the broker SAYS it does not hold is { 0, 0 }; a broker that could not
    /// be asked, or whose answer names no partition, is an error (see present()) — never an empty log.
    async range(topic) {
      if (!(await present(topic))) return { low: 0, high: 0 };
      let o;
      try { o = await withLeader(`offsets ${topic}`, () => admin.fetchTopicOffsets(topic), 20, topic); }
      catch (e) { known.delete(topic); throw e; }      // the topic may be gone: the next call asks the broker again rather than this cache
      const p = Array.isArray(o) ? (o.find((x) => Number(x.partition) === 0) || o[0]) : null;
      const hi = p == null ? NaN : Number(p.high), lo = p == null ? NaN : Number(p.low ?? 0);
      if (!Number.isFinite(hi) || hi < 0 || !Number.isFinite(lo)) throw new Error(`offsets ${topic}: the broker's answer names no partition (${JSON.stringify(o ?? null).slice(0, 80)})`);
      return { low: Math.min(hi, Math.max(0, lo)), high: hi };
    },
    /// delete a topic (scratch topics of a check; never a shard's)
    async drop(topic) { known.delete(topic); await curing(`drop ${topic}`, () => admin.deleteTopics({ topics: [topic] })); },
    /// the retirement sweep, after it dropped topics: a fresh producer, whose target set no longer names them (an old
    /// one, on a broker that auto-creates, would bring them back at its next metadata refresh)
    rebuildClients: (why) => rebuildClients(why),
    /// `create` false makes this a pure reader. A shard's log is deleted once its market has resolved and its quorum
    /// has finalised every index; a reader that creates on subscribe resurrects that topic — empty, and still holding
    /// the broker's per-topic floor — the moment any miner sweeps it, which is why deleting them by hand never stuck.
    /// kafkajs's consumer auto-creates too, so BOTH that flag and `ensure` have to go for a reader.
    async subscribe(topic, fromOffset, handler, { create = false } = {}) {
      if (create) await ensure(topic);
      // The native reader (engine/l3/kafka): every topic this process follows on ONE connection in ONE Fetch, with
      // no consumer group at all. Measured against the 14 live shards this fleet was following, over this broker:
      // subscribe 2 ms against 24,941 ms, first record p50 2.1 s against 14.2 s, 1 connection and 0 groups against
      // 14 and 14. The group was never wanted — every miner must see every record — and working around it is what
      // left 20,230 Empty groups on the broker and made a fleet take 45 minutes to pick up 79 shards.
      // A missing topic is the reader's own business: it backs off and attaches when the topic appears, which is
      // the same contract as the kafkajs path below and the reason this returns without waiting.
      if (native) {
        const h = native.subscribe(topic, Math.max(0, Number(fromOffset) || 0), handler);
        // `waiting` keeps the same meaning the kafkajs path gives it (miner.js logs it): the topic is not on the
        // broker yet. It is a getter, because with the native reader that can become true later — a shard whose
        // sequencer has not booted — and stop being true without the handle changing.
        return { async close() { h.close(); }, stats: () => h.stats(), get waiting() { return h.stats().waiting; } };
      }
      else if (!(await exists(topic))) {
        // Wait for it rather than hand back a dead handle. A reader must not create the topic — that is what let a
        // retired shard's log come back, empty and still holding the broker's per-topic floor — but it must also not
        // give up: the engine's quorum subscribes to a shard's votes topic before any miner has voted, and a shard
        // the sequencer boots a moment later would be stranded. The probe backs off to pollWaitMs, so a shard that
        // is retired for good costs one cheap listTopics per interval and never comes back.
        let wait = 250, timer = null, real = null, closed2 = false;
        const tryAttach = async () => {
          if (closed2) return;
          try {
            if (await exists(topic)) { real = await self.subscribe(topic, fromOffset, handler, { create: false }); if (closed2) real.close(); return; }
          } catch { }
          wait = Math.min(pollWaitMs, wait * 2);
          timer = setTimeout(tryAttach, wait); timer.unref?.();
        };
        timer = setTimeout(tryAttach, wait); timer.unref?.();
        return { waiting: true, topic, close() { closed2 = true; if (timer) clearTimeout(timer); if (real) real.close(); }, stats: () => (real ? real.stats() : { offset: -1, errors: 0, waiting: true }) };
      }
      // stable per (consumer, topic): the same miner re-subscribing after a restart REUSES its group instead of
      // leaving another behind. Nothing is ever committed to it (`autoCommit: false`) and the seek below is
      // authoritative, so the group is a name, not a cursor.
      const groupId = `${groupPrefix}-${topic}`;
      // A batch of 2,000 orders is ~1.2 MB; kafkajs's default fetch (1 MiB per partition) then carries ONE batch per
      // round trip, and a miner far from the broker pays that round trip per batch on top of its own work. So this
      // asked for 16 MiB a fetch, 8 MiB a partition — sized for ONE shard, which is what a miner was when it was
      // written. A fleet member holds two subscriptions per shard and ~101 shards, so the same numbers became 202
      // consumers each sizing its fetch for a 2,000-order batch, on a 1 GB machine. All three miners were
      // OOM-killed roughly every fifty minutes (`exit_code=137, oom_killed=true`), which is why they never
      // finished their first reconcile and sat at `starting: true` with 10 to 19 of their shards up for two days.
      // The defaults below are sized for a fleet and still clear the worst single batch; L3_KAFKA_MAX_BYTES and
      // L3_KAFKA_FETCH_PARTITION raise them for a process that really does mine one busy shard.
      const consumer = kafka.consumer({ groupId, sessionTimeout: 30000, allowAutoTopicCreation: !!create, maxBytesPerPartition: maxPart, maxBytes: maxFetch, maxWaitTimeInMs: 50 });
      await consumer.connect();
      await withLeader(`subscribe ${topic}`, () => consumer.subscribe({ topic, fromBeginning: true }));
      let seeked = false;
      await consumer.run({
        autoCommit: false,          // the offset lives in the caller's `fromOffset`, never in the broker
        eachMessage: async ({ message, partition }) => {
          const offset = Number(message.offset);
          if (offset < fromOffset) return;
          let value; try { value = JSON.parse(message.value.toString('utf8')); } catch { return; }
          await handler({ offset, value, topic, partition });
        },
      });
      // Seek must happen after run(), and it happens for offset 0 too. With a per-subscription group id a fresh
      // group always began at 0 and seeking 0 was a no-op; with a stable group the broker may remember where that
      // group once was, so "from the beginning" has to be stated rather than assumed — the votes topic is re-read
      // from 0 at every start and finality depends on it.
      if (!seeked) { try { consumer.seek({ topic, partition: 0, offset: String(Math.max(0, fromOffset)) }); seeked = true; } catch (e) { logger && logger(`[l3log] seek failed on ${topic}: ${e.message}`); } }
      consumers.add(consumer);
      return { async close() { consumers.delete(consumer); try { await consumer.disconnect(); } catch {} } };
    },
    async close() {
      closed = true; if (rebuilding) { try { await rebuilding; } catch { } }
      for (const c of retired) { try { await c.disconnect(); } catch { } }
      retired.clear();
      if (native) { try { await native.stop(); } catch { } }
      if (nativeConn) { try { nativeConn.close(); } catch { } }
      for (const c of consumers) { try { await c.disconnect(); } catch {} }
      consumers.clear();
      try { await producer.disconnect(); } catch {}
      try { await admin.disconnect(); } catch {}
    },
  };
  return self;
}

/// pick an implementation from the environment: L3_LOG=file|kafka (default file), L3_LOG_DIR, L3_KAFKA_BROKERS.
/// `groupPrefix` must be stable across restarts and unique to this consumer (see createKafkaLog): the miner's
/// address, or L3_GROUP. Falling back to the clientId is what the engine does, and a clientId carrying a pid is
/// how groups accumulated in the first place — so pass one.
export async function createLog({ env = process.env, dir = null, clientId = 'rolla-l3', groupPrefix = null, logger = null } = {}) {
  const kind = (env.L3_LOG || 'file').toLowerCase();
  if (kind === 'kafka' || kind === 'redpanda') {
    return createKafkaLog({ brokers: env.L3_KAFKA_BROKERS || '127.0.0.1:9092', clientId, logger,
      groupPrefix: groupPrefix || env.L3_GROUP || clientId,
      replication: Number(env.L3_KAFKA_REPLICATION || 1), retries: Number(env.L3_KAFKA_RETRIES || 2), readTimeoutMs: Number(env.L3_KAFKA_READ_MS || 15000),
      readMaxMs: env.L3_KAFKA_READ_MAX_MS ? Number(env.L3_KAFKA_READ_MAX_MS) : null,
      maxPart: Math.max(1 << 20, Number(env.L3_KAFKA_FETCH_PARTITION || 2 << 20)),
      maxFetch: Math.max(1 << 20, Number(env.L3_KAFKA_MAX_BYTES || 4 << 20)),
      reader: (env.L3_LOG_READER || 'kafkajs').toLowerCase(),
      connectionTimeout: Number(env.L3_KAFKA_CONNECT_MS || 10000),
      ssl: env.L3_KAFKA_SSL === '1' ? {} : undefined,
      sasl: env.L3_KAFKA_USER ? { mechanism: env.L3_KAFKA_MECHANISM || 'scram-sha-256', username: env.L3_KAFKA_USER, password: env.L3_KAFKA_PASS || '' } : undefined });
  }
  if (kind !== 'file') throw new Error(`L3_LOG must be file or kafka, not ${kind}`);
  return createFileLog({ dir: dir || env.L3_LOG_DIR || path.join(env.L3_DIR || (env.DATA_DIR ? path.join(env.DATA_DIR, 'l3') : '.l3'), 'log'), logger, fsync: env.L3_LOG_FSYNC === '1' });
}

export const ordersTopic = (shard) => `orders.${SAFE(shard)}`;
export const votesTopic = (shard) => `votes.${SAFE(shard)}`;
