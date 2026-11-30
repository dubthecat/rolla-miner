// engine/l3/miner/native-core.js — the native book and the batch roots IN PROCESS (native/book/rollbook.node).
//
// What this is for (docs/L3-NATIVE-BOOK.md §12): one market's order throughput is capped first by the JS sequencer
// (~21–31k ops/s per process: matcher.js, ordersRoot, fillsRoot, encoding) and then by each miner's single-thread
// replay (~50k ops/s). The C++ book matches at 1.6–2.8M ops/s, but behind bookd's process boundary a synchronous
// caller paid 4–10 µs an order for the trip, which is why L3_NATIVE stayed off. Loaded as a Node-API addon there is
// no trip. Two flags, both OFF by default, each falling back to the JavaScript path (with one log line) when the
// addon is not built or does not load:
//
//   L3_NATIVE_SEQ=1      the engine's sequencer: book.js's matchers, the rig's replay books and createSequencer's
//                        ordersRoot / fillsRoot / batchRoot
//   L3_NATIVE_REPLAY=1   a miner's replay: its shard state's books and the same three roots
//   L3_NATIVE_BOOK=0     with either: the native ROOTS only, matcher.js keeps the book (per op from JavaScript the
//                        C++ book is not faster than matcher.js — docs/L3-NATIVE-BOOK.md §12.3; the roots are 2×)
//   L3_NATIVE_CHECK=1    with either: compute the JavaScript root as well, count any difference, and USE the
//                        JavaScript one (what to run for a day on a new platform, like L3_ROOTS=check)
//   L3_NATIVE_ADDON=…    where rollbook.node is, when it is not in native/book beside this tree; `none` never loads it
//                        (the switch-off that needs no rebuild, and how the tests prove the fallback)
//
// NOTHING ON THE WIRE CHANGES. Not a root, not a digest, not a signed field: the native book is matcher.js fill for
// fill (same fills, same resting orders, same sequence numbers — native-diff.test.mjs, 100k+ random ops), and a root
// comes from the addon only when it accepted every input as a strict subset of merkle-fast.js's shapes; for anything
// else it answers null and merkle.js computes it (the reference's error for a malformed op included). A miner on this
// path and a deployed JS miner sign the same votes.
//
// The book (createCoreBook) has createBook()'s whole surface — add / cancel / depth / best / get / orders / restore /
// preview / size / seq — so the shard state, book.js and checkpoint.js take it unchanged. Two things it does that
// bookd's client could not:
//
//   * `rem`, the genesis carry of a shard generation (docs/L3-MINERS.md §7.4): add({ …, remaining }) matches, rests
//     and is refused with what is left while keeping the signed size, as matcher.js does;
//   * `restore` (checkpoints, the rig's reconcile, a genesis swap): the same validation as matcher.js (it runs it),
//     every sequence number and the book's own counter put back.
//
// And one thing that makes "fill for fill" hold for ANY input rather than for a tick grid: the C++ book is a grid
// (tickSize, default 1e14) up to a limit (default 10,000 ticks = 1.0) with sizes below 2^96. An add it cannot
// represent — an off-grid price, a price above the limit, a size or rem it does not carry, a price that is not a
// bigint — first MOVES that book to matcher.js (its resting orders with their seq, its counter, via restore) and then
// applies the op there. The move is exact, it happens at most once per book, and it is counted (`migrations`): on
// real flow it is zero, and a book that moved keeps working at JavaScript speed rather than refusing anything.
//
// This file lives in engine/l3/miner because the public miner repo copies that directory verbatim; it imports only
// node built-ins, ../matcher.js and ./merkle.js. The addon is found beside either layout: the monorepo's
// rollmarkets/native/book (../../../native/book from here) or the miner repo's native/book (../../native/book).
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { createBook } from '../matcher.js';
import { ordersRootOf, fillsRootOf, batchRootOf, shardId } from './merkle.js';
import { writeOrder, writeFill, writeResting } from './merkle-fast.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REQ = createRequire(import.meta.url);

// ------------------------------------------------------------------------------------------------ loading
export const CORE = { ok: false, tried: false, why: 'not loaded yet', path: null, addon: null, warned: false };
/// where rollbook.node may be, in order. L3_NATIVE_ADDON names THE binary (a checksummed prebuilt, say): then it is
/// the only candidate — one that does not load means the JavaScript path with a log line naming it, never some other
/// rollbook.node that happens to sit in the tree (review r1).
export function addonCandidates(env = process.env) {
  if (env && env.L3_NATIVE_ADDON && env.L3_NATIVE_ADDON !== 'none') return [path.resolve(String(env.L3_NATIVE_ADDON))];
  const out = [];
  out.push(path.resolve(HERE, '../../../native/book/rollbook.node'));      // the monorepo: rollmarkets/engine/l3/miner
  out.push(path.resolve(HERE, '../../native/book/rollbook.node'));         // the miner repo: src/miner
  out.push(path.resolve(HERE, 'rollbook.node'));                          // a prebuilt dropped beside this file
  return [...new Set(out)];
}
/// the addon, or null. Loaded once; a failure is remembered (CORE.why) and never retried in this process.
export function loadCore({ env = process.env } = {}) {
  if (CORE.tried) return CORE.addon;
  CORE.tried = true;
  if (env && env.L3_NATIVE_ADDON === 'none') { CORE.why = 'L3_NATIVE_ADDON=none'; return null; }
  const tried = [];
  for (const p of addonCandidates(env)) {
    if (!fs.existsSync(p)) { tried.push(`${p} (absent)`); continue; }
    try {
      const a = REQ(p);
      if (!a || typeof a.newBook !== 'function' || typeof a.ordersRootText !== 'function' || a.version !== 2) { tried.push(`${p} (not this addon, or an older build of it)`); continue; }
      CORE.addon = a; CORE.ok = true; CORE.path = p; CORE.why = null;
      return a;
    } catch (e) { tried.push(`${p} (${e.message.split('\n')[0]})`); }
  }
  CORE.why = env && env.L3_NATIVE_ADDON ? `L3_NATIVE_ADDON=${env.L3_NATIVE_ADDON} did not load: ${tried.join('; ')} (only the named binary is tried)` : `rollbook.node did not load: ${tried.join('; ')} — run make -C native/book addon`;
  return null;
}
/// the addon for a flag that asked for it, or null with ONE log line per process saying why the JS path runs instead
export function coreFor(what, { env = process.env, logger = null } = {}) {
  const a = loadCore({ env });
  if (!a && !CORE.warned) { CORE.warned = true; (logger || console.log)(`[l3native] ${what} asked for the native core, which is not available (${CORE.why}); using the JavaScript path`); }
  return a;
}
/// which flags are on in this environment
export const nativeFlags = (env = process.env) => ({ seq: env.L3_NATIVE_SEQ === '1', replay: env.L3_NATIVE_REPLAY === '1', check: env.L3_NATIVE_CHECK === '1' });

// ------------------------------------------------------------------------------------------------ the shared io
// ONE io buffer per process, shared by every book (calls are synchronous and a result is read before the next call),
// and one pack buffer for the roots. Slots: see addon.cpp ("the io layout").
const OUT = 16, FILL_AT = 24, FILL_W = 8, ORDER_W = 11, LEVEL_W = 4;
let IO = null, F = null, U = null;
function ioFor(A, slots = 1 << 14) {
  if (IO && F.length >= slots) return;
  IO = new ArrayBuffer(Math.max(slots, F ? F.length * 2 : 0) * 8); F = new Float64Array(IO); U = new BigUint64Array(IO);
  A.setIo(IO);
}
let PACK = null, P8 = null, PDV = null;
function packFor(A, bytes) {
  if (PACK && PACK.byteLength >= bytes) return;
  PACK = new ArrayBuffer(Math.max(bytes, PACK ? PACK.byteLength * 2 : 1 << 20)); P8 = new Uint8Array(PACK); PDV = new DataView(PACK);
  A.setPack(PACK);
}
const M64 = 0xffffffffffffffffn, M96 = 1n << 96n;
/// a bigint below 2^96 into slots s, s + 1 (lo, hi)
const put128 = (s, v) => { if (v <= M64) { U[s] = v; U[s + 1] = 0n; } else { U[s] = v; U[s + 1] = v >> 64n; } };
const get128 = (s) => (F[s + 1] === 0 ? U[s] : (U[s + 1] << 64n) | U[s]);   // all-zero bits read as +0 through F

// ------------------------------------------------------------------------------------------------ the book
const REASONS = [null, 'duplicate', 'bad order', 'would cross'];
export const coreStats = { books: 0, migrations: 0, lastMigration: null, adds: 0, cancels: 0, regrows: 0 };

/**
 * createCoreBook({ tickSize = 1e14, tickLimit = 10000, logger, key }) — createBook()'s surface on the in-process C++
 * book. Throws when the addon is not loaded (callers go through coreBookFactory, which falls back).
 */
export function createCoreBook({ tickSize = 10n ** 14n, tickLimit = 10000, logger = null, key = '', addon = null } = {}) {
  const A = addon || loadCore();
  if (!A) throw new Error(`the native core is not available: ${CORE.why}`);
  ioFor(A);
  const TS = BigInt(tickSize), LIM = Number(tickLimit), LIMP = BigInt(LIM) * TS;
  let H = A.newBook(TS, LIM, 1024);
  const PX = [];                                          // tick → price bigint, built on first use
  const TICK = new Map();                                 // price bigint → tick (see add)
  const px = (t) => PX[t] ?? (PX[t] = BigInt(t) * TS);
  // identity: the C++ book speaks 64-bit ids; these are the engine's hashes and users. A hash has an id only while
  // it RESTS (matcher.js's byHash has the same contents); ids are recycled through a free list once their order has
  // left, so hashOf / tsOf stay as long as the book is deep, not as long as its history.
  const ids = new Map();          // hash → id   (resting orders)
  const hashOf = [undefined], tsOf = [0];
  const free = [];
  const uids = new Map();         // user → uid  (never pruned: a user is a few bytes)
  const users = [undefined];      // uid → user
  let js = null;                  // matcher.js, once this book has moved (see the header)
  coreStats.books++;
  const uidOf = (u) => { let i = uids.get(u); if (i === undefined) { i = users.length; users.push(u); uids.set(u, i); } return i; };
  const bitsOf = (o) => (o.buy ? 1 : 0) | (o.postOnly ? 2 : 0) | (o.ioc ? 4 : 0);
  const takeId = () => (free.length ? free.pop() : hashOf.push(undefined) - 1);
  const forget = (id) => { const h = hashOf[id]; if (h !== undefined) { ids.delete(h); hashOf[id] = undefined; tsOf[id] = 0; free.push(id); } };
  const pubAt = (s) => {          // the order body at slot s → matcher.js's pub() shape, key order included
    const id = F[s + 1], flags = F[s + 9];
    return { hash: hashOf[id] ?? null, user: users[F[s + 2]], buy: F[s + 10] === 1, price: px(F[s + 4]), size: get128(s + 5), remaining: get128(s + 7),
             postOnly: (flags & 1) !== 0, ioc: (flags & 2) !== 0, ts: tsOf[id] || 0, seq: F[s + 3] };
  };

  /// move to matcher.js: every resting order with its seq, the counter, the clocks — then the C++ book is freed
  function migrate(why) {
    if (js) return js;
    const rows = nativeOrders(null);
    F[0] = H; const counter = A.seq();
    const b = createBook();
    b.restore(rows, { seq: counter });
    js = b; A.freeBook(H); H = -1; ids.clear();
    coreStats.migrations++; coreStats.lastMigration = { key: String(key), why, resting: rows.length, at: Date.now() };
    if (logger) logger(`[l3native] book ${key || '?'} moved to matcher.js (${why}; ${rows.length} resting) — exact, and it stays there`);
    return js;
  }
  function nativeOrders(user) {
    const filter = user != null;
    const uid = filter ? uids.get(user) : 0;
    if (filter && uid === undefined) return [];
    F[0] = H; F[10] = uid || 0; F[11] = filter ? 1 : 0;
    let n = A.orders();
    if (n < 0) { ioFor(A, -n + 64); coreStats.regrows++; F[0] = H; F[10] = uid || 0; F[11] = filter ? 1 : 0; n = A.orders(); }
    const out = new Array(n);
    for (let i = 0; i < n; i++) out[i] = pubAt(OUT + i * ORDER_W);
    return out;
  }

  function add(o) {
    if (js) return js.add(o);
    const price = o.price, size = o.size, rem = o.remaining;
    // what the C++ book cannot represent moves the book to matcher.js FIRST (nothing has been applied yet)
    if (typeof price !== 'bigint' || typeof size !== 'bigint' || (rem != null && typeof rem !== 'bigint')) return migrate('a price or size that is not a bigint').add(o);
    // price → tick, through a cache: a book sees the same few hundred prices over and over, and a BigInt division and
    // remainder per add cost more than the Map lookup (-1: not this book's, 0: <= 0, a 'bad order')
    let tick = TICK.get(price);
    if (tick === undefined) {
      tick = price <= 0n ? 0 : (price > LIMP || price % TS !== 0n) ? -1 : Number(price / TS);
      if (TICK.size >= 65536) TICK.clear();
      TICK.set(price, tick);
    }
    if (tick < 0) return migrate(`price ${price} is not on the ${TS} grid inside (0, ${LIM}] ticks`).add(o);
    if (size >= M96) return migrate(`size ${size} is wider than the native book carries`).add(o);
    if (rem != null && (rem <= 0n || rem > size)) return migrate(`rem ${rem} outside (0, ${size}]`).add(o);
    const hash = o.hash;
    const known = ids.get(hash);
    const id = known === undefined ? takeId() : known;
    F[0] = H; F[1] = id; F[2] = uidOf(o.user); F[3] = bitsOf(o) | (rem != null ? 8 : 0); F[4] = tick;
    if (size > 0n) put128(5, size); else { U[5] = 0n; U[6] = 0n; }
    if (rem != null) put128(7, rem);
    let n = A.add();
    // the header first: a regrow below replaces the buffer, and copyFills() rewrites only the fills
    const seq = F[OUT], reason = REASONS[F[OUT + 4]], rested = F[OUT + 5] === 1, remaining = get128(OUT + 1);
    if (n < 0) { ioFor(A, -n + 64); coreStats.regrows++; F[0] = H; n = A.copyFills(); }
    coreStats.adds++;
    const fills = new Array(n), taker = o.user, takerBuys = !!o.buy;
    for (let k = 0; k < n; k++) {
      const s = FILL_AT + k * FILL_W, mid = F[s + 1], makerRemaining = get128(s + 6);
      fills[k] = { seq: F[s], makerHash: hashOf[mid], takerHash: hash, maker: users[F[s + 2]], taker, price: px(F[s + 3]), size: get128(s + 4), takerBuys, makerRemaining };
      if (makerRemaining === 0n) forget(mid);
    }
    if (rested) { ids.set(hash, id); hashOf[id] = hash; tsOf[id] = o.ts || 0; }
    else if (known === undefined) free.push(id);           // never rested: the id goes straight back
    return { fills, rested, remaining, reason, seq };
  }
  function cancel(hash) {
    if (js) return js.cancel(hash);
    const id = ids.get(hash);
    if (id === undefined) return null;
    F[0] = H; F[1] = id;
    if (!A.cancel()) return null;
    coreStats.cancels++;
    const o = pubAt(OUT);
    forget(id);
    return o;
  }
  function get(hash) {
    if (js) return js.get(hash);
    const id = ids.get(hash);
    if (id === undefined) return null;
    F[0] = H; F[1] = id;
    return A.get() ? pubAt(OUT) : null;
  }
  function orders(user = null) {
    if (js) return js.orders(user);
    return nativeOrders(user ? user : null);              // matcher.js: `!user || o.user === user`
  }
  function depth(n = 25) {
    if (js) return js.depth(n);
    const want = Number.isInteger(n) && n >= 0 ? n : 1e9;  // anything else: everything, then JS's own slice(0, n)
    F[0] = H; F[10] = want;
    const r = A.depth();
    if (r < 0) { ioFor(A, -r + 64); coreStats.regrows++; F[0] = H; F[10] = want; A.depth(); }
    const nb = F[OUT], na = F[OUT + 1], lv = (s) => ({ price: px(F[s]), size: get128(s + 1), orders: F[s + 3] });
    const bids = new Array(nb), asks = new Array(na);
    for (let i = 0; i < nb; i++) bids[i] = lv(OUT + 2 + i * LEVEL_W);
    for (let i = 0; i < na; i++) asks[i] = lv(OUT + 2 + (nb + i) * LEVEL_W);
    F[0] = H;
    return { bids: want === n ? bids : bids.slice(0, n), asks: want === n ? asks : asks.slice(0, n), seq: A.seq() };
  }
  function best() {
    if (js) return js.best();
    F[0] = H; A.best();
    return { bid: F[OUT] < 0 ? null : px(F[OUT]), ask: F[OUT + 1] < 0 ? null : px(F[OUT + 1]) };
  }
  /// what a taker would get right now. matcher.js walks every far level priced within `price`; the C++ book takes a
  /// tick, so a buy's limit is floor(price / tick) and a sell's ceil(price / tick) — the same levels.
  function preview(buy, price, size) {
    if (js) return js.preview(buy, price, size);
    if (typeof price !== 'bigint' || typeof size !== 'bigint' || size >= M96) return slowPreview(buy, price, size);
    if (size <= 0n) return { filled: 0n, cost: 0n, fills: 0, avg: null };
    let t;
    if (buy) t = price < TS ? 0 : (price > LIMP ? LIM : Number(price / TS));
    else t = price <= 0n ? 0 : (price > LIMP ? LIM + 1 : Number((price + TS - 1n) / TS));
    F[0] = H; F[3] = buy ? 1 : 0; F[4] = t; put128(5, size);
    A.preview();
    const filled = get128(OUT), cost = U[OUT + 2] | (U[OUT + 3] << 64n) | (U[OUT + 4] << 128n) | (U[OUT + 5] << 192n);
    return { filled, cost, fills: F[OUT + 6], avg: filled > 0n ? cost / filled : null };
  }
  /// matcher.js's preview over this book's orders, for the shapes the C++ one does not take (absurd sizes)
  function slowPreview(buy, price, size) {
    const far = nativeOrders(null).filter((o) => o.buy !== !!buy);
    far.sort((a, b) => (a.price === b.price ? a.seq - b.seq : (buy ? (a.price < b.price ? -1 : 1) : (a.price > b.price ? -1 : 1))));
    let left = size, cost = 0n, n = 0, at = null;
    for (const r of far) {
      if (buy ? r.price > price : r.price < price) break;
      if (at !== null && r.price !== at && left === 0n) break;
      at = r.price;
      if (!(left > 0n)) continue;
      const s = r.remaining < left ? r.remaining : left; left -= s; cost += s * r.price; n++;
    }
    return { filled: size - left, cost, fills: n, avg: size - left > 0n ? cost / (size - left) : null };
  }
  /// matcher.js restore(), exactly: its own validation runs first (a JS book is built and restored), and only a book
  /// the C++ side carries is copied into it — otherwise this book simply IS that JS book from now on
  function restore(snapshot, opts = {}) {
    if (js) return js.restore(snapshot, opts);
    F[0] = H;
    if (A.size()) throw new Error('restore: this book already holds orders');
    const before = A.seq();                                  // a book that was used: its counter, spent numbers included
    let tmp = createBook();
    const n = tmp.restore(snapshot, opts);
    // no counter given: matcher.js keeps its own when it is above the newest restored order (`else if (top > seq)`);
    // tmp is a fresh book, so its counter is that order's alone — put this book's back (review r1). A fresh JS book
    // restored WITH that counter is the same book with the right counter (the value passed the validation above).
    if ((opts == null || opts.seq == null) && before > tmp.seq) { tmp = createBook(); tmp.restore(snapshot, { seq: before }); }
    const rows = tmp.orders();
    const fits = rows.every((o) => typeof o.price === 'bigint' && o.price > 0n && o.price <= LIMP && o.price % TS === 0n && o.size < M96 && o.remaining > 0n && o.remaining <= o.size);
    if (!fits) {
      js = tmp; A.freeBook(H); H = -1;
      coreStats.migrations++; coreStats.lastMigration = { key: String(key), why: 'restored a book the native grid cannot hold', resting: rows.length, at: Date.now() };
      if (logger) logger(`[l3native] book ${key || '?'} restored into matcher.js (a price off the grid, or a size it cannot hold)`);
      return n;
    }
    for (const o of rows) {
      const id = takeId();
      F[0] = H; F[1] = id; F[2] = uidOf(o.user); F[3] = bitsOf(o); F[4] = Number(o.price / TS); put128(5, o.size); put128(7, o.remaining); F[9] = o.seq;
      if (!A.restoreOrder()) throw new Error(`restore: the native book refused ${o.hash}`);
      ids.set(o.hash, id); hashOf[id] = o.hash; tsOf[id] = o.ts || 0;
    }
    F[0] = H; F[9] = tmp.seq; A.setSeq();
    return n;
  }
  function close() { if (H >= 0) { A.freeBook(H); H = -1; } js = null; ids.clear(); }
  return {
    add, cancel, depth, best, get, orders, restore, preview, close, native: 'core',
    get size() { if (js) return js.size; F[0] = H; return A.size(); },
    get seq() { if (js) return js.seq; F[0] = H; return A.seq(); },
    get migrated() { return !!js; },
    /// the C++ book's transcript and book hashes (book.hpp state_hash / book_hash); null hashes once migrated
    stat() { if (js) return { seq: js.seq, resting: js.size, migrated: true }; F[0] = H; const [seq, resting, stateHash, bookHash] = A.stat(); return { seq, resting, stateHash, bookHash, migrated: false }; },
  };
}

/// (key) => book for the shard state / book.js: the in-process native book, or null when the addon is not there
/// (the caller keeps matcher.js). `env.L3_TICK_SIZE` / `L3_TICK_LIMIT` set the grid.
export function coreBookFactory({ env = process.env, logger = null, what = 'L3_NATIVE' } = {}) {
  const A = coreFor(what, { env, logger });
  if (!A) return null;
  const tickSize = BigInt(env.L3_TICK_SIZE || 10n ** 14n), tickLimit = Number(env.L3_TICK_LIMIT || 10000);
  return (key) => createCoreBook({ tickSize, tickLimit, logger, key, addon: A });
}

// ------------------------------------------------------------------------------------------------ the roots
// ordersRoot and fillsRoot: the hex fields of the whole batch go to the addon as ONE string (V8 builds a rope, the
// addon flattens it once) and the amounts as 64-bit words in the pack buffer; the addon validates and decodes every
// field and builds merkle.js's leaves (an order's amounts travel in the text too, as the decimal strings a serialized
// order already holds). Writing the preimages here with merkle-fast.js's writers instead (the first version, still what
// the resting root uses) spent ~60 % of the root in JavaScript hex parsing.
//
// What is accepted is a STRICT SUBSET of merkle-fast.js's inputs, field by field (the checks below mirror its
// writeOrder / writeFill, and the addon refuses non-hex, a missing prefix and non-ASCII): a hash is a string of
// 0x/0X + 64 hex digits, an address 0x + 40, a signature 0x + 130 or falsy; an order's amount is a bigint or safe
// integer >= 0, or a string of plain decimal digits, below 2^128; a fill's goes through BigInt() exactly as merkle-fast
// does and must land in [0, 2^128).
// Anything else answers null, and merkle.js decides (fast, then the reference, whose error a malformed op gets).
const ORDER_LEAF = 289, FILL_LEAF = 257, RESTING_LEAF = 193;
let PW = null;                                            // the pack buffer as 64-bit words
const words = (A, n) => { packFor(A, n * 8 + 64); if (!PW || PW.buffer !== PACK) PW = new BigUint64Array(PACK); return PW; };
const M128 = 1n << 128n;
const has0x = (s) => s.charCodeAt(0) === 48 && (s.charCodeAt(1) | 32) === 120;
const isHex = (s, n) => typeof s === 'string' && s.length === n && has0x(s);
/// merkle-fast.js putAmount's conversions, then the native range [0, 2^128); null = decline
function amt(v) {
  let x;
  if (typeof v === 'bigint') x = v;
  else if (typeof v === 'string') { try { x = BigInt(v); } catch { return null; } }
  else if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) x = BigInt(v);
  else return null;
  return x >= 0n && x < M128 ? x : null;
}
const put = (W, w, x) => { W[w] = x; W[w + 1] = x > M64 ? x >> 64n : 0n; };   // the store keeps the low 64 bits
/// an amount as plain decimal for the text: a string is passed as it is (the addon refuses anything but digits, so
/// "0x10", " 5" or "1e3" — which BigInt() may read — decline the batch to merkle.js rather than parse differently), a
/// bigint or a safe integer is written out; null = decline
function dec(v) {
  if (typeof v === 'string') return v.length && v.length <= 39 ? v : null;
  if (typeof v === 'bigint') return v >= 0n && v < M128 ? v.toString() : null;
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return String(v);
  return null;
}
/// ordersRoot(ops) natively, or null
export function nativeOrdersRoot(A, ops) {
  if (!Array.isArray(ops)) return null;
  const n = ops.length;
  packFor(A, 64);
  let text = '';
  try {
    for (let i = 0; i < n; i++) {
      const op = ops[i];
      if (op === null || typeof op !== 'object') return null;
      const add = op.t !== 'cancel', o = op.order || {};
      if (!isHex(op.hash, 66)) return null;
      const u = add ? o.user : (op.user || o.user);
      let user = '-';
      if (add || u) { if (!isHex(u, 42)) return null; user = u; }
      let signer = '-'; if (op.signer) { if (!isHex(op.signer, 42)) return null; signer = op.signer; }
      let sig = '-'; if (op.sig) { if (!isHex(op.sig, 132)) return null; sig = op.sig; }
      if (add) {
        const price = dec(o.price), size = dec(o.size);
        if (price === null || size === null) return null;
        text += 'A' + op.hash + user + signer + sig + ((o.buy ? 1 : 0) | (o.postOnly ? 2 : 0) | (o.ioc ? 4 : 0)) + price + ',' + size + ',';
      } else text += 'C' + op.hash + user + signer + sig;
    }
  } catch { return null; }                                 // a getter that throws: merkle.js says how it fails
  return A.ordersRootText(text, n);
}
/// fillsRoot(fills) natively, or null
export function nativeFillsRoot(A, fills) {
  if (!Array.isArray(fills)) return null;
  const n = fills.length, W = words(A, n * 7);
  let text = '';
  try {
    for (let i = 0; i < n; i++) {
      const f = fills[i];
      if (f === null || typeof f !== 'object') return null;
      if (!isHex(f.makerHash, 66) || !isHex(f.takerHash, 66) || !isHex(f.maker, 42) || !isHex(f.taker, 42)) return null;
      const seq = amt(f.seq), price = amt(f.price), size = amt(f.size);
      if (seq === null || price === null || size === null) return null;
      const w = i * 7;
      put(W, w, seq); put(W, w + 2, price); put(W, w + 4, size); W[w + 6] = f.takerBuys ? 1n : 0n;
      text += f.makerHash + f.takerHash + f.maker + f.taker;
    }
  } catch { return null; }
  return A.fillsRootText(text, n);
}
/// the same two roots through merkle-fast.js's own writers into the pack buffer (the first native version: kept for
/// the bench's comparison and as a second, independent path the tests hold to the same words)
export function nativeOrdersRootPacked(A, ops) {
  if (!Array.isArray(ops)) return null;
  const n = ops.length;
  packFor(A, n * (ORDER_LEAF + 65 + 1) + 64);
  const u8 = P8, dv = PDV, sigs = n * ORDER_LEAF, flags = sigs + n * 65;
  try {
    for (let i = 0; i < n; i++) {
      const flag = writeOrder(u8, dv, i * ORDER_LEAF, sigs + i * 65, ops[i]);
      if (flag < 0) return null;
      u8[flags + i] = flag;
    }
  } catch { return null; }
  return A.ordersRoot(n);
}
export const nativeFillsRootPacked = (A, fills) => leaves(A, fills, FILL_LEAF, writeFill);
function leaves(A, items, len, write) {
  if (!Array.isArray(items)) return null;
  const n = items.length;
  packFor(A, n * len + 64);
  const u8 = P8, dv = PDV;
  try { for (let i = 0; i < n; i++) if (!write(u8, dv, i * len, items[i])) return null; } catch { return null; }
  return A.leavesRoot(len, n);
}
/// the root over resting orders ALREADY in bookHashOf's canonical order, or null (merkle.js keeps the sort)
export const nativeRestingRoot = (A, rows) => leaves(A, rows, RESTING_LEAF, writeResting);
/// batchRootOf(b) natively, or null: the shard id is merkle.js's own (cached per shard), the nine words packed here.
/// Takes what Words takes unambiguously — safe integers for the four counters, canonical hex for the roots, a falsy
/// prevRoot / bookHash as the zero word — and leaves every other shape to batchRootOf.
const SID = new Map();
const isHex32 = (h) => typeof h === 'string' && h.length === 66 && h.charCodeAt(0) === 48 && (h.charCodeAt(1) | 32) === 120 && /^0x[0-9a-fA-F]{64}$/i.test(h);
export function nativeBatchRoot(A, b) {
  if (!b || typeof b !== 'object') return null;
  const nums = [b.epoch, b.index, b.seqFrom, b.seqTo];
  for (const x of nums) if (!(typeof x === 'number' && Number.isSafeInteger(x) && x >= 0)) return null;
  const roots = [b.prevRoot || null, b.ordersRoot, b.fillsRoot, b.bookHash || null];
  if (!isHex32(roots[1]) || !isHex32(roots[2]) || (roots[0] && !isHex32(roots[0])) || (roots[3] && !isHex32(roots[3]))) return null;
  const shard = String(b.shard);
  let sid = SID.get(shard);
  if (!sid) { sid = shardId(shard); if (SID.size > 4096) SID.clear(); SID.set(shard, sid); }
  packFor(A, 9 * 32);
  const u8 = P8, dv = PDV;
  u8.fill(0, 0, 9 * 32);
  hexBytes(u8, 0, sid);
  for (let k = 0; k < 4; k++) { const v = nums[k]; dv.setUint32(32 * (1 + k) + 24, Math.floor(v / 4294967296)); dv.setUint32(32 * (1 + k) + 28, v >>> 0); }
  if (roots[0]) hexBytes(u8, 160, roots[0]);
  hexBytes(u8, 192, roots[1]); hexBytes(u8, 224, roots[2]);
  if (roots[3]) hexBytes(u8, 256, roots[3]);
  return A.hashAt(0, 9 * 32);
}
function hexBytes(u8, at, h) { for (let i = 0; i < 32; i++) u8[at + i] = parseInt(h.substr(2 + 2 * i, 2), 16); }

export const rootStats = { batches: 0, native: 0, fellBack: 0, checked: 0, mismatches: 0, lastMismatch: null };
/**
 * coreRoots({ env, logger, check }) → { orders(ops), fills(fills), both(ops, fills), batch(b), resting(rows) } computing
 * merkle.js's ordersRootOf / fillsRootOf / batchRootOf / the resting root natively, each falling back to merkle.js for
 * any input the addon declines — or null when the addon is not available. With `check` (L3_NATIVE_CHECK=1) both are
 * computed, a difference is counted and logged, and merkle.js's word is the one returned.
 */
export function coreRoots({ env = process.env, logger = null, check = null, what = 'L3_NATIVE' } = {}) {
  const A = coreFor(what, { env, logger });
  if (!A) return null;
  const CHECK = check == null ? env.L3_NATIVE_CHECK === '1' : !!check;
  const log = logger || console.error;
  const pick = (kind, got, items, ref) => {
    if (CHECK) {
      const want = ref(items);
      rootStats.checked++;
      if (got !== null && got !== want) {
        rootStats.mismatches++; rootStats.lastMismatch = { kind, n: Array.isArray(items) ? items.length : 1, native: got, js: want, at: Date.now() };
        log(`[l3native] ${kind} MISMATCH: native ${got} · merkle.js ${want} — merkle.js's is used; report this and unset L3_NATIVE_SEQ / L3_NATIVE_REPLAY`);
      }
      return want;
    }
    if (got === null) { rootStats.fellBack++; return ref(items); }
    rootStats.native++; return got;
  };
  return {
    orders: (ops) => pick('ordersRoot', nativeOrdersRoot(A, ops), ops, ordersRootOf),
    fills: (fills) => pick('fillsRoot', nativeFillsRoot(A, fills), fills, fillsRootOf),
    /// a sealed batch's two trees → [ordersRoot, fillsRoot]
    both(ops, fills) { rootStats.batches++; return [pick('ordersRoot', nativeOrdersRoot(A, ops), ops, ordersRootOf), pick('fillsRoot', nativeFillsRoot(A, fills), fills, fillsRootOf)]; },
    batch: (b) => pick('batchRoot', nativeBatchRoot(A, b), b, batchRootOf),
    stats: () => ({ ...rootStats, addon: A.stats() }),
  };
}
