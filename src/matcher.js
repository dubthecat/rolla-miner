// engine/l3/matcher.js — a pure, deterministic price-time limit order book for ONE (market, outcome).
//
// No I/O, no clock, no chain: the same sequence of add/cancel calls always produces the same fills, which is
// what lets the journal be replayed on boot and lets a validator re-run a shard's day and compare. Prices and
// sizes are bigints (1e18-scaled collateral per share, 1e18 outcome-token units), exactly what RollaBook settles.
//
//   add(order)     → { fills, rested, remaining, reason, seq }   a taker crosses the far side FIFO at the MAKER's price;
//                                                            what is left rests (unless ioc); post-only never crosses.
//                                                            `seq` is the order's own sequence number (0 if it was
//                                                            never numbered: duplicate, bad order); every fill
//                                                            carries `makerRemaining`, what is left of the maker
//                                                            after it (0n → the maker left the book). Both feed the
//                                                            incremental state commitment (miner/commit-state.js)
//                                                            and change nothing about matching.
//   cancel(hash)   → the resting order, or null
//   depth(n)       → the top n levels per side
//
// Self-trades are allowed (the owner's decision): an order matches the same user's resting orders like anyone
// else's, strict price-time. On chain the settlement nets per (user, token), so a self-fill is a zero move.
//
// Structures: a Map price → level per side (bigint keys compare by value), a sorted array of prices per side
// (bids descending, asks ascending, binary-search insert/remove), an intrusive doubly-linked FIFO inside a level
// (O(1) pop at the head on a fill, O(1) unlink on a cancel — the array version was quadratic in level depth:
// 12.6 s to sweep a 100k-deep level), hash → order for cancels. The native book (native/book) is the same
// semantics in C++ and agrees with this one fill for fill (native/book/diff.mjs).

export function createBook() {
  const bids = new Map(), asks = new Map();   // price → { price, head, tail, total, count }
  const bidPrices = [], askPrices = [];        // bids desc, asks asc
  const byHash = new Map();                    // hash → resting order node
  let seq = 0;

  const lower = (arr, p, desc) => { let lo = 0, hi = arr.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (desc ? arr[mid] > p : arr[mid] < p) lo = mid + 1; else hi = mid; } return lo; };
  const insertPrice = (arr, p, desc) => { const i = lower(arr, p, desc); if (arr[i] !== p) arr.splice(i, 0, p); };
  const removePrice = (arr, p, desc) => { const i = lower(arr, p, desc); if (arr[i] === p) arr.splice(i, 1); };

  function rest(o) {
    const side = o.buy ? bids : asks, prices = o.buy ? bidPrices : askPrices;
    let lvl = side.get(o.price);
    if (!lvl) { lvl = { price: o.price, head: null, tail: null, total: 0n, count: 0 }; side.set(o.price, lvl); insertPrice(prices, o.price, o.buy); }
    o.prev = lvl.tail; o.next = null; if (lvl.tail) lvl.tail.next = o; else lvl.head = o; lvl.tail = o;
    lvl.total += o.remaining; lvl.count++; o.level = lvl; byHash.set(o.hash, o);
  }
  function unlink(lvl, o) {
    if (o.prev) o.prev.next = o.next; else lvl.head = o.next;
    if (o.next) o.next.prev = o.prev; else lvl.tail = o.prev;
    lvl.count--; o.level = null; o.prev = o.next = null;
  }
  function dropIfEmpty(lvl, buy) { if (lvl.count === 0) { (buy ? bids : asks).delete(lvl.price); removePrice(buy ? bidPrices : askPrices, lvl.price, buy); return true; } return false; }
  const pub = (o) => ({ hash: o.hash, user: o.user, buy: o.buy, price: o.price, size: o.size, remaining: o.remaining, postOnly: o.postOnly, ioc: o.ioc, ts: o.ts, seq: o.seq });

  /// o: { hash, user, buy, price (bigint), size (bigint), remaining? (bigint), postOnly?, ioc?, ts? }
  function add(o) {
    if (byHash.has(o.hash)) return { fills: [], rested: false, remaining: byHash.get(o.hash).remaining, reason: 'duplicate', seq: 0 };
    if (!(o.price > 0n) || !(o.size > 0n)) return { fills: [], rested: false, remaining: 0n, reason: 'bad order', seq: 0 };
    const order = { hash: o.hash, user: o.user, buy: !!o.buy, price: o.price, size: o.size, remaining: o.remaining ?? o.size, postOnly: !!o.postOnly, ioc: !!o.ioc, ts: o.ts || 0, seq: ++seq, prev: null, next: null, level: null };
    const far = order.buy ? asks : bids, farPrices = order.buy ? askPrices : bidPrices;
    const crosses = (p) => (order.buy ? p <= order.price : p >= order.price);
    if (order.postOnly && farPrices.length && crosses(farPrices[0])) return { fills: [], rested: false, remaining: order.remaining, reason: 'would cross', seq: order.seq };
    const fills = [];
    while (farPrices.length && order.remaining > 0n && crosses(farPrices[0])) {
      const lvl = far.get(farPrices[0]);
      let r = lvl.head;
      while (r && order.remaining > 0n) {
        const size = r.remaining < order.remaining ? r.remaining : order.remaining;
        r.remaining -= size; order.remaining -= size; lvl.total -= size;
        fills.push({ seq: ++seq, makerHash: r.hash, takerHash: order.hash, maker: r.user, taker: order.user, price: r.price, size, takerBuys: order.buy, makerRemaining: r.remaining });
        if (r.remaining === 0n) { const nx = r.next; unlink(lvl, r); byHash.delete(r.hash); r = nx; }
      }
      if (!dropIfEmpty(lvl, !order.buy)) break;   // the level still has size: the taker is done
    }
    let rested = false;
    if (order.remaining > 0n && !order.ioc) { rest(order); rested = true; }
    return { fills, rested, remaining: order.remaining, reason: null, seq: order.seq };
  }

  function cancel(hash) {
    const o = byHash.get(hash); if (!o) return null;
    const lvl = o.level;
    if (lvl) { unlink(lvl, o); lvl.total -= o.remaining; dropIfEmpty(lvl, o.buy); }
    byHash.delete(hash); seq++;
    return pub(o);
  }

  const levels = (side, prices, n) => prices.slice(0, n).map((p) => { const l = side.get(p); return { price: p, size: l.total, orders: l.count }; });
  function depth(n = 25) { return { bids: levels(bids, bidPrices, n), asks: levels(asks, askPrices, n), seq }; }
  function best() { return { bid: bidPrices.length ? bidPrices[0] : null, ask: askPrices.length ? askPrices[0] : null }; }
  function get(hash) { const o = byHash.get(hash); return o ? pub(o) : null; }
  function orders(user = null) { const out = []; for (const o of byHash.values()) if (!user || o.user === user) out.push(pub(o)); return out.sort((a, b) => a.seq - b.seq); }

  /**
   * restore(snapshot) — rebuild this book from `orders()` taken earlier, preserving every sequence number.
   *
   * A miner that catches up from the log re-verifies every signature in it: 19,098 orders on one live shard,
   * about 6.9 minutes across 73 of them, and hours once the log holds millions. A checkpoint is how a miner —
   * or a brand-new one, which has no journal at all — gets back to a book it already had without paying that
   * again, so restoring has to produce the SAME book, not an equivalent one.
   *
   * Which means `seq` is restored and never reassigned. It is in the state commitment's leaves (restingLeaf,
   * keyed on side/price/seq) and in price-time priority, so a book rebuilt with fresh sequence numbers would
   * hold the same orders and commit to a different root — a dissent on the next epoch boundary, over a book that
   * is actually right. Orders are inserted in ascending seq, which is what puts each level's FIFO back in
   * price-time order.
   *
   * `seq` (the option) is the book's own counter, and it is NOT `max(resting seq)`: `add` bumps it, every fill
   * bumps it, and `cancel` bumps it while leaving nothing behind in the resting set at all. So a counter inferred
   * from the orders is systematically too LOW, the next order takes a sequence number the sequencer already spent,
   * and the book commits to a different resting leaf — a dissent at the next epoch boundary over a book that is
   * otherwise identical, and one that no self-check at restore time can see, because the restored book's own root
   * is right. It is carried explicitly for that reason. Passing it also allows a snapshot with nothing resting,
   * which is a real state a book can be in and still have spent thousands of sequence numbers.
   *
   * Refuses rather than repairs: a snapshot missing a seq, holding a hash twice, or a counter below the newest
   * order it restored is a corrupt checkpoint, and the caller's fallback (replay the log) is always available and
   * always correct.
   */
  function restore(snapshot, { seq: counter = null } = {}) {
    if (byHash.size) throw new Error('restore: this book already holds orders');
    const rows = [...(snapshot || [])].sort((a, b) => Number(a.seq) - Number(b.seq));
    let top = 0;
    for (const o of rows) {
      if (!o || typeof o.hash !== 'string') throw new Error('restore: an entry without a hash');
      const s = Number(o.seq);
      if (!Number.isInteger(s) || s <= 0) throw new Error(`restore: ${o.hash} has no sequence number`);
      if (byHash.has(o.hash)) throw new Error(`restore: ${o.hash} appears twice`);
      const price = BigInt(o.price), size = BigInt(o.size ?? o.remaining), remaining = BigInt(o.remaining ?? o.size);
      if (!(price > 0n)) throw new Error(`restore: ${o.hash} has no price`);
      if (!(remaining > 0n) || remaining > size) throw new Error(`restore: ${o.hash} has ${remaining} of ${size} resting`);
      rest({ hash: o.hash, user: o.user, buy: !!o.buy, price, size, remaining, postOnly: !!o.postOnly, ioc: !!o.ioc, ts: Number(o.ts) || 0, seq: s, prev: null, next: null, level: null });
      if (s > top) top = s;
    }
    if (counter != null) {
      const c = Number(counter);
      if (!Number.isInteger(c) || c < 0) throw new Error(`restore: seq counter ${counter}`);
      if (c < top) throw new Error(`restore: seq counter ${c} is below the newest restored order's ${top}`);
      seq = c;                             // exactly where the book was, cancels and fills included
    } else if (top > seq) seq = top;       // older checkpoints: the best that can be inferred
    return rows.length;
  }
  /// advance the counter by n without touching the resting set: what a COMPACTED journal's `skip` line replays in place
  /// of the add/cancel lines it removed (engine/l3/compact.js) — every number they spent stays spent, so every later
  /// order and fill is numbered exactly as it was (a fill's id is maker:taker:seq)
  function skip(n) { const k = Number(n); if (!Number.isInteger(k) || k < 0) throw new Error(`skip: ${n}`); seq += k; return seq; }
  /// what a taker would get right now, without touching the book (for quotes)
  function preview(buy, price, size) {
    const far = buy ? asks : bids, farPrices = buy ? askPrices : bidPrices; let left = size, cost = 0n, n = 0;
    for (const p of farPrices) { if (buy ? p > price : p < price) break; for (let r = far.get(p).head; r && left > 0n; r = r.next) { const s = r.remaining < left ? r.remaining : left; left -= s; cost += s * p; n++; } if (left === 0n) break; }
    return { filled: size - left, cost, fills: n, avg: size - left > 0n ? cost / (size - left) : null };
  }
  return { add, cancel, depth, best, get, orders, restore, preview, skip, get size() { return byHash.size; }, get seq() { return seq; } };
}
