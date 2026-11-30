// native/book/addon.cpp — the native book and the batch roots IN PROCESS: a Node-API addon (rollbook.node).
//
// Why it exists (docs/L3-NATIVE-BOOK.md §12): bookd puts the C++ book behind a process boundary, and from a
// synchronous JavaScript caller that boundary costs 4–10 µs per order — more than matcher.js's whole match — so
// L3_NATIVE stayed off. Loaded into the process, a call costs a fraction of a microsecond. Nothing here changes the
// book's semantics; it is a binding plus the batch roots:
//
//   1. The book. Books live in a registry and are named by a small integer handle; every argument and every result
//      crosses through ONE shared ArrayBuffer the caller registers (setIo), as 8-byte slots the caller reads through
//      a Float64Array (integers below 2^53) and a BigUint64Array (64-bit halves of 128-bit sizes). A call such as
//      add() therefore takes no JavaScript arguments and returns one int: measured on the bench box, every Node-API
//      call costs ~0.1–0.3 µs, and an add that unpacked six arguments (two of them bigints) spent more in the binding
//      than in the match. engine/l3/miner/native-core.js owns the ids, the maps and the layout below.
//   2. The batch roots of engine/l3/miner/merkle.js: ordersRoot, fillsRoot, the resting root and batchRoot, over
//      preimages the caller already wrote into a second registered buffer (setPack) with merkle-fast.js's own
//      writers — so the BYTES are merkle-fast's by construction and only the keccak and the tree are here. One call
//      per tree. (A first version read the op objects through Node-API property gets; ~40 calls an op made it slower
//      than the WebAssembly path it was meant to beat.)
//
// Plain Node-API (C, NAPI_VERSION 8): no node-gyp, no node-addon-api, ABI-stable across Node 18–24, built by the
// Makefile with g++ and the headers Node ships (include/node).
#define NAPI_VERSION 8
#include <node_api.h>
#include "book.hpp"
#include "keccak.hpp"
#include "keccak4.hpp"
#include <cmath>
#include <cstring>
#include <cstdio>
#include <vector>

using rollbook::Book; using rollbook::u128; using rollbook::u64; using rollbook::i64; using rollbook::u32;

namespace {

napi_value undef(napi_env env) { napi_value u; napi_get_undefined(env, &u); return u; }
napi_value num(napi_env env, double v) { napi_value r; napi_create_double(env, v, &r); return r; }
napi_value i32(napi_env env, int32_t v) { napi_value r; napi_create_int32(env, v, &r); return r; }
napi_value throw_err(napi_env env, const char* msg) { napi_throw_error(env, nullptr, msg); return nullptr; }
#define NAPI_OK(call) do { if ((call) != napi_ok) return nullptr; } while (0)

// ------------------------------------------------------------------------------------------------ instance state
struct Inst {
  std::vector<Book*> books;                     // handle → book (nullptr once freed); handles are never reused
  napi_ref io_ref = nullptr, pack_ref = nullptr;
  double* F = nullptr; size_t slots = 0;          // the io buffer, as slots
  uint8_t* P = nullptr; size_t pack = 0;          // the pack buffer, as bytes
  std::vector<uint8_t> work;                      // leaf hashes, then the tree
  std::vector<uint8_t> pre;                       // decoded preimages (the text roots), then a tree level's nodes
  bool wide = true;                               // four hashes at once with AVX2 where the CPU has it (keccak4.hpp)
  u64 trees = 0, leaves = 0;
};
Inst* inst(napi_env env) { void* d = nullptr; napi_get_instance_data(env, &d); return (Inst*)d; }
void inst_free(napi_env env, void* data, void*) {
  Inst* I = (Inst*)data;
  for (Book* b : I->books) delete b;
  if (I->io_ref) napi_delete_reference(env, I->io_ref);
  if (I->pack_ref) napi_delete_reference(env, I->pack_ref);
  delete I;
}
size_t argv_n(napi_env env, napi_callback_info info, size_t max, napi_value* argv) {
  size_t argc = max; if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return 0; return argc;
}
double dbl(napi_env env, napi_value v) { double d = 0; napi_get_value_double(env, v, &d); return d; }
bool buffer_of(napi_env env, napi_value v, void** data, size_t* len) {
  bool isab = false; napi_is_arraybuffer(env, v, &isab);
  return isab && napi_get_arraybuffer_info(env, v, data, len) == napi_ok;
}

// ------------------------------------------------------------------------------------------------ the io layout
// Slots of the io buffer. IN (written by the caller before a call) at 0..15, OUT from 16.
//   IN   [0] handle  [1] id  [2] uid  [3] bits (1 buy, 2 post-only, 4 ioc, 8 has rem)  [4] tick  [5,6] size lo,hi
//        [7,8] rem lo,hi  [9] seq (restore)  [10] n (depth) / uid (orders)  [11] filter (orders)
//   OUT  add      [16] seq [17,18] remaining [19] nfills [20] reason [21] rested; fills from FILL_AT, FILL_W each:
//                 [0] seq [1] maker id [2] maker uid [3] tick [4,5] size [6,7] maker remaining
//        order    at OUT: [0] found [1] id [2] uid [3] seq [4] tick [5,6] size [7,8] remaining [9] flags [10] buy
//        orders   n × ORDER_W from OUT     depth  [OUT] nbids [OUT+1] nasks, levels from OUT+2: tick, total lo,hi, count
//        best     [OUT] bid tick [OUT+1] ask tick (-1: none)
//        preview  [OUT,+1] filled [OUT+2..+5] cost limbs, least significant first [OUT+6] fills
constexpr size_t OUT = 16, FILL_AT = 24, FILL_W = 8, ORDER_W = 11, LEVEL_W = 4;
inline uint64_t get_u64(Inst* I, size_t s) { uint64_t v; std::memcpy(&v, I->F + s, 8); return v; }
inline void put_u64(Inst* I, size_t s, uint64_t v) { std::memcpy(I->F + s, &v, 8); }
inline u128 get128(Inst* I, size_t s) { return ((u128)get_u64(I, s + 1) << 64) | get_u64(I, s); }
inline void put128(Inst* I, size_t s, u128 v) { put_u64(I, s, (uint64_t)v); put_u64(I, s + 1, (uint64_t)(v >> 64)); }
u32 flags_of(u32 bits) { return ((bits & 2) ? (u32)rollbook::F_POST_ONLY : 0u) | ((bits & 4) ? (u32)rollbook::F_IOC : 0u); }

/// the book IN[0] names, or nullptr after throwing
Book* book_in(napi_env env, Inst* I) {
  if (!I->F) { throw_err(env, "rollbook: setIo first"); return nullptr; }
  double h = I->F[0];
  if (!(h >= 0) || h >= (double)I->books.size() || !I->books[(size_t)h]) { throw_err(env, "rollbook: no such book"); return nullptr; }
  return I->books[(size_t)h];
}

napi_value SetIo(napi_env env, napi_callback_info info) {
  napi_value a[1]; if (argv_n(env, info, 1, a) < 1) return throw_err(env, "setIo(ArrayBuffer)");
  void* d = nullptr; size_t len = 0;
  if (!buffer_of(env, a[0], &d, &len) || len < 256 * 8) return throw_err(env, "setIo: an ArrayBuffer of at least 256 slots");
  Inst* I = inst(env);
  if (I->io_ref) napi_delete_reference(env, I->io_ref);
  NAPI_OK(napi_create_reference(env, a[0], 1, &I->io_ref));
  I->F = (double*)d; I->slots = len / 8;
  return undef(env);
}
/// newBook(tickSize: bigint, tickLimit, slabHint) → handle
napi_value NewBook(napi_env env, napi_callback_info info) {
  napi_value a[3]; size_t n = argv_n(env, info, 3, a);
  if (n < 2) return throw_err(env, "newBook(tickSize, tickLimit, slabHint?)");
  int sign = 0; size_t wc = 1; uint64_t ts = 0;
  if (napi_get_value_bigint_words(env, a[0], &sign, &wc, &ts) != napi_ok || sign || wc > 1 || ts == 0 || ts > (uint64_t)INT64_MAX)
    return throw_err(env, "newBook: tickSize must be a bigint in (0, 2^63)");
  double lim = dbl(env, a[1]);
  if (!(lim >= 1 && lim < (double)rollbook::MAX_TICK_CAP)) return throw_err(env, "newBook: tickLimit must be in [1, 2^24)");
  double hint = n > 2 ? dbl(env, a[2]) : 1024;
  i64 limit = (i64)lim, cap = limit + 1 < rollbook::DEFAULT_TICK_CAP ? limit + 1 : rollbook::DEFAULT_TICK_CAP;
  Inst* I = inst(env);
  I->books.push_back(new Book((i64)ts, cap, limit, hint > 0 && hint < 1e8 ? (size_t)hint : 1024));
  return num(env, (double)(I->books.size() - 1));
}
napi_value FreeBook(napi_env env, napi_callback_info info) {
  napi_value a[1]; if (argv_n(env, info, 1, a) < 1) return undef(env);
  Inst* I = inst(env); double h = dbl(env, a[0]);
  if (h >= 0 && h < (double)I->books.size() && I->books[(size_t)h]) { delete I->books[(size_t)h]; I->books[(size_t)h] = nullptr; }
  return undef(env);
}
/// the fills of the last add → OUT; how many, or -(slots needed)
int write_fills(Inst* I, Book* b) {
  size_t n = b->fill_count();
  if (FILL_AT + n * FILL_W > I->slots) return -(int)(FILL_AT + n * FILL_W);
  const rollbook::Fill* f = b->fills();
  for (size_t k = 0; k < n; ++k) {
    size_t s = FILL_AT + k * FILL_W;
    I->F[s] = (double)f[k].seq; I->F[s + 1] = (double)f[k].maker_id; I->F[s + 2] = (double)f[k].maker_user; I->F[s + 3] = (double)f[k].tick;
    put128(I, s + 4, f[k].size); put128(I, s + 6, f[k].maker_remaining);
  }
  return (int)n;
}
/// add() — IN: handle, id, uid, bits, tick (0 = a price <= 0: 'bad order' after the duplicate check, as matcher.js),
/// size (0 = a size <= 0), rem when bits & 8. The CALLER has checked that the price is on the grid inside the limit and
/// that size and rem are below 2^96. → n >= 0 fills written, or -(slots) when the io buffer is too small for them
/// (they are kept: grow it and call copyFills()).
napi_value Add(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  u32 bits = (u32)I->F[3];
  auto r = b->add((u64)I->F[1], (u64)I->F[2], (bits & 1) != 0, (i64)I->F[4], get128(I, 5), flags_of(bits), (bits & 8) != 0, get128(I, 7));
  if (r.reason == rollbook::R_OVERFLOW || r.reason == rollbook::R_FULL || r.reason == rollbook::R_DOMAIN || r.reason == rollbook::R_OFF_TICK)
    return throw_err(env, "rollbook: an invariant broke (overflow, full, domain) — this book is no longer a replica");
  I->F[OUT] = (double)r.seq; put128(I, OUT + 1, r.remaining); I->F[OUT + 3] = (double)r.nfills; I->F[OUT + 4] = (double)r.reason; I->F[OUT + 5] = r.rested ? 1 : 0;
  return i32(env, write_fills(I, b));
}
napi_value CopyFills(napi_env env, napi_callback_info) { Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr; return i32(env, write_fills(I, b)); }
void put_order(Inst* I, size_t s, bool found, u64 id, u64 user, u64 seq, i64 tick, u128 size, u128 rem, u32 flags, bool buy) {
  I->F[s] = found ? 1 : 0; I->F[s + 1] = (double)id; I->F[s + 2] = (double)user; I->F[s + 3] = (double)seq; I->F[s + 4] = (double)tick;
  put128(I, s + 5, size); put128(I, s + 7, rem); I->F[s + 9] = (double)flags; I->F[s + 10] = buy ? 1 : 0;
}
/// cancel() — IN: handle, id → 1 found (the order at OUT) | 0
napi_value Cancel(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  auto c = b->cancel((u64)I->F[1]);
  put_order(I, OUT, c.found, c.id, c.user, c.seq, c.tick, c.size, c.remaining, c.flags, c.buy);
  return i32(env, c.found ? 1 : 0);
}
napi_value Get(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  rollbook::OrderView o{};
  bool f = b->get((u64)I->F[1], o);
  if (f) put_order(I, OUT, true, o.id, o.user, o.seq, o.tick, o.size, o.remaining, o.flags, o.buy); else I->F[OUT] = 0;
  return i32(env, f ? 1 : 0);
}
/// orders() — IN: handle, [10] uid, [11] filter → n written from OUT, or -(slots needed)
napi_value Orders(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  std::vector<rollbook::OrderView> v;
  b->orders((u64)I->F[10], I->F[11] != 0, v);
  if (OUT + v.size() * ORDER_W > I->slots) return num(env, -(double)(OUT + v.size() * ORDER_W));
  for (size_t i = 0; i < v.size(); ++i) put_order(I, OUT + i * ORDER_W, true, v[i].id, v[i].user, v[i].seq, v[i].tick, v[i].size, v[i].remaining, v[i].flags, v[i].buy);
  return num(env, (double)v.size());
}
/// depth() — IN: handle, [10] n → 0, or -(slots needed)
napi_value Depth(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  double n = I->F[10]; int k = n >= 1 ? (n > 1e9 ? 1000000000 : (int)n) : 0;
  std::vector<rollbook::LevelView> bids, asks; b->depth(k, bids, asks);
  size_t need = OUT + 2 + (bids.size() + asks.size()) * LEVEL_W;
  if (need > I->slots) return num(env, -(double)need);
  I->F[OUT] = (double)bids.size(); I->F[OUT + 1] = (double)asks.size();
  size_t s = OUT + 2;
  for (auto* side : { &bids, &asks }) for (auto& l : *side) { I->F[s] = (double)l.tick; put128(I, s + 1, l.total); I->F[s + 3] = (double)l.count; s += LEVEL_W; }
  return i32(env, 0);
}
napi_value Best(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  i64 bb = b->best_bid(), aa = b->best_ask();
  I->F[OUT] = bb == rollbook::NO_TICK ? -1 : (double)bb; I->F[OUT + 1] = aa == rollbook::NO_TICK ? -1 : (double)aa;
  return undef(env);
}
/// preview() — IN: handle, bits & 1 buy, [4] limit tick (floor for a buy, ceil for a sell), [5,6] size
napi_value Preview(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  auto p = b->preview(((u32)I->F[3] & 1) != 0, (i64)I->F[4], get128(I, 5));
  put128(I, OUT, p.filled); for (int k = 0; k < 4; ++k) put_u64(I, OUT + 2 + k, p.cost[k]); I->F[OUT + 6] = (double)p.fills;
  return undef(env);
}
/// restoreOrder() — IN: handle, id, uid, bits, tick, size, [7,8] remaining, [9] seq → 1 | 0 (Book::restore_order)
napi_value RestoreOrder(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  u32 bits = (u32)I->F[3];
  bool ok = b->restore_order((u64)I->F[1], (u64)I->F[2], (bits & 1) != 0, (i64)I->F[4], get128(I, 5), get128(I, 7), flags_of(bits), (u64)I->F[9]);
  return i32(env, ok ? 1 : 0);
}
/// setSeq() — IN: handle, [9] seq
napi_value SetSeq(napi_env env, napi_callback_info) { Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr; b->set_seq((u64)I->F[9]); return undef(env); }
napi_value Seq(napi_env env, napi_callback_info) { Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr; return num(env, (double)b->seq()); }
napi_value Size(napi_env env, napi_callback_info) { Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr; return num(env, (double)b->size()); }
/// stat() — IN: handle → [seq, resting, transcript hash, book hash] (the hashes as 16 hex digits, bookd's STAT words)
napi_value Stat(napi_env env, napi_callback_info) {
  Inst* I = inst(env); Book* b = book_in(env, I); if (!b) return nullptr;
  char h1[17], h2[17];
  snprintf(h1, sizeof h1, "%016llx", (unsigned long long)b->state_hash());
  snprintf(h2, sizeof h2, "%016llx", (unsigned long long)b->book_hash());
  napi_value o, s1, s2; NAPI_OK(napi_create_array_with_length(env, 4, &o));
  napi_create_string_latin1(env, h1, 16, &s1); napi_create_string_latin1(env, h2, 16, &s2);
  napi_set_element(env, o, 0, num(env, (double)b->seq())); napi_set_element(env, o, 1, num(env, (double)b->size()));
  napi_set_element(env, o, 2, s1); napi_set_element(env, o, 3, s2);
  return o;
}

// ------------------------------------------------------------------------------------------------ the roots
/// merkle.js merkleRoot over n 32-byte leaf hashes at w (clobbered): node = keccak(0x01 ‖ l ‖ r), an odd node promoted
/// unchanged, root = keccak(0x02 ‖ uint32be(n) ‖ apex) with the zero word as the empty tree's apex
void tree_root(uint8_t* w, size_t n, uint8_t out[32], Inst* I) {
  size_t m = n;
  while (m > 1) {
    size_t half = m / 2;
    // the level's node preimages side by side (0x01 ‖ l ‖ r), then hashed four at a time back over the level
    if (I->pre.size() < half * 65) I->pre.resize(half * 65);
    uint8_t* nodes = I->pre.data();
    for (size_t i = 0; i < half; ++i) { nodes[65 * i] = 0x01; std::memcpy(nodes + 65 * i + 1, w + 64 * i, 64); }
    keccak4::hash_many(nodes, 65, 65, half, w, 32, I->wide);
    if (m & 1) std::memmove(w + 32 * half, w + 32 * (m - 1), 32);
    m = half + (m & 1);
  }
  uint8_t apex[37]; apex[0] = 0x02;
  apex[1] = (uint8_t)(n >> 24); apex[2] = (uint8_t)(n >> 16); apex[3] = (uint8_t)(n >> 8); apex[4] = (uint8_t)n;
  if (n) std::memcpy(apex + 5, w, 32); else std::memset(apex + 5, 0, 32);
  keccak::hash256(apex, 37, out);
}
napi_value hex32(napi_env env, const uint8_t* b) {
  static const char* H = "0123456789abcdef";
  char s[66]; s[0] = '0'; s[1] = 'x';
  for (int i = 0; i < 32; ++i) { s[2 + 2 * i] = H[b[i] >> 4]; s[3 + 2 * i] = H[b[i] & 15]; }
  napi_value r; napi_create_string_latin1(env, s, 66, &r); return r;
}
napi_value SetPack(napi_env env, napi_callback_info info) {
  napi_value a[1]; if (argv_n(env, info, 1, a) < 1) return throw_err(env, "setPack(ArrayBuffer)");
  void* d = nullptr; size_t len = 0;
  if (!buffer_of(env, a[0], &d, &len)) return throw_err(env, "setPack(ArrayBuffer)");
  Inst* I = inst(env);
  if (I->pack_ref) napi_delete_reference(env, I->pack_ref);
  NAPI_OK(napi_create_reference(env, a[0], 1, &I->pack_ref));
  I->P = (uint8_t*)d; I->pack = len;
  return undef(env);
}
uint8_t* work(Inst* I, size_t n) { if (I->work.size() < n * 32 + 32) I->work.resize(n * 32 + 32); return I->work.data(); }
/// ordersRoot(n): n order-leaf preimages of 289 bytes at pack[0…), their signatures (65 bytes each) after them, then
/// one flag byte each — merkle-fast.js's layout: flag 1 hashes the signature into the leaf's last word first.
napi_value OrdersRoot(napi_env env, napi_callback_info info) {
  napi_value a[1]; if (argv_n(env, info, 1, a) < 1) return throw_err(env, "ordersRoot(n)");
  Inst* I = inst(env); double dn = dbl(env, a[0]);
  if (!(dn >= 0) || !I->P) return throw_err(env, "ordersRoot: setPack first, n >= 0");
  size_t n = (size_t)dn, sigs = n * 289, flags = sigs + n * 65;
  if (flags + n > I->pack) return throw_err(env, "ordersRoot: the pack buffer is smaller than n ops");
  uint8_t* w = work(I, n);
  std::vector<const uint8_t*> sin; std::vector<uint8_t*> sout;
  for (size_t i = 0; i < n; ++i) if (I->P[flags + i] == 1) { sin.push_back(I->P + sigs + i * 65); sout.push_back(I->P + i * 289 + 257); }
  keccak4::hash_ptrs(sin.data(), 65, sout.data(), sin.size(), I->wide);
  keccak4::hash_many(I->P, 289, 289, n, w, 32, I->wide);
  uint8_t root[32]; tree_root(w, n, root, I);
  I->trees++; I->leaves += n;
  return hex32(env, root);
}
/// leavesRoot(len, n): n preimages of `len` bytes at pack[0…) → their tree (the fill leaf is 257, the resting leaf 193)
napi_value LeavesRoot(napi_env env, napi_callback_info info) {
  napi_value a[2]; if (argv_n(env, info, 2, a) < 2) return throw_err(env, "leavesRoot(len, n)");
  Inst* I = inst(env); double dl = dbl(env, a[0]), dn = dbl(env, a[1]);
  if (!(dn >= 0) || !(dl >= 1) || !I->P) return throw_err(env, "leavesRoot: setPack first, len >= 1, n >= 0");
  size_t len = (size_t)dl, n = (size_t)dn;
  if (len * n > I->pack) return throw_err(env, "leavesRoot: the pack buffer is smaller than n leaves");
  uint8_t* w = work(I, n);
  keccak4::hash_many(I->P, len, len, n, w, 32, I->wide);
  uint8_t root[32]; tree_root(w, n, root, I);
  I->trees++; I->leaves += n;
  return hex32(env, root);
}
/// hashAt(off, len) → keccak256 of pack[off, off + len) as hex (batchRoot's abi word list, and tests)
napi_value HashAt(napi_env env, napi_callback_info info) {
  napi_value a[2]; if (argv_n(env, info, 2, a) < 2) return throw_err(env, "hashAt(off, len)");
  Inst* I = inst(env); double off = dbl(env, a[0]), len = dbl(env, a[1]);
  if (!(off >= 0) || !(len >= 0) || !I->P || off + len > (double)I->pack) return throw_err(env, "hashAt: outside the pack buffer");
  uint8_t out[32]; keccak::hash256(I->P + (size_t)off, (size_t)len, out);
  return hex32(env, out);
}
// ---- the text pack: the hex fields of a whole batch as ONE string, decoded here --------------------------------
// The packed roots above still need JavaScript to parse every hash, address and signature from hex into the pack
// buffer — measured at ~60 % of a native ordersRoot. The caller can instead hand the hex fields over as they are,
// concatenated into one string per batch (cheap: V8 builds a rope and flattens it once, here), with the amounts in the
// pack buffer as 64-bit words. This side validates every field (an exact length, a 0x/0X prefix, hex digits in either
// case, ASCII only) and answers null on anything else, so the caller falls back to merkle.js exactly as before.
//
//   ordersRootText(text, n)  text: per op  kind ('A' | 'C') · hash (66) · user (42, or '-') · signer (42, or '-') ·
//                            sig (132, or '-'), and for an add: flags ('0'..'7': 1 buy, 2 post-only, 4 ioc) · price ·
//                            ',' · size · ',' — the amounts in plain decimal digits, below 2^128 (no pack words)
//   fillsRootText(text, n)   text: per fill  makerHash (66) · takerHash (66) · maker (42) · taker (42);
//                            pack: per fill 7 words  seq lo, hi, price lo, hi, size lo, hi, takerBuys
int hexv(unsigned char c) { if (c >= '0' && c <= '9') return c - '0'; c |= 32; if (c >= 'a' && c <= 'f') return c - 'a' + 10; return -1; }
/// `nb` bytes from a 0x-prefixed hex field at t[*at] → dst; advances *at. false: short, no prefix, not hex.
bool hexf(const char* t, size_t len, size_t* at, uint8_t* dst, size_t nb) {
  size_t need = 2 + 2 * nb;
  if (*at + need > len) return false;
  const char* p = t + *at;
  if (p[0] != '0' || (p[1] | 32) != 'x') return false;
  for (size_t i = 0; i < nb; ++i) { int h = hexv((unsigned char)p[2 + 2 * i]), l = hexv((unsigned char)p[3 + 2 * i]); if (h < 0 || l < 0) return false; dst[i] = (uint8_t)((h << 4) | l); }
  *at += need; return true;
}
/// an optional field: '-' (absent → false in *present) or a hex field
bool opt(const char* t, size_t len, size_t* at, uint8_t* dst, size_t nb, bool* present) {
  if (*at < len && t[*at] == '-') { ++*at; *present = false; return true; }
  *present = true; return hexf(t, len, at, dst, nb);
}
/// the text argument as bytes (reused buffer); false when it is not a string or holds anything but ASCII
bool text_of(napi_env env, napi_value v, std::vector<char>& buf, size_t* len) {
  napi_valuetype ty; if (napi_typeof(env, v, &ty) != napi_ok || ty != napi_string) return false;
  size_t n = 0; if (napi_get_value_string_utf8(env, v, nullptr, 0, &n) != napi_ok) return false;
  if (buf.size() < n + 1) buf.resize(n + 1);
  if (napi_get_value_string_utf8(env, v, buf.data(), n + 1, &n) != napi_ok) return false;
  for (size_t i = 0; i < n; ++i) if ((unsigned char)buf[i] >= 0x80) return false;
  *len = n; return true;
}
/// plain decimal digits up to ',' → a big-endian uint256 word (the value below 2^128); false: empty, not a digit, too big
bool decf(const char* t, size_t len, size_t* at, uint8_t* word) {
  unsigned __int128 v = 0; size_t i = *at, digits = 0;
  while (i < len && t[i] != ',') {
    unsigned c = (unsigned char)t[i] - '0';
    if (c > 9 || ++digits > 39) return false;
    unsigned __int128 nv = v * 10 + c;
    if (nv / 10 != v) return false;                        // past 2^128
    v = nv; ++i;
  }
  if (!digits || i >= len) return false;
  *at = i + 1;
  for (int b = 0; b < 16; ++b) word[31 - b] = (uint8_t)(v >> (8 * b));
  return true;
}
inline uint64_t pword(Inst* I, size_t w) { uint64_t v; std::memcpy(&v, I->P + 8 * w, 8); return v; }
/// a 128-bit amount from two words into a big-endian uint256 word (the upper half zero)
inline void amount_word(uint8_t* word, uint64_t lo, uint64_t hi) {
  for (int b = 0; b < 8; ++b) { word[31 - b] = (uint8_t)(lo >> (8 * b)); word[23 - b] = (uint8_t)(hi >> (8 * b)); }
}
thread_local std::vector<char> TEXT;
napi_value OrdersRootText(napi_env env, napi_callback_info info) {
  napi_value a[2]; if (argv_n(env, info, 2, a) < 2) return throw_err(env, "ordersRootText(text, n)");
  Inst* I = inst(env); double dn = dbl(env, a[1]);
  napi_value nul; napi_get_null(env, &nul);
  if (!(dn >= 0) || !I->P) return throw_err(env, "ordersRootText: setPack first, n >= 0");
  size_t n = (size_t)dn, len = 0;
  if (!text_of(env, a[0], TEXT, &len)) return nul;
  const char* t = TEXT.data(); size_t at = 0;
  uint8_t* w = work(I, n);
  // decode every op first (preimage n × 289, its signature beside it), then hash: the signatures four at a time into
  // their leaves' last word, the leaves four at a time, the tree level by level
  if (I->pre.size() < n * (289 + 65)) I->pre.resize(n * (289 + 65));
  uint8_t* P = I->pre.data();
  std::vector<const uint8_t*> sin; std::vector<uint8_t*> sout; sin.reserve(n); sout.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    if (at >= len) return nul;
    char kind = t[at++];
    if (kind != 'A' && kind != 'C') return nul;
    const bool add = kind == 'A';
    uint8_t* pre = P + i * 289; uint8_t* sig = P + n * 289 + i * 65;
    std::memset(pre, 0, 289);
    pre[32] = add ? 1 : 2;
    bool present = false;
    if (!hexf(t, len, &at, pre + 33, 32)) return nul;
    if (!opt(t, len, &at, pre + 77, 20, &present)) return nul;
    if (add && !present) return nul;                       // an add always names its user
    if (!opt(t, len, &at, pre + 109, 20, &present)) return nul;
    if (!opt(t, len, &at, sig, 65, &present)) return nul;
    if (present) { sin.push_back(sig); sout.push_back(pre + 257); }
    if (add) {
      if (at >= len) return nul;
      unsigned flags = (unsigned char)t[at++] - '0';
      if (flags > 7) return nul;
      if (flags & 1) pre[160] = 1;
      if (!decf(t, len, &at, pre + 161) || !decf(t, len, &at, pre + 193)) return nul;
      pre[256] = (uint8_t)(((flags & 2) ? 1 : 0) | ((flags & 4) ? 2 : 0));
    }
  }
  if (at != len) return nul;
  keccak4::hash_ptrs(sin.data(), 65, sout.data(), sin.size(), I->wide);
  keccak4::hash_many(P, 289, 289, n, w, 32, I->wide);
  uint8_t root[32]; tree_root(w, n, root, I);
  I->trees++; I->leaves += n;
  return hex32(env, root);
}
napi_value FillsRootText(napi_env env, napi_callback_info info) {
  napi_value a[2]; if (argv_n(env, info, 2, a) < 2) return throw_err(env, "fillsRootText(text, n)");
  Inst* I = inst(env); double dn = dbl(env, a[1]);
  napi_value nul; napi_get_null(env, &nul);
  if (!(dn >= 0) || !I->P) return throw_err(env, "fillsRootText: setPack first, n >= 0");
  size_t n = (size_t)dn, len = 0;
  if (n * 56 > I->pack) return throw_err(env, "fillsRootText: the pack buffer is smaller than n fills");
  if (!text_of(env, a[0], TEXT, &len)) return nul;
  const char* t = TEXT.data(); size_t at = 0;
  uint8_t* w = work(I, n);
  if (I->pre.size() < n * 257) I->pre.resize(n * 257);
  uint8_t* P = I->pre.data();
  for (size_t i = 0; i < n; ++i) {
    uint8_t* pre = P + i * 257;
    std::memset(pre, 0, 257);
    size_t wd = i * 7;
    amount_word(pre + 1, pword(I, wd), pword(I, wd + 1));
    if (!hexf(t, len, &at, pre + 33, 32) || !hexf(t, len, &at, pre + 65, 32)) return nul;
    if (!hexf(t, len, &at, pre + 109, 20) || !hexf(t, len, &at, pre + 141, 20)) return nul;
    amount_word(pre + 161, pword(I, wd + 2), pword(I, wd + 3));
    amount_word(pre + 193, pword(I, wd + 4), pword(I, wd + 5));
    if (pword(I, wd + 6)) pre[256] = 1;
  }
  if (at != len) return nul;
  keccak4::hash_many(P, 257, 257, n, w, 32, I->wide);
  uint8_t root[32]; tree_root(w, n, root, I);
  I->trees++; I->leaves += n;
  return hex32(env, root);
}

/// setWide(bool) → whether four-at-a-time hashing is now in use (false where the CPU has no AVX2); the tests run every
/// root both ways
napi_value SetWide(napi_env env, napi_callback_info info) {
  napi_value a[1]; Inst* I = inst(env);
  if (argv_n(env, info, 1, a) >= 1) { bool b = true; napi_get_value_bool(env, a[0], &b); I->wide = b; }
  napi_value r; napi_get_boolean(env, I->wide && keccak4::available(), &r); return r;
}

napi_value Stats(napi_env env, napi_callback_info) {
  Inst* I = inst(env); napi_value o; NAPI_OK(napi_create_object(env, &o));
  size_t live = 0; for (Book* b : I->books) if (b) ++live;
  napi_set_named_property(env, o, "trees", num(env, (double)I->trees));
  napi_set_named_property(env, o, "leaves", num(env, (double)I->leaves));
  napi_set_named_property(env, o, "books", num(env, (double)live));
  napi_set_named_property(env, o, "handles", num(env, (double)I->books.size()));
  napi_value w; napi_get_boolean(env, I->wide && keccak4::available(), &w); napi_set_named_property(env, o, "avx2", w);
  return o;
}

napi_value Init(napi_env env, napi_value exports) {
  napi_set_instance_data(env, new Inst(), inst_free, nullptr);
  struct { const char* name; napi_callback cb; } fns[] = {
    { "setIo", SetIo }, { "newBook", NewBook }, { "freeBook", FreeBook }, { "add", Add }, { "copyFills", CopyFills },
    { "cancel", Cancel }, { "get", Get }, { "orders", Orders }, { "depth", Depth }, { "best", Best }, { "preview", Preview },
    { "restoreOrder", RestoreOrder }, { "setSeq", SetSeq }, { "seq", Seq }, { "size", Size }, { "stat", Stat },
    { "setPack", SetPack }, { "ordersRoot", OrdersRoot }, { "leavesRoot", LeavesRoot }, { "hashAt", HashAt }, { "stats", Stats },
    { "ordersRootText", OrdersRootText }, { "fillsRootText", FillsRootText }, { "setWide", SetWide },
  };
  for (auto& f : fns) { napi_value v; napi_create_function(env, f.name, NAPI_AUTO_LENGTH, f.cb, nullptr, &v); napi_set_named_property(env, exports, f.name, v); }
  napi_value c;
  napi_create_uint32(env, 2, &c); napi_set_named_property(env, exports, "version", c);
  napi_create_uint32(env, (uint32_t)OUT, &c); napi_set_named_property(env, exports, "OUT", c);
  napi_create_uint32(env, (uint32_t)FILL_AT, &c); napi_set_named_property(env, exports, "FILL_AT", c);
  return exports;
}

}  // namespace

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
