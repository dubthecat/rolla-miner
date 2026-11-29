// node --test engine/l3/miner/verify-fast.test.mjs — the fast order hash and the fast recover decide exactly as the
// reference does.
//
// A miner that accepts an order another miner refuses dissents; a miner that accepts what RollaBook's ECDSA.tryRecover
// refuses votes for fills that can never settle. So the accept set, the refuse set and every recovered address of
// verifyOrderSync must be the reference's, item for item — including the reference's QUIRKS, which a deployed fleet
// has made part of the protocol whether anyone meant them or not:
//   · putAddr drops an address's first two characters whatever they are, and stores a non-hex pair as a zero byte;
//   · the two regexes want a lower-case 0x and exact lengths, but take hex digits of either case;
//   · v may be 0, 1, 27 or 28; s must be non-zero and at most n/2; r is whatever libsecp256k1 accepts.
// 30,000 items, a third of them hostile, through both; then the hash against viem's hashTypedData and the recovered
// signer against viem's recoverTypedDataAddress, which is where "the reference" itself is anchored.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { hashTypedData, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { orderHash, orderHashRef, orderHashFast, orderHashViem, recoverSigner, recoverSignerRef, recoverSignerFast, recoverDigestSigner, eip191Digest, verifyOrderSync, verifyOrderSyncRef, createVerifier, VERIFY, setVerify, NATIVE } from './verify.js';
import { ordersRootFast } from './merkle-fast.js';
import * as M from './merkle.js';
import * as K from './keccak-wasm.js';
import { BOOK_DOMAIN, L3_ORDER_TYPES, parseL3Order } from '../desk.js';

const SECP = createRequire(import.meta.url)('secp256k1');
const HERE = path.dirname(fileURLToPath(import.meta.url));
const N_CURVE = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n, HALF = N_CURVE >> 1n;
const DOMAINS = [BOOK_DOMAIN(46630, '0x7197A5160562516F6f8C4503dF03CD836a524D66'), BOOK_DOMAIN(43113, '0x' + 'b0'.repeat(20)), BOOK_DOMAIN(1, '0x' + 'AB'.repeat(20))];
function rng(seed) {
  let c = 0, pool = Buffer.alloc(0), at = 0;
  const byte = () => { if (at >= pool.length) { pool = crypto.createHash('sha512').update(`${seed}:${c++}`).digest(); at = 0; } return pool[at++]; };
  const bytesN = (n) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) b[i] = byte(); return b; };
  const u32 = () => ((byte() << 24) | (byte() << 16) | (byte() << 8) | byte()) >>> 0;
  return { byte, bytesN, u32, pick: (a) => a[u32() % a.length], chance: (pct) => u32() % 100 < pct };
}
const KEYS = Array.from({ length: 12 }, (_, i) => { const kb = crypto.createHash('sha256').update('verify-fast-key-' + i).digest(); const key = '0x' + kb.toString('hex'); return { kb, key, address: privateKeyToAccount(key).address }; });
const h2b = (h) => Buffer.from(h.slice(2), 'hex');
const sign = (kb, hashHex) => { const { signature, recid } = SECP.ecdsaSign(h2b(hashHex), kb); return '0x' + Buffer.from(signature).toString('hex') + (recid ? '1c' : '1b'); };
const big = (h) => BigInt('0x' + h), word = (v) => v.toString(16).padStart(64, '0');

/// a well-formed serialized order, as the venue's own serializeL3Order writes it (decimal strings)
function cleanOrder(r, i) {
  const u = r.pick(KEYS), size = r.chance(50) ? BigInt(19 + (r.u32() % 100000)) * 10n ** 18n + BigInt(r.u32()) : BigInt(1 + (r.u32() % 18)) * 10n ** 18n;
  return { key: u, order: { user: r.chance(50) ? u.address : u.address.toLowerCase(), marketId: String(1 + (r.u32() % 30000)), outcome: String(r.byte() % 4), token: '0x' + r.bytesN(20).toString('hex'), buy: !!(r.byte() & 1),
    price: String(BigInt(1 + (r.u32() % 9999)) * 10n ** 14n), size: String(size), deadline: String(1900000000 + (r.u32() % 1e6)), nonce: String(1700000000000 + i), salt: String(BigInt(r.u32()) * 1000003n + BigInt(r.u32() % 1e6)), postOnly: !!(r.byte() & 1), ioc: !!(r.byte() & 1) } };
}
// ---- the hostile third ---------------------------------------------------------------------------------------
const ORDER_MUTATIONS = [
  ['user: a non-hex pair', (o, r) => { const a = o.user; const at = 2 + 2 * (r.byte() % 20); o.user = a.slice(0, at) + r.pick(['zz', 'g1', '1g', ' 1', '+f', '-1', '0x', 'x0', '..']) + a.slice(at + 2); }],
  ['token: a non-hex pair', (o, r) => { const a = o.token; const at = 2 + 2 * (r.byte() % 20); o.token = a.slice(0, at) + r.pick(['zz', 'G0', '0G', 'éé', '  ']) + a.slice(at + 2); }],
  ['user: the first two chars are not 0x', (o, r) => { o.user = r.pick(['XX', '0X', '1x', 'zz', '  ']) + o.user.slice(2); }],
  ['user: too short', (o) => { o.user = o.user.slice(0, 40); }],
  ['user: too long', (o) => { o.user = o.user + '00'; }],
  ['user: no prefix', (o) => { o.user = o.user.slice(2); }],
  ['user: upper-case digits', (o) => { o.user = '0x' + o.user.slice(2).toUpperCase(); }],
  ['user: not a string', (o, r) => { o.user = r.pick([null, undefined, 12345, {}, ['0x' + '11'.repeat(20)]]); }],
  ['token: missing', (o) => { delete o.token; }],
  ['user: a char that lower-cases to two', (o) => { o.user = o.user.slice(0, 10) + String.fromCharCode(0x130) + o.user.slice(11); }],
  ['an amount as a bigint', (o, r) => { const k = r.pick(['price', 'size', 'marketId', 'nonce', 'salt', 'deadline', 'outcome']); o[k] = BigInt(o[k]); }],
  ['an amount as a number', (o, r) => { const k = r.pick(['marketId', 'outcome', 'deadline', 'nonce']); o[k] = Number(o[k]); }],
  ['an amount as hex', (o, r) => { const k = r.pick(['price', 'size', 'salt']); o[k] = '0x' + BigInt(o[k]).toString(16); }],
  ['an amount with spaces', (o, r) => { const k = r.pick(['price', 'size']); o[k] = ` ${o[k]}\n`; }],
  ['an amount that is empty', (o, r) => { o[r.pick(['price', 'size', 'deadline', 'nonce', 'marketId'])] = ''; }],
  ['a negative amount', (o, r) => { const k = r.pick(['price', 'size', 'salt', 'nonce']); o[k] = r.pick(['-1', -1n, -5, '-340282366920938463463374607431768211456']); }],
  ['an amount of 2^256 or more', (o, r) => { o[r.pick(['price', 'size', 'salt'])] = r.pick([String(1n << 256n), (1n << 256n) + 7n, String(1n << 300n)]); }],
  ['an amount at the top of the word', (o, r) => { o[r.pick(['price', 'size', 'salt', 'deadline'])] = r.pick([String((1n << 256n) - 1n), (1n << 255n), String(1n << 64n), String((1n << 64n) - 1n), String(1n << 128n), String((1n << 192n) + 5n)]); }],
  ['an amount that is not an integer', (o, r) => { o[r.pick(['price', 'size', 'nonce'])] = r.pick(['1.5', 1.5, 'ten', '1e18', NaN, Infinity, {}, [], true]); }],
  ['an amount missing', (o, r) => { delete o[r.pick(['price', 'size', 'deadline', 'nonce', 'marketId'])]; }],
  ['salt / outcome missing or falsy (|| 0)', (o, r) => { const k = r.pick(['salt', 'outcome']); const v = r.pick(['del', 0, '', null, undefined, false, 0n, '0']); if (v === 'del') delete o[k]; else o[k] = v; }],
  ['truthy / falsy flags', (o, r) => { o.buy = r.pick([1, 0, 'yes', '', null, undefined, {}, 'false']); o.postOnly = r.pick([1, 0, 'x', null]); o.ioc = r.pick([1, 0, 'x', undefined]); }],
];
const sigParts = (sig) => ({ r: sig.slice(2, 66), s: sig.slice(66, 130), v: sig.slice(130) });
const SIG_MUTATIONS = [
  ['high-S twin', (sig) => { const p = sigParts(sig); return '0x' + p.r + word(N_CURVE - big(p.s)) + (p.v === '1b' ? '1c' : '1b'); }],
  ['high-S, v not flipped', (sig) => { const p = sigParts(sig); return '0x' + p.r + word(N_CURVE - big(p.s)) + p.v; }],
  ['v as 0/1', (sig) => { const p = sigParts(sig); return '0x' + p.r + p.s + (p.v === '1b' ? '00' : '01'); }],
  ['any v byte', (sig, r) => sig.slice(0, 130) + r.byte().toString(16).padStart(2, '0')],
  ['v: 2, 26, 29, 35, 255', (sig, r) => sig.slice(0, 130) + r.pick(['02', '1a', '1d', '23', 'ff', '80', '1e'])],
  ['s = 0', (sig) => { const p = sigParts(sig); return '0x' + p.r + word(0n) + p.v; }],
  ['s = n/2 and n/2 + 1 and n', (sig, r) => { const p = sigParts(sig); return '0x' + p.r + word(r.pick([HALF, HALF + 1n, N_CURVE, N_CURVE - 1n, 1n])) + p.v; }],
  ['r = 0, n, n + 1, 2^256 - 1', (sig, r) => { const p = sigParts(sig); return '0x' + word(r.pick([0n, N_CURVE, N_CURVE + 1n, (1n << 256n) - 1n, 1n])) + p.s + p.v; }],
  ['random r and s', (sig, r) => '0x' + r.bytesN(64).toString('hex') + r.pick(['1b', '1c'])],
  ['one bit of s flipped', (sig, r) => { const b = h2b(sig); b[32 + (r.byte() % 32)] ^= 1 << (r.byte() % 8); return '0x' + b.toString('hex'); }],
  ['the other v', (sig) => { const p = sigParts(sig); return '0x' + p.r + p.s + (p.v === '1b' ? '1c' : '1b'); }],
  ['upper-case digits', (sig) => '0x' + sig.slice(2).toUpperCase()],
  ['0X prefix', (sig) => '0X' + sig.slice(2)],
  ['no prefix', (sig) => sig.slice(2)],
  ['64 bytes', (sig) => sig.slice(0, 130)],
  ['66 bytes', (sig) => sig + '00'],
  ['odd length', (sig) => sig.slice(0, 131)],
  ['a trailing newline', (sig) => sig + '\n'],
  ['a non-hex char', (sig, r) => { const at = 2 + (r.u32() % 130); return sig.slice(0, at) + r.pick(['g', 'z', ' ', 'x', String.fromCharCode(0x130), 'ÿ']) + sig.slice(at + 1); }],
  ['not a string', (sig, r) => r.pick([null, undefined, 0, {}, Uint8Array.from(h2b(sig)), [sig]])],
  ['empty', () => r0x()],
];
const r0x = () => '0x';
const ITEM_MUTATIONS = [
  ['a trusted hash, as given', (it, r) => { it.hash = r.chance(50) ? it._hash : '0x' + it._hash.slice(2).toUpperCase(); it.trusted = true; }],
  ['a trusted hash that is not the order\'s', (it, r) => { it.hash = '0x' + r.bytesN(32).toString('hex'); it.trusted = true; }],
  ['a hash that is not trusted', (it, r) => { it.hash = '0x' + r.bytesN(32).toString('hex'); }],
  ['a malformed trusted hash', (it, r) => { it.hash = r.pick(['0x1234', '0X' + it._hash.slice(2), it._hash.slice(2), it._hash + '\n', 'zz', 7]); it.trusted = true; }],
  ['no order', (it, r) => { it.order = r.pick([null, undefined, 'order', 7, []]); }],
];

function makeItems(n, seed) {
  const r = rng(seed), items = [], kinds = new Map();
  const note = (k) => kinds.set(k, (kinds.get(k) || 0) + 1);
  for (let i = 0; i < n; i++) {
    const domain = DOMAINS[i % DOMAINS.length], { key, order } = cleanOrder(r, i);
    const signer = r.chance(10) ? r.pick(KEYS) : key;                 // a session key signs for the user
    let hash = null; const it = { domain, kind: 'clean', user: key.address.toLowerCase() };
    const roll = r.u32() % 100;
    if (roll < 14) { const [name, f] = r.pick(ORDER_MUTATIONS); f(order, r); it.kind = name; }
    try { hash = orderHashRef(domain, order); } catch { hash = null; }
    // sign what the reference would hash, when it hashes at all: a hostile order with a VALID signature is the
    // case that matters (a quirk that changes the hash changes who recovers)
    let signature = hash ? sign(signer.kb, hash) : '0x' + r.bytesN(64).toString('hex') + '1b';
    if (roll >= 14 && roll < 30) { const [name, f] = r.pick(SIG_MUTATIONS); signature = f(signature, r); it.kind = name; }
    it.item = { order, signature }; it.item._hash = hash || '0x' + '00'.repeat(32);
    if (roll >= 30 && roll < 35) { const [name, f] = r.pick(ITEM_MUTATIONS); f(it.item, r); it.kind = name; }
    delete it.item._hash;
    note(it.kind); items.push(it);
  }
  return { items, kinds };
}
const errOf = (f) => { try { return { v: f() }; } catch (e) { return { e: `${e.constructor.name}: ${e.message}` }; } };

test('30,000 orders, a third hostile: verifyOrderSync accepts, refuses and recovers exactly as the reference', () => {
  assert.equal(VERIFY.impl, 'fast'); assert.ok(NATIVE.secp256k1 && K.WASM.ok, 'the fast recover and the WASM keccak are what is under test');
  const N = 30000, { items, kinds } = makeItems(N, 'differential');
  let accepted = 0, refused = 0, asUser = 0, fastHashes = 0, hashThrows = 0;
  const refusedBy = new Map();
  for (let i = 0; i < items.length; i++) {
    const { domain, item, kind, user } = items[i];
    const want = verifyOrderSyncRef(domain, item), got = verifyOrderSync(domain, item);
    assert.deepEqual(got, want, `item ${i} (${kind}): fast ${JSON.stringify(got)} · reference ${JSON.stringify(want)}`);
    if (want) { accepted++; if (want.signer === user) asUser++; } else { refused++; refusedBy.set(kind, (refusedBy.get(kind) || 0) + 1); }
    // the two halves on their own: same word or the same error; same address or the same null
    const hw = errOf(() => orderHashRef(domain, item.order)), hg = errOf(() => orderHash(domain, item.order));
    assert.deepEqual(hg, hw, `item ${i} (${kind}): orderHash`);
    if (hw.e) hashThrows++; else if (orderHashFast(domain, item.order) !== null) { fastHashes++; assert.equal(orderHashFast(domain, item.order), hw.v); }
    const hh = item.hash !== undefined ? item.hash : hw.v;
    assert.equal(recoverSigner(hh, item.signature), recoverSignerRef(hh, item.signature), `item ${i} (${kind}): recoverSigner`);
    assert.equal(recoverSignerFast(hh, item.signature), recoverSignerRef(hh, item.signature), `item ${i} (${kind}): recoverSignerFast`);
  }
  // the test tested something: every mutation occurred, both sets are large, the fast hash carried the clean flow
  for (const [name] of [...ORDER_MUTATIONS, ...SIG_MUTATIONS, ...ITEM_MUTATIONS]) assert.ok((kinds.get(name) || 0) >= 20, `mutation "${name}" occurred ${kinds.get(name) || 0} times`);
  assert.ok(accepted > 18000 && refused > 3000, `${accepted} accepted, ${refused} refused`);
  assert.ok(asUser > 15000, `${asUser} recovered the user`);
  assert.ok(fastHashes > 0.9 * (N - hashThrows), `the fast hash took only ${fastHashes} of ${N - hashThrows} hashable orders`);
  for (const k of ['high-S twin', 'high-S, v not flipped', 's = 0', 'v: 2, 26, 29, 35, 255', '0X prefix', 'no prefix', '64 bytes', '66 bytes', 'odd length', 'a trailing newline', 'not a string', 'empty', 'user: too short', 'a negative amount', 'an amount of 2^256 or more', 'no order'])
    assert.equal(refusedBy.get(k), kinds.get(k), `"${k}": ${refusedBy.get(k)} of ${kinds.get(k)} refused — every one of these must be`);
  console.log(`  ${N} items: ${accepted} accepted (${asUser} as the user), ${refused} refused · fast hash on ${fastHashes} · ${hashThrows} orders the hash itself refuses · ${kinds.size} kinds`);
});

test('the quirks are the reference\'s, by name: a non-hex address pair is a zero byte, the first two characters are ignored', () => {
  const d = DOMAINS[0], { order } = cleanOrder(rng('quirk'), 1);
  const zeroed = { ...order, user: order.user.slice(0, 4) + '00' + order.user.slice(6) }, nonhex = { ...order, user: order.user.slice(0, 4) + 'zz' + order.user.slice(6) };
  assert.equal(orderHash(d, nonhex), orderHashRef(d, zeroed), 'a non-hex pair hashes as 00');
  assert.equal(orderHashFast(d, nonhex), null, 'and it is the reference that says so, not the fast path');
  assert.equal(orderHash(d, { ...order, user: 'XX' + order.user.slice(2) }), orderHashRef(d, order), 'the first two characters are dropped unread');
  assert.equal(orderHashFast(d, { ...order, user: 'XX' + order.user.slice(2) }), null);
  assert.throws(() => orderHash(d, { ...order, user: order.user.slice(0, 40) }), /^Error: address$/);
  assert.throws(() => orderHash(d, { ...order, price: '-1' }), /^Error: negative$/);
  assert.throws(() => orderHash(d, { ...order, size: String(1n << 256n) }), /^Error: uint256 overflow$/);
  assert.throws(() => orderHash(d, { ...order, nonce: '1.5' }), SyntaxError);
  assert.throws(() => orderHash(d, null), TypeError);
});

test('the fast hash is viem\'s hashTypedData, and the recovered signer is viem\'s, on 1,500 orders', async () => {
  const r = rng('viem');
  for (let i = 0; i < 1500; i++) {
    const domain = DOMAINS[i % 2], { key, order } = cleanOrder(r, i);          // not DOMAINS[2]: viem refuses its un-checksummed address outright
    if (i % 5 === 0) { order.size = String((1n << 256n) - 1n - BigInt(i)); order.salt = String(1n << 200n); }
    if (i % 7 === 0) { order.price = '0'; order.outcome = '0'; delete order.salt; }
    const fast = orderHashFast(domain, order);
    assert.notEqual(fast, null, `order ${i} was not taken by the fast path`);
    assert.equal(fast, hashTypedData({ domain, types: L3_ORDER_TYPES, primaryType: 'L3Order', message: parseL3Order(order) }), `order ${i}`);
    assert.equal(fast, orderHashViem(domain, order));
    if (i % 15 === 0) {
      const signature = await privateKeyToAccount(key.key).signTypedData({ domain, types: L3_ORDER_TYPES, primaryType: 'L3Order', message: parseL3Order(order) });
      assert.equal(signature, sign(key.kb, fast), 'the test\'s libsecp256k1 signature is the wallet\'s');
      const who = (await recoverTypedDataAddress({ domain, types: L3_ORDER_TYPES, primaryType: 'L3Order', message: parseL3Order(order), signature })).toLowerCase();
      assert.equal(recoverSignerFast(fast, signature), who); assert.equal(who, key.address.toLowerCase());
      assert.deepEqual(verifyOrderSync(domain, { order, signature }), { hash: fast, signer: who });
    }
  }
});

test('one separator per domain: domains that differ only in where a field ends hash as themselves, in either order', () => {
  const vc = '0x' + 'd3'.repeat(20), r = rng('domains'), { order } = cleanOrder(r, 1);
  const pairs = (n) => [
    [{ name: `${n}a|b`, version: 'c', chainId: 1, verifyingContract: vc }, { name: `${n}a`, version: 'b|c', chainId: 1, verifyingContract: vc }],
    [{ name: `${n}p`, version: 'q|r|s', chainId: 3, verifyingContract: vc }, { name: `${n}p|q|r`, version: 's', chainId: 3, verifyingContract: vc }],
  ];
  for (const list of [pairs('f-'), pairs('r-').map(([x, y]) => [y, x])]) {
    for (const pair of list) {
      for (const domain of pair) {
        const what = JSON.stringify(domain);
        const want = hashTypedData({ domain, types: L3_ORDER_TYPES, primaryType: 'L3Order', message: parseL3Order(order) });
        assert.equal(orderHashRef(domain, order), want, `reference hash under ${what}`);
        assert.equal(orderHashFast(domain, order), want, `fast hash under ${what}`);
      }
    }
  }
});

test('the scratch is nobody else\'s: hashes and recovers interleaved with roots and a memory grow give the same answers', () => {
  const { items } = makeItems(600, 'interleave');
  const want = items.map(({ domain, item }) => verifyOrderSyncRef(domain, item));
  const ops = Array.from({ length: 900 }, (_, i) => ({ t: 'add', hash: '0x' + crypto.createHash('sha256').update('h' + i).digest('hex'), order: { user: KEYS[i % 12].address, buy: i % 2 === 0, price: String(BigInt(i + 1) * 10n ** 14n), size: String(BigInt(i + 1) * 10n ** 18n) }, sig: '0x' + '5c'.repeat(65), signer: KEYS[i % 12].address.toLowerCase() }));
  const grows = K.WASM.grows; let big = ops; while (big.length * 387 < K.WASM.memory() + (1 << 20)) big = big.concat(big);
  for (let i = 0; i < items.length; i++) {
    if (i % 3 === 0) assert.equal(ordersRootFast(ops.slice(0, 1 + (i % 700))), M.ordersRootRef(ops.slice(0, 1 + (i % 700))));
    if (i === 300) { assert.equal(ordersRootFast(big), M.ordersRootRef(big)); assert.ok(K.WASM.grows > grows, 'the memory grew mid-run'); }
    assert.deepEqual(verifyOrderSync(items[i].domain, items[i].item), want[i], `item ${i} (${items[i].kind})`);
    if (i % 50 === 0) assert.equal(recoverDigestSigner(M.ZERO32, items[i].item.signature), (() => { try { return recoverSignerRef(eip191Digest(M.ZERO32), items[i].item.signature); } catch { return null; } })());
  }
});

test('the worker pool answers as the thread does, and L3_VERIFY=ref switches the reference back in', async () => {
  const { items } = makeItems(1200, 'pool'); const d = DOMAINS[0];
  const mine = items.filter((it) => it.domain === d).map((it) => it.item);
  const want = mine.map((item) => verifyOrderSyncRef(d, item));
  const clone = (x) => { try { return structuredClone(x); } catch { return null; } };
  const sendable = mine.map((m, i) => (clone(m) ? i : -1)).filter((i) => i >= 0);          // what can cross to a worker at all
  const pool = createVerifier({ domain: d, workers: 2 });
  try { const out = await pool.verifyOrders(sendable.map((i) => mine[i])); assert.deepEqual(out, sendable.map((i) => want[i])); assert.ok(sendable.length > 350); }
  finally { await pool.close(); }
  const inline = createVerifier({ domain: d, workers: 0 }); assert.deepEqual(await inline.verifyOrders(mine), want); await inline.close();
  try {
    setVerify('ref'); assert.deepEqual(mine.map((item) => verifyOrderSync(d, item)), want);
    assert.throws(() => setVerify('quick'), /L3_VERIFY must be one of fast, ref — not 'quick'/); assert.equal(VERIFY.impl, 'ref');
  } finally { setVerify('fast'); }
  const run = (v) => execFileSync(process.execPath, ['-e', `import('${path.join(HERE, 'verify.js').replace(/\\/g, '/')}').then((m) => console.log(m.VERIFY.impl), (e) => { console.log('THROWS ' + e.message); })`], { env: { ...process.env, L3_VERIFY: v } }).toString().trim();
  assert.equal(run('ref'), 'ref'); assert.equal(run(''), 'fast'); assert.match(run('rfe'), /^THROWS L3_VERIFY must be one of fast, ref — not 'rfe'$/);
});

test('cost per order, fast against reference, in this thread', () => {
  const { items } = makeItems(3000, 'bench'); const clean = items.filter((it) => it.kind === 'clean');
  const time = (f) => { const t0 = process.hrtime.bigint(); for (const it of clean) f(it.domain, it.item); return Number(process.hrtime.bigint() - t0) / 1e3 / clean.length; };
  const a = [], b = []; for (let k = 0; k < 5; k++) { a.push(time(verifyOrderSyncRef)); b.push(time(verifyOrderSync)); }
  a.sort((x, y) => x - y); b.sort((x, y) => x - y);
  console.log(`  verify (hash + recover) per order: reference ${a[0].toFixed(0)} µs min / ${a[2].toFixed(0)} median · fast ${b[0].toFixed(0)} µs min / ${b[2].toFixed(0)} median (${clean.length} orders × 5 interleaved rounds)`);
  assert.ok(b[0] < a[0], `the fast verifier (${b[0].toFixed(0)} µs) is not faster than the reference (${a[0].toFixed(0)} µs)`);
});
