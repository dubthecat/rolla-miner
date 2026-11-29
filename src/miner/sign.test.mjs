// node --test engine/l3/miner/sign.test.mjs — libsecp256k1 signs the batch, the vote and the L3Final with the bytes
// viem would have produced, and steps aside wherever it could not promise that.
//
// A signature is read by the deployed miners (the batch's), by the quorum (the vote's) and by RollaBookL3.attest (the
// L3Final's): "a valid signature by the same key" is not the bar, the same 65 bytes are. Pinned here:
//   · 2,000 digests and 1,500 L3Final messages signed both ways, equal; the hand-packed L3Final hash against viem's
//     hashTypedData on all of them (uint64 index and uint32 fills at their limits included);
//   · the cases routed to viem: an unbound account, a digest ≥ the curve order n (RFC 6979 reduces it, libsecp256k1
//     does not — the test shows the two really differ there), a malformed digest or message (the same error viem
//     gives), a domain viem refuses;
//   · rule 1 of sign.js: an account whose viem signer disagrees with libsecp256k1 signs through viem from the first
//     signature on, and says so once;
//   · the key: bound only to the account it derives, held nowhere an account can be printed from, never logged.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import util from 'node:util';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { hashTypedData, hashMessage } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { signDigest, signFinal, finalDigestFast, bindSigner, accountFromKey, isBound, SIGN, setSign } from './sign.js';
import { signDigest as signDigestViem, recoverDigestSigner, recoverSigner, eip191Digest } from './verify.js';
import { shardId, ZERO32 } from './merkle.js';
import { BOOK_DOMAIN, L3_FINAL_TYPES, l3FinalMessage, signL3Final } from '../desk.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SECP = createRequire(import.meta.url)('secp256k1');
const sha = (t) => '0x' + crypto.createHash('sha256').update(t).digest('hex');
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const word = (v) => '0x' + v.toString(16).padStart(64, '0');
const BOOK = '0x7197A5160562516F6f8C4503dF03CD836a524D66', DOMAIN = BOOK_DOMAIN(46630, BOOK);
const finalOf = (i) => ({ book: BOOK, chainId: 46630, shardId: shardId(String(1 + (i % 50))), index: i * 7 + (i % 3), batchRoot: sha('b' + i), prevRoot: i ? sha('b' + (i - 1)) : ZERO32, fillsRoot: sha('f' + i), fills: (i * 31) % 500 });

test('2,000 digests: the native signature is viem\'s signMessage, byte for byte, and recovers the account', async () => {
  assert.equal(SIGN.impl, 'native'); assert.equal(SIGN.available, true, 'libsecp256k1 and the WASM keccak are what is under test');
  const keys = [generatePrivateKey(), '0x' + '00'.repeat(31) + '01', word(N - 1n), sha('sign-test-key')];
  let n = 0;
  for (const key of keys) {
    const viem = privateKeyToAccount(key), account = accountFromKey(key);
    assert.ok(isBound(account)); assert.equal(account.address, viem.address);
    const native0 = SIGN.native, checked0 = SIGN.checked;
    for (let i = 0; i < 500; i++) {
      const digest = i === 0 ? ZERO32 : i === 1 ? word(N - 1n) : i === 2 ? word(1n) : sha(`${key.slice(0, 6)}:${i}`);
      const sig = await signDigest(account, digest);
      assert.equal(sig, await viem.signMessage({ message: { raw: digest } }), `key ${n >> 9} digest ${i}`);
      if (i % 25 === 0) { assert.equal(recoverDigestSigner(digest, sig), viem.address.toLowerCase()); assert.equal(recoverSigner(hashMessage({ raw: digest }), sig), viem.address.toLowerCase()); assert.equal(eip191Digest(digest), hashMessage({ raw: digest })); }
      n++;
    }
    assert.equal(SIGN.checked, checked0 + 1, 'the first signature of an account is made both ways, once');
    assert.equal(SIGN.native, native0 + 499, 'and every one after it is libsecp256k1\'s alone');
  }
  assert.equal(n, 2000); assert.equal(SIGN.mismatches, 0);
});

test('1,500 L3Final messages: the hand-packed digest is hashTypedData\'s and the signature is signL3Final\'s', async () => {
  const key = generatePrivateKey(), viem = privateKeyToAccount(key), account = accountFromKey(key);
  const domains = [DOMAIN, BOOK_DOMAIN(43113, '0x' + 'b0'.repeat(20)), BOOK_DOMAIN(1, '0x' + '00'.repeat(20))];
  const native0 = SIGN.native;
  for (let i = 0; i < 1500; i++) {
    const domain = domains[i % 3], a = finalOf(i);
    if (i % 11 === 0) { a.index = 2 ** 53 - 1 - i; a.fills = 0xffffffff - i; }
    if (i % 13 === 0) { a.index = (1n << 64n) - 1n - BigInt(i); a.fills = 0; }
    if (i % 17 === 0) { a.index = 0; a.batchRoot = '0x' + sha('u' + i).slice(2).toUpperCase(); }            // upper-case digits are still hex
    const want = hashTypedData({ domain, types: L3_FINAL_TYPES, primaryType: 'L3Final', message: l3FinalMessage(a) });
    assert.equal(finalDigestFast(domain, a), want, `message ${i}`);
    const sig = await signFinal(account, domain, a);
    if (i % 3 === 0 || i < 30) assert.equal(sig, await signL3Final(viem, domain, a), `signature ${i}`);
    if (i % 50 === 0) assert.equal(recoverSigner(want, sig), viem.address.toLowerCase());
  }
  assert.ok(SIGN.native - native0 >= 1499, 'L3Final was signed natively'); assert.equal(SIGN.mismatches, 0);
});

test('a digest at or above the curve order is viem\'s to sign — and the two signers really do differ there', async () => {
  const key = sha('edge-key'), viem = privateKeyToAccount(key), account = accountFromKey(key);
  await signDigest(account, sha('warm'));                                             // past the first-use comparison
  // the EIP-191 hash of a digest is a keccak output, so it cannot be steered above n; sign the raw 32 bytes the way
  // sign.js does to show what rule 2 guards: libsecp256k1 seeds RFC 6979 with the bytes, noble with them mod n
  const kb = Buffer.from(key.slice(2), 'hex');
  const raw = (hex) => { const { signature, recid } = SECP.ecdsaSign(Buffer.from(hex.slice(2), 'hex'), kb); return '0x' + Buffer.from(signature).toString('hex') + (recid ? '1c' : '1b'); };
  let differ = 0;
  for (const m of [N, N + 1n, (1n << 256n) - 1n]) if (raw(word(m)) !== await viem.sign({ hash: word(m) })) differ++;
  assert.equal(differ, 3, 'above n the libraries disagree: that is why sign.js routes such a digest to viem');
  for (const m of [N - 1n, 1n, N >> 1n]) assert.equal(raw(word(m)), await viem.sign({ hash: word(m) }), 'below n they agree');
});

test('what the native path does not take goes through viem unchanged: unbound accounts, malformed input, refused domains', async () => {
  const key = generatePrivateKey(), viem = privateKeyToAccount(key), account = accountFromKey(key), digest = sha('d');
  await signDigest(account, digest); await signFinal(account, DOMAIN, finalOf(1));
  // an account nobody bound
  const v0 = SIGN.viem; assert.equal(isBound(viem), false);
  assert.equal(await signDigest(viem, digest), await signDigestViem(viem, digest)); assert.equal(await signFinal(viem, DOMAIN, finalOf(2)), await signL3Final(viem, DOMAIN, finalOf(2)));
  assert.equal(SIGN.viem, v0 + 2);
  // digests that are not 0x + 64 hex digits: whatever viem does with them — a signature, or its error
  const outcome = async (f) => { try { return { v: await f() }; } catch (e) { return { e: `${e.constructor.name}: ${String(e.message).split('\n')[0]}` }; } };
  for (const d of ['0x1234', '0x' + 'ab'.repeat(33), '0X' + 'ab'.repeat(32), '0x' + 'zz'.repeat(32), 'ab'.repeat(32), '0x', null, undefined, 7]) {
    assert.deepEqual(await outcome(() => signDigest(account, d)), await outcome(() => viem.signMessage({ message: { raw: d } })), `digest ${String(d).slice(0, 20)}`);
  }
  assert.equal(await signDigest(account, '0x' + 'AB'.repeat(32)), await viem.signMessage({ message: { raw: '0x' + 'AB'.repeat(32) } }), 'upper-case digits are the same digest');
  // L3Final messages viem refuses or reads its own way
  const a = finalOf(5);
  for (const bad of [{ shardId: '0x12' }, { batchRoot: '0X' + 'ab'.repeat(32) }, { prevRoot: 'ab'.repeat(32) }, { fillsRoot: '0x' + 'zz'.repeat(32) }, { index: -1 }, { index: 1.5 }, { index: 1n << 64n }, { index: '12' }, { fills: -1 }, { fills: 2 ** 32 }, { fills: 1.5 }, { fills: '7' }, { fills: undefined }, { shardId: undefined }]) {
    const m = { ...a, ...bad }, what = Object.keys(bad)[0] + '=' + String(Object.values(bad)[0]).slice(0, 12);
    assert.equal(finalDigestFast(DOMAIN, m), null, `the hand-packed hash took ${what}`);
    assert.deepEqual(await outcome(() => signFinal(account, DOMAIN, m)), await outcome(() => signL3Final(viem, DOMAIN, m)), what);
  }
  // domains: one viem refuses (a wrong checksum), ones the hand-packing does not cover
  for (const d of [BOOK_DOMAIN(46630, '0x7197a5160562516F6f8C4503dF03CD836a524D66'), { ...DOMAIN, salt: sha('salt') }, { ...DOMAIN, chainId: '46630' }, { name: 'RollaBook', version: '1', chainId: 46630 }, { ...DOMAIN, verifyingContract: '0x1234' }, null]) {
    assert.equal(finalDigestFast(d, a), null, `domain ${JSON.stringify(d)}`);
    assert.deepEqual(await outcome(() => signFinal(account, d, a)), await outcome(() => signL3Final(viem, d, a)), `domain ${JSON.stringify(d)}`);
  }
  assert.equal(SIGN.mismatches, 0);
});

test('two domains that differ only in where a field ends are two domains: neither borrows the other\'s separator', async () => {
  const key = generatePrivateKey(), viem = privateKeyToAccount(key), account = accountFromKey(key);
  const vc = DOMAIN.verifyingContract, a = finalOf(9);
  const outcome = async (f) => { try { return { v: await f() }; } catch (e) { return { e: `${e.constructor.name}: ${String(e.message).split('\n')[0]}` }; } };
  const viemDigest = (d) => { try { return hashTypedData({ domain: d, types: L3_FINAL_TYPES, primaryType: 'L3Final', message: l3FinalMessage(a) }); } catch { return null; } };
  // each pair once in each order, every pair under names no other test has seen, so the first of a pair fills the cache
  const pairs = (n) => [
    [{ name: `${n}a|b`, version: 'c', chainId: 1, verifyingContract: vc }, { name: `${n}a`, version: 'b|c', chainId: 1, verifyingContract: vc }],
    [{ name: `${n}X`, version: 'undefined', chainId: 1, verifyingContract: vc }, { name: `${n}X`, chainId: 1, verifyingContract: vc }],
    [{ name: `${n}Y`, version: '1', chainId: 1, verifyingContract: vc }, { name: `${n}Y`, version: '1', chainId: 1, verifyingContract: vc, salt: undefined, extra: 'ignored' }],
    [{ name: `${n}Z`, version: '1', chainId: 12, verifyingContract: vc }, { name: `${n}Z`, version: '1', chainId: 1, verifyingContract: '2' + vc }],
    [{ name: `${n}W`, version: '1', chainId: 1, verifyingContract: vc }, { name: `${n}W`, version: '1', chainId: 1, verifyingContract: vc.toUpperCase().replace('0X', '0x') }],
  ];
  for (const [order, list] of [['forward', pairs('f-')], ['reverse', pairs('r-').map(([x, y]) => [y, x])]]) {
    for (const pair of list) {
      for (const d of pair) {
        const fast = finalDigestFast(d, a), want = viemDigest(d), what = `${order} ${JSON.stringify(d)}`;
        if (fast !== null) assert.equal(fast, want, `hand-packed digest of ${what}`);
        assert.deepEqual(await outcome(() => signFinal(account, d, a)), await outcome(() => signL3Final(viem, d, a)), `signature under ${what}`);
      }
    }
  }
  assert.equal(SIGN.mismatches, 0);
});

test('rule 1: an account whose viem signer disagrees signs through viem from its first signature on, and says so once', async () => {
  const key = generatePrivateKey(), real = privateKeyToAccount(key);
  // the same key and address, but a signer that is not RFC 6979 as libsecp256k1 does it (extra entropy, here faked)
  let calls = 0;
  const odd = { address: real.address, signMessage: async (m) => { calls++; const s = await real.signMessage(m); return s.slice(0, 20) + 'beef' + s.slice(24); }, signTypedData: async (m) => { calls++; const s = await real.signTypedData(m); return s.slice(0, 20) + 'f00d' + s.slice(24); } };
  assert.equal(bindSigner(odd, key), true, 'it IS this account\'s key');
  const said = []; const err = console.error; console.error = (...a) => said.push(a.join(' '));
  try {
    const m0 = SIGN.mismatches;
    for (let i = 0; i < 5; i++) assert.equal(await signDigest(odd, sha('x' + i)), await odd.signMessage({ message: { raw: sha('x' + i) } }), 'the account\'s own signature, not libsecp256k1\'s');
    for (let i = 0; i < 5; i++) assert.match(await signFinal(odd, DOMAIN, finalOf(i)), /^0x[0-9a-f]{18}f00d/);
    assert.equal(SIGN.mismatches, m0 + 2, 'one mismatch per kind, not one per signature');
    assert.equal(said.length, 2); assert.match(said[0], /libsecp256k1 and viem disagree on a digest signature/); assert.match(said[1], /L3Final/);
    assert.ok(!said.join(' ').includes(key.slice(2)), 'the message does not carry the key');
  } finally { console.error = err; }
  assert.ok(calls >= 15);
});

test('the key: bound only to the account it derives, with or without 0x, and nowhere an account can be printed from', async () => {
  const key = generatePrivateKey(), other = generatePrivateKey();
  const a = privateKeyToAccount(key);
  assert.equal(bindSigner(a, other), false, 'another account\'s key is not bound'); assert.equal(isBound(a), false);
  for (const bad of ['', '0x', '0x1234', key + '00', key.slice(0, 60) + 'zzzzzz', '0x' + '00'.repeat(32), word(N), null, undefined, 5, {}]) assert.equal(bindSigner(a, bad), false, `key ${String(bad).slice(0, 12)}`);
  assert.equal(bindSigner(null, key), false); assert.equal(bindSigner({ address: a.address }, key), false, 'not an account that can sign');
  assert.equal(await signDigest(a, sha('q')), await a.signMessage({ message: { raw: sha('q') } }), 'unbound: viem');
  assert.equal(bindSigner(a, key.slice(2)), true, 'without 0x'); assert.equal(isBound(a), true);
  const b = accountFromKey(key.slice(2).toUpperCase()); assert.equal(isBound(b), true); assert.equal(b.address, a.address);
  // nothing about the account changed, and nothing that prints it can reach the key
  const plain = privateKeyToAccount(key);
  assert.deepEqual(Reflect.ownKeys(a).sort(), Reflect.ownKeys(plain).sort(), 'binding adds no property to the account');
  const k = key.slice(2).toLowerCase();
  const sign = await import('./sign.js');
  for (const text of [util.inspect(a, { depth: 9, showHidden: true, getters: true }), JSON.stringify(a), util.inspect(sign, { depth: 9, showHidden: true }), util.inspect(SIGN, { depth: 9 }), String(a), Object.values({ ...a }).map(String).join(' ')]) {
    assert.ok(!text.toLowerCase().includes(k), 'the key appears in something printable');
  }
});

test('L3_SIGN=viem switches every signature back to the account, and a typo is refused', async () => {
  const key = generatePrivateKey(), account = accountFromKey(key), viem = privateKeyToAccount(key);
  try {
    setSign('viem'); const n0 = SIGN.native, v0 = SIGN.viem;
    assert.equal(await signDigest(account, sha('s')), await viem.signMessage({ message: { raw: sha('s') } })); assert.equal(await signFinal(account, DOMAIN, finalOf(3)), await signL3Final(viem, DOMAIN, finalOf(3)));
    assert.equal(SIGN.native, n0); assert.equal(SIGN.viem, v0 + 2);
    assert.throws(() => setSign('fast'), /L3_SIGN must be one of native, viem — not 'fast'/); assert.equal(SIGN.impl, 'viem');
  } finally { setSign('native'); }
  const run = (v) => execFileSync(process.execPath, ['-e', `import('${path.join(HERE, 'sign.js').replace(/\\/g, '/')}').then((m) => console.log(m.SIGN.impl), (e) => { console.log('THROWS ' + e.message); })`], { env: { ...process.env, L3_SIGN: v } }).toString().trim();
  assert.equal(run('viem'), 'viem'); assert.equal(run(''), 'native'); assert.match(run('noble'), /^THROWS L3_SIGN must be one of native, viem — not 'noble'$/);
});

test('cost of the three signatures of a batch, native against viem', async () => {
  const key = generatePrivateKey(), account = accountFromKey(key), viem = privateKeyToAccount(key);
  await signDigest(account, sha('w')); await signFinal(account, DOMAIN, finalOf(0));
  const time = async (f, n) => { const t0 = process.hrtime.bigint(); for (let i = 0; i < n; i++) await f(i); return Number(process.hrtime.bigint() - t0) / 1e3 / n; };
  const rows = { 'digest  native': [], 'digest  viem': [], 'L3Final native': [], 'L3Final viem': [] };
  for (let r = 0; r < 5; r++) {
    rows['digest  native'].push(await time((i) => signDigest(account, sha('n' + i)), 200)); rows['digest  viem'].push(await time((i) => signDigestViem(viem, sha('n' + i)), 60));
    rows['L3Final native'].push(await time((i) => signFinal(account, DOMAIN, finalOf(i)), 200)); rows['L3Final viem'].push(await time((i) => signL3Final(viem, DOMAIN, finalOf(i)), 60));
  }
  const min = (k) => Math.min(...rows[k]), med = (k) => rows[k].sort((a, b) => a - b)[2];
  console.log('  ' + Object.keys(rows).map((k) => `${k} ${min(k).toFixed(0)} µs min / ${med(k).toFixed(0)} median`).join(' · '));
  assert.ok(min('digest  native') * 3 < min('digest  viem') && min('L3Final native') * 3 < min('L3Final viem'), 'native signing is not at least 3× faster');
});
