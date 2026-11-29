// engine/l3/miner/sign.js — the three signatures of a batch, with libsecp256k1 instead of pure JavaScript.
//
// Every batch is signed three times: once by the sequencer (EIP-191 over batchRoot), and by each agreeing miner twice
// (EIP-191 over its vote digest, EIP-712 L3Final for RollaBookL3.attest). All three went through a viem account,
// which signs with noble in pure JS. Measured 2026-11-29 on a 2-op batch — the size the live venue actually seals:
//
//     sequencer seal   1,526 µs, of which ~1,200 the signature
//     miner CPU        3,699 µs: vote signature 1,216 + L3Final 1,625 + everything else 858
//
// against 61 µs for libsecp256k1's ecdsaSign, through the `secp256k1` package verify.js already recovers with. At
// the live batch size signing WAS the batch: 77 % of a miner's CPU.
//
// ------------------------------------------------------------------------------ the same bytes, or it does not run
//
// A signature is a wire field the deployed miners, the quorum and RollaBookL3 all read, so "equivalent" is not good
// enough: it has to be the SAME 65 bytes viem would have produced. It is — both are RFC 6979 deterministic ECDSA with
// low-S normalisation, and 0x1b/0x1c appended — and three things keep it that way rather than assume it:
//
//   1. The first signature of each kind an account makes is made BOTH ways and compared. Equal: libsecp256k1 from
//      then on. Different (a viem configured with extra signing entropy, a binding that is not libsecp256k1): this
//      account signs through viem for the life of the process, the mismatch is counted and said once.
//   2. A digest ≥ the curve order n takes viem. RFC 6979 seeds its nonce with the digest REDUCED mod n (noble does);
//      libsecp256k1 seeds it with the 32 bytes as given. For a keccak output that is a 2^-128 event, but it is a real
//      difference, so it is routed rather than argued about (sign.test.mjs signs n, n+1 and 2^256-1 both ways).
//   3. The hand-packed L3Final hash is checked against viem's hashTypedData the first time each domain is seen, and
//      takes only a message whose every field is unambiguously well-formed; anything else — and any domain viem would
//      refuse, such as a verifyingContract with a wrong checksum — goes through lib/desk.js's signL3Final as before.
//
// ------------------------------------------------------------------------------------------------- the key
//
// libsecp256k1 needs the 32 key bytes and a viem account does not expose them, so whoever MAKES the account binds
// them: bindSigner(account, key) at the two places a key is read (run.mjs's L3_MINER_KEY, the rig's OPERATOR_KEY), or
// accountFromKey(key). The bytes live in a module-private WeakMap keyed by the account object — not a property of
// the account, so nothing that prints, spreads or serialises an account can reach them — and a key that does not
// derive the account's address is not bound at all. An account nobody bound signs through viem, exactly as before.
// Nothing here logs a key, a digest or a signature.
import { createRequire } from 'node:module';
import { privateKeyToAccount } from 'viem/accounts';
import { hashTypedData } from 'viem';
import { L3_FINAL_TYPES, l3FinalMessage, signL3Final } from '../desk.js';
import * as K from './keccak-wasm.js';

let SECP = null;
try { SECP = createRequire(import.meta.url)('secp256k1'); if (typeof SECP.ecdsaSign !== 'function' || typeof SECP.publicKeyCreate !== 'function') SECP = null; } catch { SECP = null; }

// `native` (default) or `viem` (L3_SIGN=viem — the switch back). An unknown value is refused, not defaulted.
const SIGN_IMPLS = ['native', 'viem'];
export const SIGN = { impl: 'native', available: !!SECP && K.WASM.ok, native: 0, viem: 0, checked: 0, mismatches: 0, lastMismatch: null };
export function setSign(impl) {
  if (!SIGN_IMPLS.includes(impl)) throw new Error(`L3_SIGN must be one of ${SIGN_IMPLS.join(', ')} — not '${impl}'`);
  SIGN.impl = impl; return impl;
}
setSign((typeof process !== 'undefined' && process.env && process.env.L3_SIGN) || 'native');

const SIGNERS = new WeakMap();        // account → { key: Uint8Array(32), digest: null|true|false, final: null|true|false }
const lower = (a) => String(a || '').toLowerCase();
// fixed scratch in the keccak module: an EIP-191 preimage (28 + 32), an L3Final struct (7 words), a 0x1901 digest
// preimage (66), a public key (64), and where the digest lands
const S_191 = K.claim(64), S_FIN = K.claim(224), S_DIG = K.claim(72), S_PK = K.claim(64), S_OUT = K.claim(32);
const MSG = new Uint8Array(32), SIG = new Uint8Array(64), PK = new Uint8Array(65), PKXY = PK.subarray(1);
const EIP191 = new TextEncoder().encode('\x19Ethereum Signed Message:\n32');
const N = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41];
/// is the 32-byte digest in MSG ≥ n (rule 2)
function msgAtOrAboveN() { for (let i = 0; i < 32; i++) { if (MSG[i] !== N[i]) return MSG[i] > N[i]; } return true; }
const strict32 = (h) => typeof h === 'string' && h.length === 66 && h.charCodeAt(0) === 48 && h.charCodeAt(1) === 120;
const HEXD = '0123456789abcdef';
/// sign the digest in MSG: 0x r ‖ s ‖ (1b | 1c), or null when this digest is viem's to sign
function signMsg(key) {
  if (msgAtOrAboveN()) return null;
  const { recid } = SECP.ecdsaSign(MSG, key, {}, SIG);
  if (recid !== 0 && recid !== 1) return null;            // r overflowed n: a 2^-128 event viem encodes its own way
  let s = '0x'; for (let i = 0; i < 64; i++) s += HEXD[SIG[i] >> 4] + HEXD[SIG[i] & 15];
  return s + (recid ? '1c' : '1b');
}

/**
 * bindSigner(account, key) → true when `account` will sign with libsecp256k1.
 * false — and nothing is bound — when the binding or the WASM keccak is missing, the key is not 32 bytes of hex, or it
 * is not THIS account's key (its address is derived here and compared). Never throws, never prints.
 */
export function bindSigner(account, key) {
  try {
    if (!SIGN.available || !account || typeof account.address !== 'string' || typeof account.signMessage !== 'function') return false;
    const h = typeof key === 'string' ? (K.has0x(key) ? key.slice(2) : key) : '';
    const kb = new Uint8Array(32);
    if (h.length !== 64 || !K.hexInto(kb, 0, h, 0, 32) || !SECP.privateKeyVerify(kb)) return false;
    SECP.publicKeyCreate(kb, false, PK);
    K.U8.set(PKXY, S_PK); K.hash(S_PK, 64, S_OUT);
    if (K.hexAt(S_OUT + 12, 20) !== lower(account.address)) return false;
    SIGNERS.set(account, { key: kb, digest: null, final: null });
    return true;
  } catch { return false; }
}
/// a viem account for `key` (with or without 0x), bound
export function accountFromKey(key) {
  const k = String(key || '');
  const account = privateKeyToAccount(k.startsWith('0x') ? k : '0x' + k);
  bindSigner(account, k);
  return account;
}
export const isBound = (account) => SIGNERS.has(account);

/// rule 1: `got` is what libsecp256k1 produced, `viem` makes the same signature the old way; from the answer on,
/// this account and kind use one or the other
async function firstUse(s, kind, got, viem) {
  const want = await viem();
  SIGN.checked++;
  if (want === got) { if (s[kind] === null) s[kind] = true; }
  else {
    s[kind] = false; SIGN.mismatches++; SIGN.lastMismatch = { kind, at: Date.now() };
    console.error(`[l3sign] libsecp256k1 and viem disagree on a ${kind === 'final' ? 'L3Final' : 'digest'} signature: this account signs through viem from here on (L3_SIGN=viem makes that explicit)`);
  }
  return want;
}

/// sign a 32-byte digest the way the rest of the venue does: EIP-191 ("personal_sign") over the digest — the bytes
/// of account.signMessage({ message: { raw: digest } })
export async function signDigest(account, digest) {
  const s = SIGN.impl === 'native' ? SIGNERS.get(account) : undefined;
  if (s && s.digest !== false && strict32(digest)) {
    const u8 = K.U8;
    u8.set(EIP191, S_191);
    if (K.hexInto(u8, S_191 + 28, digest, 2, 32)) {
      K.hash(S_191, 60, S_OUT); MSG.set(u8.subarray(S_OUT, S_OUT + 32));
      const sig = signMsg(s.key);
      if (sig !== null) {
        if (s.digest === true) { SIGN.native++; return sig; }
        return firstUse(s, 'digest', sig, () => account.signMessage({ message: { raw: digest } }));
      }
    }
  }
  SIGN.viem++;
  return account.signMessage({ message: { raw: digest } });
}

// ---- L3Final ---------------------------------------------------------------------------------------------------
//   hashStruct = keccak256(typeHash ‖ shardId ‖ uint64 index ‖ batchRoot ‖ prevRoot ‖ fillsRoot ‖ uint32 fills)
//   digest     = keccak256(0x1901 ‖ domainSeparator ‖ hashStruct)            (RollaBookL3.finalDigest)
const utf8 = (t) => new TextEncoder().encode(t);
function keccakOf(b) { const at = K.reserve(b.length + 32); if (at < 0) throw new Error('keccak scratch'); K.U8.set(b, at); K.hash(at, b.length, at + b.length); return K.U8.slice(at + b.length, at + b.length + 32); }
const FINAL_TYPEHASH = SIGN.available ? keccakOf(utf8('L3Final(bytes32 shardId,uint64 index,bytes32 batchRoot,bytes32 prevRoot,bytes32 fillsRoot,uint32 fills)')) : null;
const DOMAIN_TYPEHASH = SIGN.available ? keccakOf(utf8('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')) : null;
const DOMAINS = new Map();            // JSON [name, version, chainId, verifyingContract] → separator bytes, or false: viem's
const PROBE = { shardId: '0x' + '5a'.repeat(32), index: 0x0102030405060708n, batchRoot: '0x' + 'c3'.repeat(32), prevRoot: '0x' + '00'.repeat(32), fillsRoot: '0x' + 'e7'.repeat(32), fills: 0x01020304 };
/// a { name, version, chainId, verifyingContract } domain the hand-packing covers: two strings, a safe integer, a
/// 0x-prefixed 42-character string, and no salt. viem types a domain by exactly these fields (anything else on it is
/// not hashed), so for a covered domain these four values ARE the domain, and finalDomain() keys its cache on them.
const coveredDomain = (d) => !!d && typeof d.name === 'string' && typeof d.version === 'string' && Number.isSafeInteger(d.chainId) && d.chainId >= 0 && d.salt === undefined
  && typeof d.verifyingContract === 'string' && d.verifyingContract.length === 42 && d.verifyingContract.charCodeAt(0) === 48 && d.verifyingContract.charCodeAt(1) === 120;
/// a covered domain's separator, hand-packed — or false. Not yet checked against viem: finalDomain() does that.
function packDomain(d) {
  const a = d.verifyingContract;
  const b = new Uint8Array(160);
  b.set(DOMAIN_TYPEHASH, 0); b.set(keccakOf(utf8(d.name)), 32); b.set(keccakOf(utf8(d.version)), 64);
  new DataView(b.buffer).setBigUint64(120, BigInt(d.chainId));
  if (!K.hexInto(b, 140, a, 2, 20)) return false;
  return keccakOf(b);
}
/// the L3Final digest into MSG; false when a field is not strictly well-formed (then viem decides what happens)
function finalInto(sep, a) {
  if (!a || !strict32(a.shardId) || !strict32(a.batchRoot) || !strict32(a.prevRoot) || !strict32(a.fillsRoot)) return false;
  const idx = a.index, fills = a.fills;
  if (!(typeof idx === 'bigint' ? idx >= 0n && idx <= 0xffffffffffffffffn : Number.isSafeInteger(idx) && idx >= 0)) return false;
  if (typeof fills !== 'number' || !Number.isInteger(fills) || fills < 0 || fills > 0xffffffff) return false;
  const u8 = K.U8, dv = K.DV;
  u8.fill(0, S_FIN, S_FIN + 224); u8.set(FINAL_TYPEHASH, S_FIN);
  if (!K.hexInto(u8, S_FIN + 32, a.shardId, 2, 32) || !K.hexInto(u8, S_FIN + 96, a.batchRoot, 2, 32) || !K.hexInto(u8, S_FIN + 128, a.prevRoot, 2, 32) || !K.hexInto(u8, S_FIN + 160, a.fillsRoot, 2, 32)) return false;
  dv.setBigUint64(S_FIN + 88, BigInt(idx)); dv.setUint32(S_FIN + 220, fills);
  u8[S_DIG] = 0x19; u8[S_DIG + 1] = 0x01; u8.set(sep, S_DIG + 2);
  K.hash(S_FIN, 224, S_DIG + 34); K.hash(S_DIG, 66, S_OUT);
  MSG.set(u8.subarray(S_OUT, S_OUT + 32));
  return true;
}
const hexMsg = () => { let s = '0x'; for (let i = 0; i < 32; i++) s += HEXD[MSG[i] >> 4] + HEXD[MSG[i] & 15]; return s; };
/// the separator of a domain whose hand-packed L3Final hash EQUALS viem's (rule 3), or false
function finalDomain(d) {
  if (!SIGN.available || !coveredDomain(d)) return false;
  // JSON of four values whose types coveredDomain fixed: two domains share a key only when they are the same domain
  // (a joined string would not be: 'a|b' + 'c' and 'a' + 'b|c' were one key, and the second borrowed the first's
  // separator unchecked — sign.test.mjs 'two domains that differ only in where a field ends')
  const key = JSON.stringify([d.name, d.version, d.chainId, d.verifyingContract]);
  let sep = DOMAINS.get(key);
  if (sep === undefined) {
    try {
      sep = packDomain(d);
      if (sep && !(finalInto(sep, PROBE) && hexMsg() === hashTypedData({ domain: d, types: L3_FINAL_TYPES, primaryType: 'L3Final', message: l3FinalMessage(PROBE) }))) sep = false;
    } catch { sep = false; }
    DOMAINS.set(key, sep);
  }
  return sep;
}
/// the EIP-712 L3Final digest, hand-packed: 0x hex, or null when the domain or the message is one viem must hash.
/// Exported for the tests that pin it against hashTypedData; signFinal is what signs.
export function finalDigestFast(domain, a) {
  const sep = finalDomain(domain);
  return sep && finalInto(sep, a) ? hexMsg() : null;
}
/// a miner's finality signature over a batch — the bytes of lib/desk.js's signL3Final(account, domain, a)
export async function signFinal(account, domain, a) {
  const s = SIGN.impl === 'native' ? SIGNERS.get(account) : undefined;
  if (s && s.final !== false) {
    const sep = finalDomain(domain);
    if (sep && finalInto(sep, a)) {
      const sig = signMsg(s.key);
      if (sig !== null) {
        if (s.final === true) { SIGN.native++; return sig; }
        return firstUse(s, 'final', sig, () => signL3Final(account, domain, a));
      }
    }
  }
  SIGN.viem++;
  return signL3Final(account, domain, a);
}
