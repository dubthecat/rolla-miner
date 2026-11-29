// engine/l3/miner/seal-bench.mjs — what L3_SEAL=adaptive buys and what it costs, against the timer.
//
//   node engine/l3/miner/seal-bench.mjs [--append 3] [--batch-ms 60] [--linger 5] [--rates 10,100,2000]
//
// The real createSequencer and state machine, Poisson arrivals at each rate, and a log whose append takes
// `--append` ms (a broker in the same region). For every op two clocks, from the moment it is submitted:
//   sent     its batch is closed, rooted, signed, and its append request has STARTED (a sealed batch can wait in the
//            pipeline behind the request in flight, so this is an upper bound on "sealed")
//   sealed   the log acknowledged that batch — the sequencer's onSealed, and the earliest a miner can see it
// and, because latency is not free here, the batches per second each mode makes: every batch is a vote and an L3Final
// from each miner, one attest on chain, and one µROLLA base credit.
import crypto from 'node:crypto';
import { createSequencer } from './sequencer.js';
import { createShardState } from './miner.js';
import { accountFromKey } from './sign.js';
import { orderHash } from './verify.js';
import { BOOK_DOMAIN, l3OrderFor, serializeL3Order } from '../desk.js';

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const APPEND = Number(arg('--append', 3)), BATCH_MS = Number(arg('--batch-ms', 60)), LINGER = Number(arg('--linger', 5));
const RATES = String(arg('--rates', '10,100,2000')).split(',').map(Number);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Number(process.hrtime.bigint()) / 1e6;      // ms
const E = 10n ** 18n, domain = BOOK_DOMAIN(46630, '0x' + 'b0'.repeat(20));
const account = accountFromKey('0x' + crypto.createHash('sha256').update('seal-bench').digest('hex'));

/// n valid orders (the sequencer applies them; it does not check signatures — the engine did, at admission)
function makeOps(n) {
  const out = []; let s = 4242; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  for (let i = 0; i < n; i++) {
    const buy = rnd() < 0.5, cross = rnd() < 0.33, off = Math.floor(rnd() * 10), cents = buy ? (cross ? 50 + off : 49 - off) : (cross ? 50 - off : 51 + off);
    const order = l3OrderFor({ user: '0x' + (1 + (i % 9)).toString(16).padStart(40, '0'), marketId: 1, outcome: 0, token: '0x' + 'c0'.repeat(20), buy, price: BigInt(cents) * E / 100n, size: BigInt(1 + Math.floor(rnd() * 40)) * E });
    order.nonce = BigInt(1700000000000 + i); order.salt = BigInt(i) + 1n;
    const ser = serializeL3Order(order);
    out.push({ t: 'add', hash: orderHash(domain, ser), market: 1, outcome: 0, order: ser, sig: '0x' + '5a'.repeat(64) + '1b', signer: ser.user.toLowerCase(), at: 1700000000000 + i });
  }
  return out;
}
const pct = (xs, p) => xs[Math.min(xs.length - 1, Math.floor(xs.length * p))];
const f1 = (x) => x.toFixed(x < 10 ? 2 : 1).padStart(6);

async function run(mode, rate, seconds, ops) {
  const submitted = new Map(), sealedAt = [], loggedAt = []; let n = 0;
  const seen = (b) => { if (b._t === undefined) { const t = now(); Object.defineProperty(b, '_t', { value: t, enumerable: false }); for (const op of b.ops) sealedAt.push(t - submitted.get(op.hash)); } };
  const log = { kind: 'bench', append: async (_t, v) => { seen(v); await sleep(APPEND); return n++; }, appendMany: async (_t, vs) => { vs.forEach(seen); await sleep(APPEND); const f = n; n += vs.length; return f; }, offset: async () => n, range: async () => ({ low: 0, high: n }), read: async () => [] };
  const state = createShardState({ env: {} });
  const seq = createSequencer({ shard: '1', log, account, state, batchMs: BATCH_MS, batchMax: 500, epochBatches: 20, sealMode: mode, lingerMs: LINGER, logger: () => { },
    onSealed: (b) => { const t = now(); for (const op of b.ops) loggedAt.push(t - submitted.get(op.hash)); } });
  await seq.resume();
  // Poisson arrivals, released by the clock: what several clients hitting the engine look like to its event loop
  let s = 99 + rate; const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 4294967296;
  const t0 = now(); let next = 0, i = 0;
  while (i < ops.length) {
    const t = now() - t0; if (t > seconds * 1000) break;
    while (next <= t && i < ops.length) { submitted.set(ops[i].hash, now()); seq.submit(ops[i++]); next += -Math.log(1 - rnd()) * 1000 / rate; }
    await sleep(Math.max(0, Math.min(1, next - (now() - t0))));
  }
  const fed = now() - t0;
  await seq.flush(); const st = seq.status(); await seq.stop(); state.close?.();
  sealedAt.sort((a, b) => a - b); loggedAt.sort((a, b) => a - b);
  return { mode, rate, ops: i, batches: st.batches, perBatch: i / st.batches, batchesPerS: st.batches / (fed / 1000), sealed: [pct(sealedAt, 0.5), pct(sealedAt, 0.9), pct(sealedAt, 0.99)], logged: [pct(loggedAt, 0.5), pct(loggedAt, 0.9), pct(loggedAt, 0.99)], sealUs: st.sealMs * 1000 / st.batches };
}

console.log(`order → append sent / → sealed in the log (onSealed), ms (p50 p90 p99) · append ${APPEND} ms · timer batchMs ${BATCH_MS} · adaptive lingerMs ${LINGER}`);
console.log('  rate/s  mode      ops  batches  ops/batch  batches/s     sent p50    p90    p99   sealed p50    p90    p99   seal µs/batch');
for (const rate of RATES) {
  const seconds = rate <= 10 ? 8 : rate <= 100 ? 5 : 3, ops = makeOps(Math.ceil(rate * seconds * 1.3) + 20);
  await run('adaptive', Math.max(rate, 200), 0.3, ops.slice(0, 80));      // warm the code once per rate
  for (const mode of ['timer', 'adaptive']) {
    const r = await run(mode, rate, seconds, ops);
    console.log(`  ${String(rate).padStart(6)}  ${mode.padEnd(8)} ${String(r.ops).padStart(5)}  ${String(r.batches).padStart(7)}  ${r.perBatch.toFixed(1).padStart(9)}  ${r.batchesPerS.toFixed(1).padStart(9)}       ${f1(r.sealed[0])} ${f1(r.sealed[1])} ${f1(r.sealed[2])}       ${f1(r.logged[0])} ${f1(r.logged[1])} ${f1(r.logged[2])}   ${r.sealUs.toFixed(0).padStart(8)}`);
  }
}
