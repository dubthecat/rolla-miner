// engine/l3/miner/signed.js — what this miner has SIGNED, written down before it is sent: sign once, resend always.
//
// A vote is a signature over a root for one (shard, index), and a miner that signs two different roots for one
// index has equivocated: quorum.js stops counting it and raises a sticky fork that halts the shard for good, and any
// double-vote slashing rule (docs/L3-MINERS.md §9) takes its stake. Until 2026-11-29 an HONEST miner did exactly
// that whenever it healed itself. Its book drifts; it dissents on batches i..j; it restarts, restores the venue's
// checkpoint (or replays the log) — and re-processes i..j on the right book, computes the sequencer's roots this
// time, and signs them. Two roots, one index, one key. Nothing remembered the first signature: the journal that
// held it is capped at 16 MB, set aside when it does not replay, and never consulted before signing.
//
// So the miner keeps a signing record beside its journal and checkpoint, per shard and per key:
//
//   <shard>.signed-<addr8>.bin    the LEDGER: 33 bytes per batch index — the vote digest it signed (voteDigestOf:
//                                 root, claimed root, fillsRoot, bookHash, epoch, ok) and a tag byte. Fixed width,
//                                 so "have I signed for index N, and what?" is one positional read whatever the
//                                 shard's age, and nothing of it is held in memory: 75,000 batches are 2.5 MB of
//                                 disk and zero heap, where a map of them would be ~11 MB a shard on a machine
//                                 that mines 25.
//   <shard>.signed-<addr8>.jsonl  the OUTBOX: the newest votes whole, exactly as signed (signature and L3Final
//                                 signature included), and marks of how far the log has confirmed them. It is what
//                                 gets RE-SENT: votes that were signed and never reached the log at a shutdown go
//                                 out again at boot (they used to be lost — journalled before the send, retried
//                                 from memory, abandoned by stop()), and a batch re-processed after a restore
//                                 gets the vote it already has, byte for byte, instead of a new signature.
//
// The order is the point: outbox, then ledger, then the send. A vote whose record could not be written is NOT
// sent (record() throws; miner.js stalls the shard and says why) — a miner on a full disk that votes anyway is one
// restart away from signing again, and on 2026-11-11 the fleet's disks were full.
//
// What a torn write means. The outbox line goes FIRST because it is the whole vote: a crash after it and before the
// ledger entry (or an ENOSPC on the ledger) leaves a vote that open() finds in the outbox, writes into the ledger
// and sends — it was signed, so sending it is right. The ledger first was the other way round, and its torn state
// was the bad one: a ledger entry with no vote to send, which a re-processed batch took for "already in the log" and
// sent nothing for — the vote was lost for good (one miner short of the threshold on that index, and finality is in
// order). A ledger write cut short reads as "not signed" (the tag is the record's LAST byte), and an outbox line cut
// short does not parse: either way nothing was sent, and the batch is simply signed when it is processed again.
// And a ledger entry with no vote that is NOT known to be in the log is signed again when its batch comes back —
// the same digest signs to the same bytes (RFC 6979), so that is a copy, never a second vote.
// Appends are not fsynced by default (L3_SIGNED_FSYNC=1 does): a process that aborts, which is what the fleet's
// machines actually do, loses nothing the kernel holds; a host that loses power can lose the tail, and with it the
// memory of votes that may have gone out — which the boot's read of the votes topic (catchUp) gives back.
//
// WHAT THE LOG SAYS THIS MINER SIGNED. The record knows what THIS build signed. A build that kept none — the one
// before 2026-11-29, which the fleet is upgraded from and can be rolled back to — signed votes this record never saw,
// and its votes journal is no account of them: it is closed for good at L3_JOURNAL_MAX_BYTES (the hot shards' stop
// early) and set aside whole when it does not replay. The votes topic holds every one. So before anything is signed
// the miner reads it (catchUp): each record that names this miner and RECOVERS to it goes into the ledger, marked
// as known to be in the log, and wins over an unsent vote of this build that says otherwise. The read starts where
// the last boot's ended (the outbox keeps that offset), so the first boot reads the topic whole and every later one
// reads what was written since — which is exactly where a rolled-back build's votes would be.
import fs from 'node:fs';
import path from 'node:path';

import { voteDigestOf } from './merkle.js';
import { rangeOf, readExact } from './log.js';

// the tag byte: SIGNED (this build signed it, or an older build's journal says it did) or IN_LOG (the votes topic
// holds it, signed by this key). Either one is "signed"; IN_LOG is also "nothing to send".
const REC = 33, TAG = 0xa5, TAG_LOG = 0xa6;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const lower = (a) => String(a || '').toLowerCase();
export const ledgerFile = (dir, shard, address) => path.join(dir, `${shard}.signed-${lower(address).slice(2, 10)}.bin`);
export const outboxFile = (dir, shard, address) => path.join(dir, `${shard}.signed-${lower(address).slice(2, 10)}.jsonl`);

/**
 * createSigned({ dir, shard, address, keep, fsync, logger })
 *   dir      where the record lives (the miner's journal directory); null keeps it in memory only — the rule still
 *            holds for the life of the process, which is all a miner without a data directory ever promised
 *   keep     how many of the newest votes the outbox holds whole (L3_SIGNED_KEEP, 128): the window a restore can
 *            fall back across and still resend what it signed. Older ones are in the log already, and the ledger
 *            alone refuses a second signature for them
 * → { open(), get(index), record(index, digest, vote), confirm(index), unsent(), seed(votes), catchUp(log, topic, { recover }), stats(), close() }
 */
export function createSigned({ dir = null, shard, address, keep = 128, fsync = false, logger = null } = {}) {
  const KEEP = Math.max(8, Number(keep) || 128);
  const fileL = dir ? ledgerFile(dir, shard, address) : null, fileO = dir ? outboxFile(dir, shard, address) : null;
  const recent = new Map();        // index → the vote as signed (the outbox, in memory: the newest KEEP and whatever is unconfirmed)
  const mem = dir ? null : new Map();   // index → digest, when there is no directory
  const st = { records: 0, confirmed: -1, highest: -1, resentAtBoot: 0, seeded: 0, existed: false, lines: 0, compactions: 0, error: null,
    repaired: 0, resigned: 0, scannedFrom: null, scannedTo: 0, scanned: 0, fromLog: 0, inLogTwice: 0, notSigned: 0, scanMs: 0 };
  let fd = null, opened = false;
  const buf = Buffer.alloc(REC);
  const okIndex = (i) => Number.isInteger(i) && i >= 0 && i < 2 ** 31;

  function open() {
    if (opened) return api; opened = true;
    if (!dir) return api;
    fs.mkdirSync(dir, { recursive: true });
    st.existed = fs.existsSync(fileL);
    fd = fs.openSync(fileL, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
    // the outbox: votes as signed, and confirmation marks. A line that does not parse is a write cut short at an
    // abort — the vote it held is in the ledger or was never sent; either way it is skipped, not fatal.
    let text = ''; try { text = fs.readFileSync(fileO, 'utf8'); } catch { }
    for (const line of text.split('\n')) {
      if (!line) continue; st.lines++;
      let r; try { r = JSON.parse(line); } catch { continue; }
      if (r && Number.isInteger(r.c)) { if (r.c > st.confirmed) st.confirmed = r.c; continue; }
      if (r && Number.isInteger(r.w)) { if (r.w > st.scannedTo) st.scannedTo = r.w; continue; }
      const v = r && r.v; if (!v || !okIndex(Number(v.index)) || lower(v.miner) !== lower(address)) continue;
      recent.set(Number(v.index), v); if (Number(v.index) > st.highest) st.highest = Number(v.index);
    }
    // the outbox is written before the ledger: a vote it holds that the ledger does not is one a crash (or a full
    // disk) cut off between the two — it goes into the ledger now, and is sent with the other unsent ones. A vote the
    // ledger contradicts is one the LOG overruled (catchUp) and is not sent.
    for (const [i, v] of [...recent]) {
      let d; try { d = voteDigestOf(v); } catch { recent.delete(i); continue; }
      const had = get(i);
      if (!had) { writeEntry(i, d, TAG); st.repaired++; }
      else if (had.digest !== d) recent.delete(i);
    }
    if (st.repaired) { sync(); logger && logger(`[l3signed] ${shard}: ${st.repaired} vote(s) were in the outbox and not the ledger (a write cut short) — recorded now, and sent with the unsent ones`); }
    if (st.lines > 4 * KEEP) compact(); else trim();
    return api;
  }
  /// one ledger entry, the tag last (a write cut short reads as nothing). THROWS when it cannot be written.
  function writeEntry(i, digest, tag) {
    if (mem) { mem.set(i, { d: lower(digest), log: tag === TAG_LOG }); return; }
    if (fd == null) throw new Error('signing record: not open');
    Buffer.from(String(digest).slice(2), 'hex').copy(buf, 0); buf[REC - 1] = tag;
    const n = fs.writeSync(fd, buf, 0, REC, i * REC);
    if (n !== REC) throw new Error(`signing record: wrote ${n} of ${REC} bytes for batch ${i}`);
  }
  /// keep the newest KEEP votes and every unconfirmed one, in memory
  function trim() {
    if (recent.size <= KEEP) return;
    const idx = [...recent.keys()].sort((a, b) => a - b);
    for (const i of idx.slice(0, Math.max(0, idx.length - KEEP))) if (i <= st.confirmed) recent.delete(i);
  }
  /// rewrite the outbox as what trim() keeps: one file, written whole beside the old one and renamed over it
  function compact() {
    trim();
    if (!fileO) return;
    try {
      const idx = [...recent.keys()].sort((a, b) => a - b);
      const out = idx.map((i) => JSON.stringify({ v: recent.get(i) })).join('\n') + (idx.length ? '\n' : '') + JSON.stringify({ c: st.confirmed }) + '\n' + JSON.stringify({ w: st.scannedTo }) + '\n';
      const tmp = `${fileO}.tmp`;
      fs.writeFileSync(tmp, out); fs.renameSync(tmp, fileO);
      st.lines = idx.length + 2; st.compactions++;
    } catch (e) { st.error = e.message; logger && logger(`[l3signed] ${shard}: could not compact the outbox (${e.message})`); }
  }
  const sync = () => { if (fsync && fd != null) { try { fs.fsyncSync(fd); } catch { } } };

  /// what this miner signed for `index`: { digest, vote, inLog } — vote null when it is not held whole (older than
  /// the outbox, or known only from the log or an older build's journal); inLog true when the votes topic is known to
  /// hold it — or null when it has signed nothing for it
  function get(index) {
    const i = Number(index); if (!okIndex(i)) return null;
    let digest = null, inLog = false;
    if (mem) { const e = mem.get(i); if (e) { digest = e.d; inLog = e.log; } }
    else if (fd != null) {
      const n = fs.readSync(fd, buf, 0, REC, i * REC);
      if (n === REC && (buf[REC - 1] === TAG || buf[REC - 1] === TAG_LOG)) { digest = '0x' + buf.subarray(0, 32).toString('hex'); inLog = buf[REC - 1] === TAG_LOG; }
    }
    if (!digest) return null;
    return { digest, vote: recent.get(i) || null, inLog };
  }
  /// write down a vote that is about to be sent. THROWS when it cannot: the caller must not send what is not recorded.
  function record(index, digest, vote) {
    const i = Number(index);
    if (!okIndex(i)) throw new Error(`signing record: index ${index}`);
    if (!HEX32.test(String(digest))) throw new Error(`signing record: digest ${digest}`);
    const had = get(i);
    if (had) {
      if (had.digest !== lower(digest)) throw new Error(`signing record: batch ${i} already has a signed vote (${had.digest.slice(0, 12)}…) and it is not this one — refusing to record a second`);
      if (had.vote) return had;
      // the same statement signed again (it was recorded, and its vote is not held whole): kept in the outbox like any
      // vote about to be sent, so a crash before the send still sends it at the next boot
      if (fileO) { fs.appendFileSync(fileO, JSON.stringify({ v: vote }) + '\n'); st.lines++; sync(); }
      recent.set(i, vote); st.resigned++;
      return { digest: had.digest, vote };
    }
    if (!mem) {
      if (fd == null) throw new Error('signing record: not open');
      // the outbox line first — see the header: a crash between the two then leaves a vote open() can still send
      fs.appendFileSync(fileO, JSON.stringify({ v: vote }) + '\n'); st.lines++;
    }
    writeEntry(i, digest, TAG);
    sync();
    recent.set(i, vote); st.records++; if (i > st.highest) st.highest = i;
    if (recent.size > 2 * KEEP) { if (fileO && st.lines > 4 * KEEP) compact(); else trim(); }
    return { digest: lower(digest), vote };
  }
  /// the log has every vote up to `index` (votes go out in index order). Best effort: a mark that is lost costs a
  /// resend at the next boot, which the quorum takes as the copy it is.
  function confirm(index) {
    const i = Number(index); if (!okIndex(i) || i <= st.confirmed) return;
    st.confirmed = i;
    if (fileO) { try { fs.appendFileSync(fileO, JSON.stringify({ c: i }) + '\n'); st.lines++; } catch (e) { st.error = e.message; } }
  }
  /// the votes signed and not confirmed in the log, oldest first — what a boot sends before anything else. One the
  /// boot's read of the votes topic found there (catchUp) is confirmed by that, whatever the marks say.
  function unsent() { return [...recent.keys()].filter((i) => i > st.confirmed && !(get(i) || {}).inLog).sort((a, b) => a - b).map((i) => recent.get(i)); }
  /**
   * catchUp(log, topic, { recover }) — what the votes topic says this key signed, into the ledger, before anything is
   * signed. From the offset the last completed read ended at (0 the first time) to the topic's end as it stands:
   *   a record naming this miner whose signature RECOVERS to it (recover(vote, digest) → address) is its vote. The
   *   ledger takes it, marked IN_LOG; where the ledger held a different vote for that index that this build had not
   *   yet got into the log, the log's wins and that one is never sent (the key is already committed to the log's).
   *   Where the ledger's is in the log too, the log holds two already — counted (`inLogTwice`), nothing to undo.
   *   a record that names this miner and does not recover to it is not its vote, and changes nothing (`notSigned`):
   *   anyone who can write to the topic could otherwise stop this miner voting on any batch they liked.
   * The read is exact (log.js readExact), so a short page is retried or THROWS: a miner that could not read what it
   * signed cannot promise to sign once, and does not start. Only a completed read moves the offset on.
 * `abort()` true at a page boundary ends the read with an error (a miner stopping mid-read): nothing is marked read.
   */
  async function catchUp(log, topic, { recover, page = 2000, retries = 3, retryMs = 500, abort = null } = {}) {
    const t0 = Date.now();
    const r = await rangeOf(log, topic);
    const from = Math.max(r.low, st.scannedTo); st.scannedFrom = from;
    const me = lower(address);
    let at = from;
    while (at < r.high) {
      if (abort && abort()) throw new Error(`the read of ${topic} was stopped at offset ${at} of ${r.high} (the miner is stopping)`);
      const rows = await readExact(log, topic, at, Math.min(page, r.high - at), { range: r, retries, retryMs });
      if (!rows.length) throw new Error(`the votes topic ${topic} returned nothing at offset ${at} of ${r.high}`);
      for (const { value: x } of rows) {
        st.scanned++;
        if (!x || typeof x !== 'object' || lower(x.miner) !== me) continue;
        const i = Number(x.index); if (!okIndex(i)) continue;
        let d; try { d = voteDigestOf(x); } catch { st.notSigned++; continue; }
        const had = get(i);
        if (had && had.inLog && had.digest === d) continue;                     // known already: no signature to recover
        let who = null; try { who = await recover(x, d); } catch { who = null; }
        if (lower(who) !== me) { st.notSigned++; continue; }
        if (had && had.digest === d) { writeEntry(i, d, TAG_LOG); continue; }   // this build's, and now known to be there
        if (had && had.inLog) { st.inLogTwice++; continue; }
        writeEntry(i, d, TAG_LOG);
        if (had) recent.delete(i);                                               // an unsent vote the log overrules
        st.fromLog++; if (i > st.highest) st.highest = i;
      }
      at = Number(rows[rows.length - 1].offset) + 1;
    }
    sync();
    st.scannedTo = Math.max(st.scannedTo, r.high); st.scanMs = Date.now() - t0;
    if (fileO) { try { fs.appendFileSync(fileO, JSON.stringify({ w: st.scannedTo }) + '\n'); st.lines++; } catch (e) { st.error = e.message; } }
    if (st.fromLog && logger) logger(`[l3signed] ${shard}: the votes topic holds ${st.fromLog} vote(s) this key signed that the record did not (a build without one signed them) — recorded, and none of them will be signed differently`);
    return { from, to: r.high, fromLog: st.fromLog, notSigned: st.notSigned };
  }
  /// take over what an older build signed, from its votes journal (it kept no ledger): every vote's digest goes into
  /// the ledger, the newest `tail` are kept whole and treated as UNCONFIRMED — that build journalled a vote before
  /// it sent it and abandoned its retry queue at stop(), so the last few may never have reached the log.
  /// `votes`: an iterable of { vote, digest }. Only into an empty record.
  function seed(votes, { tail = 32 } = {}) {
    if (st.records || st.highest >= 0) return 0;
    let n = 0; const last = [];
    for (const { vote, digest } of votes) {
      const i = Number(vote && vote.index);
      if (!okIndex(i) || !HEX32.test(String(digest)) || lower(vote.miner) !== lower(address) || get(i)) continue;
      writeEntry(i, digest, TAG);
      last.push(vote); if (last.length > tail) last.shift();
      if (i > st.highest) st.highest = i; n++;
    }
    for (const v of last) recent.set(Number(v.index), v);
    st.confirmed = last.length ? Number(last[0].index) - 1 : st.highest;
    st.seeded = n;
    if (n) { compact(); sync(); }
    return n;
  }
  function close() { if (fd != null) { try { fs.closeSync(fd); } catch { } fd = null; } }
  const api = { open, get, record, confirm, unsent, seed, catchUp, close, files: { ledger: fileL, outbox: fileO },
    /// the highest index the log has confirmed every vote up to
    get confirmed() { return st.confirmed; },
    stats: () => ({ ...st, held: recent.size, unsent: [...recent.keys()].filter((i) => i > st.confirmed).length, persisted: !!dir }) };
  return api;
}
