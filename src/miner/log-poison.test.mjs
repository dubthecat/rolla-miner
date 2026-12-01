// node --test engine/l3/miner/log-poison.test.mjs — a broker client that once touched a deleted topic (2026-12-01).
//
// kafkajs keeps every topic an admin or producer ever asked about in a target set, refreshes the metadata of all of
// them together, and throws for the whole answer when any one is gone. The engine's retirement sweep deleted 32
// resolved shards' topics; every miner's client then failed every later metadata refresh, so no new shard could start
// ("This server does not host this topic-partition", 236+ start failures a miner) and new markets got no finality
// until the miners were restarted. The stand-in below behaves like that; KafkaLog must rebuild its clients and go on.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createKafkaLog } from './log.js';

/// a broker (topics, offsets) and a kafkajs stand-in whose admins and producers each keep a target set like kafkajs's:
/// every call that refreshes metadata (offsets, send, createTopics, deleteTopics) fails while a target is gone
function poisonable({ producerAutoCreate = true } = {}) {
  const broker = { topics: new Set(), high: new Map() }; const made = { admins: 0, producers: 0 }; const live = new Set();
  const ctl = { failProducerConnect: 0, connectDelayMs: 0 };
  const poisoned = (targets) => { for (const t of targets) if (!broker.topics.has(t)) throw new Error('This server does not host this topic-partition'); };
  const lifecycle = (c, kind) => Object.assign(c, {
    connect: async () => { if (ctl.connectDelayMs) await new Promise((r) => setTimeout(r, ctl.connectDelayMs)); live.add(c); if (kind === 'producer' && ctl.failProducerConnect > 0) { ctl.failProducerConnect--; throw new Error('The group coordinator is not available'); } },
    disconnect: async () => { live.delete(c); } });
  const kafkajs = { logLevel: { ERROR: 1 }, Kafka: class {
    producer() {
      made.producers++; const targets = new Set();
      return lifecycle({ kind: 'producer',
        send: async ({ topic, messages }) => { targets.add(topic); if (producerAutoCreate) for (const t of targets) broker.topics.add(t); poisoned(targets); const h = broker.high.get(topic) || 0; broker.high.set(topic, h + messages.length); return [{ baseOffset: String(h) }]; } }, 'producer');
    }
    admin() {
      made.admins++; const targets = new Set();
      return lifecycle({ kind: 'admin',
        listTopics: async () => [...broker.topics],                                // all topics: not the target set, so never poisoned
        createTopics: async ({ topics }) => { poisoned(targets); for (const t of topics) broker.topics.add(t.topic); },
        fetchTopicMetadata: async ({ topics }) => { for (const t of topics) if (!broker.topics.has(t)) throw new Error('This server does not host this topic-partition'); return { topics: topics.map((name) => ({ name, partitions: [{ partitionId: 0 }] })) }; },
        fetchTopicOffsets: async (t) => { targets.add(t); poisoned(targets); const h = broker.high.get(t) || 0; return [{ partition: 0, offset: String(h), high: String(h), low: '0' }]; },
        deleteTopics: async ({ topics }) => { poisoned(targets); for (const t of topics) { broker.topics.delete(t); targets.delete(t); } } }, 'admin');
    }
    consumer() { throw new Error('not needed'); }
  } };
  return { broker, made, kafkajs, live, ctl };
}
/// a log whose admin already asked about orders.1 / wrote votes.1, both then deleted by another client
async function poisonedLog(opts = {}, logOpts = {}) {
  const env = poisonable(opts); const lines = [];
  const log = await createKafkaLog({ brokers: 'x:9092', kafkajs: env.kafkajs, logger: (l) => lines.push(l), ...logOpts });
  env.broker.topics.add('orders.1'); env.broker.topics.add('votes.1');
  await log.offset('orders.1'); await log.append('votes.1', { shard: '1', index: 0 });
  env.broker.topics.delete('orders.1'); env.broker.topics.delete('votes.1');
  return { ...env, log, lines };
}

test('a client poisoned by a deleted topic is rebuilt: the next new shard\'s offsets and votes go through', async () => {
  const { broker, made, kafkajs } = poisonable(); const lines = [];
  const log = await createKafkaLog({ brokers: 'x:9092', kafkajs, logger: (l) => lines.push(l) });
  try {
    // a shard this miner worked on: its offsets were asked and its votes written
    broker.topics.add('orders.1'); broker.high.set('orders.1', 5);
    assert.equal(await log.offset('orders.1'), 5);
    assert.equal(await log.append('votes.1', { shard: '1', index: 0 }), 0);
    // the engine retires it (its market resolved): both topics are deleted by ANOTHER client
    broker.topics.delete('orders.1'); broker.topics.delete('votes.1');
    // a new shard appears; before, every question about it failed for 20 s and the shard could not start, for ever
    broker.topics.add('orders.2'); broker.high.set('orders.2', 3);
    const t0 = Date.now();
    assert.equal(await log.offset('orders.2'), 3, 'the new shard\'s log answers');
    assert.ok(Date.now() - t0 < 8000, `answered after ${Date.now() - t0} ms`);
    assert.equal(await log.append('votes.2', { shard: '2', index: 0 }), 0, 'and its votes are written (the producer was rebuilt with the admin)');
    assert.equal(log.clientStats().rebuilds, 1);
    assert.deepEqual(made, { admins: 2, producers: 2 });
    assert.ok(lines.some((l) => /rebuilt the broker clients/.test(l)), lines.join('\n'));
    // a topic the broker does NOT list is just absent, as before: no rebuild for it
    assert.equal(await log.offset('orders.nope'), 0);
    assert.equal(log.clientStats().rebuilds, 1);
  } finally { await log.close(); }
});

test('a rebuild is not repeated within its interval, and a client that is healthy is never rebuilt', async () => {
  const { broker, made, kafkajs } = poisonable();
  const log = await createKafkaLog({ brokers: 'x:9092', kafkajs, logger: () => { } });
  try {
    for (let i = 0; i < 5; i++) { broker.topics.add(`orders.${i}`); broker.high.set(`orders.${i}`, i); assert.equal(await log.offset(`orders.${i}`), i); }
    assert.equal(log.clientStats().rebuilds, 0); assert.deepEqual(made, { admins: 1, producers: 1 });
  } finally { await log.close(); }
});

test('the cure is asked for at every attempt, not once: a call that met the rebuild interval still recovers when it ends', async () => {
  const { broker, log } = await poisonedLog({}, { rebuildMs: 2500 });
  try {
    broker.topics.add('orders.2');
    assert.equal(await log.offset('orders.2'), 0);                       // rebuild 1
    assert.equal(log.clientStats().rebuilds, 1);
    // the fresh admin is poisoned again at once (a topic it asked about is deleted inside the interval)
    broker.topics.delete('orders.2'); broker.topics.add('orders.3');
    const t0 = Date.now();
    assert.equal(await log.offset('orders.3'), 0, 'answered once the interval allowed a second rebuild');
    assert.equal(log.clientStats().rebuilds, 2);
    assert.ok(Date.now() - t0 < 9000, `${Date.now() - t0} ms`);
  } finally { await log.close(); }
});

test('ensure() and drop() are cured too: a new topic is created, a retired one dropped, through a poisoned admin', async () => {
  const { broker, log } = await poisonedLog({ producerAutoCreate: false });
  try {
    assert.equal(await log.append('votes.2', { shard: '2', index: 0 }), 0, 'the admin created votes.2 after a rebuild');
    assert.ok(broker.topics.has('votes.2'));
    assert.equal(log.clientStats().rebuilds, 1);
  } finally { await log.close(); }
  const b = await poisonedLog({}, { rebuildMs: 0 });
  try {
    b.broker.topics.add('orders.9');
    await b.log.drop('orders.9');
    assert.equal(b.broker.topics.has('orders.9'), false, 'the retirement sweep\'s drop went through');
    assert.equal(b.log.clientStats().rebuilds, 1);
  } finally { await b.log.close(); }
});

test('a rebuild whose producer cannot connect still replaces the poisoned admin, arms the interval, and leaks nothing', async () => {
  const { broker, log, ctl, live } = await poisonedLog();
  try {
    ctl.failProducerConnect = 1;
    broker.topics.add('orders.2');
    assert.equal(await log.offset('orders.2'), 0, 'the admin half was swapped');
    const st = log.clientStats();
    assert.equal(st.failed, 1); assert.match(st.lastError, /producer/); assert.equal(st.rebuilds, 1);
    assert.equal([...live].filter((c) => c.kind === 'producer').length, 1, 'the half-made producer was disconnected; the old one is still in use');
  } finally { await log.close(); }
  assert.equal(live.size, 0, 'everything closed');
});

test('close() waits for a rebuild in flight and leaves no client connected, the replaced ones included', async () => {
  const { broker, log, ctl, live } = await poisonedLog();
  ctl.connectDelayMs = 300;
  broker.topics.add('orders.2');
  const p = log.offset('orders.2').catch((e) => e);
  await new Promise((r) => setTimeout(r, 2200));                          // the rebuild is connecting its fresh clients
  await log.close();
  await p;
  assert.equal(live.size, 0, `connected after close: ${[...live].map((c) => c.kind).join(', ')}`);
});

test('the retirement sweep rebuilds this process\'s clients after it dropped topics (sequencer.js)', async () => {
  const fs = await import('node:fs');
  const src = fs.readFileSync(new URL('./sequencer.js', import.meta.url), 'utf8');
  assert.match(src, /if \(retired && typeof impl\.rebuildClients === 'function'\) \{ try \{ await impl\.rebuildClients\(/);
});
