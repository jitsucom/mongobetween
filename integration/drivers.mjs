import assert from 'node:assert/strict';
import { once } from 'node:events';
import { MongoClient } from 'mongodb';

// The proxy test starts a dedicated MongoDB and allows only test.users.
const client = new MongoClient(process.argv[2], {
  compressors: ['zstd'],
  minPoolSize: 1,
  serverSelectionTimeoutMS: 5000,
  heartbeatFrequencyMS: 500,
});
try {
  await client.connect();
  const db = client.db('test');
  await db.admin().ping();
  // Wait for an actual monitoring round trip after initial discovery.
  const [heartbeat] = await once(client, 'serverHeartbeatSucceeded', {
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(heartbeat.reply.maxWireVersion, 9);
  assert.equal(heartbeat.reply.isWritablePrimary, true);
  assert.equal(heartbeat.reply.topologyVersion, undefined);
  assert.equal(heartbeat.awaited, false);

  // Exercise the exact-name existence check used by PyMongo before create.
  const listUsers = () => db.listCollections({ name: 'users' }, { nameOnly: true }).toArray();
  assert.deepEqual(await listUsers(), []);
  const users = await db.createCollection('users');
  assert.deepEqual((await listUsers()).map(({ name }) => name), ['users']);
  await assert.rejects(db.listCollections({ name: 'other' }).toArray(), { code: 13 });
  await assert.rejects(db.listCollections().toArray(), { code: 13 });
  await users.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 });
  await users.aggregate([{ $collStats: { count: {} } }]).toArray();
  const key = { _id: 'key' };
  const row = await users.findOneAndUpdate(key, { $set: { value: 1 } },
    { upsert: true, returnDocument: 'after' });
  assert.equal(row.value, 1);
  const literal = [{ $documents: [{ value: 42 }] }];
  const [joined] = await users.aggregate([
    { $lookup: { pipeline: literal, as: 'joined' } },
  ]).toArray();
  assert.deepEqual(joined.joined, [{ value: 42 }]);
  const union = await users.aggregate([
    { $unionWith: { pipeline: literal } },
  ]).toArray();
  assert.equal(union.length, 2);
  assert.ok(union.some(doc => doc.value === 42));
  await users.replaceOne(key, { value: 2 });
  assert.equal((await users.findOne(key)).value, 2);
  assert.equal((await users.deleteOne(key)).deletedCount, 1);
  await assert.rejects(db.collection('other').findOne(key), { code: 13 });
} finally {
  await client.close();
}
