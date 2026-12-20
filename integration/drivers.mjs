import assert from 'node:assert/strict';
import { once } from 'node:events';
import { MongoClient } from 'mongodb';
import { MongoClient as PreviousMongoClient } from 'mongodb-previous';

// The proxy test starts a dedicated MongoDB and allows only test.users.
for (const Client of [PreviousMongoClient, MongoClient]) {
  const client = new Client(process.argv[2], {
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

    const users = db.collection('users');
    const key = { _id: 'key' };
    const row = await users.findOneAndUpdate(key, { $set: { value: 1 } },
      { upsert: true, returnDocument: 'after' });
    assert.equal(row.value, 1);
    await users.replaceOne(key, { value: 2 });
    assert.equal((await users.findOne(key)).value, 2);
    assert.equal((await users.deleteOne(key)).deletedCount, 1);
    await assert.rejects(db.collection('other').findOne(key), { code: 13 });
  } finally {
    await client.close();
  }
}
