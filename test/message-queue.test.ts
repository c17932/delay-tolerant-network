import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  createMessageQueue,
  sealMessage
} from "../src/index.js";

test("persists queued envelopes and reloads them", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-queue-"));
  const filePath = join(directory, "outbox.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("queued"));
    const queue = createMessageQueue(filePath);
    const queued = queue.enqueue(envelope, {
      address: { host: "127.0.0.1", port: 4000 },
      now: 100
    });
    const taggedAddress = queue.enqueue(envelope, {
      address: {
        transport: "mesh-radio",
        address: { node: "node-17", channel: 4 }
      },
      now: 101
    });

    assert.equal(queued.status, "pending");
    assert.equal(queued.attempts, 0);
    assert.equal((statSync(filePath).mode & 0o777), 0o600);

    const reloaded = createMessageQueue(filePath);
    assert.deepEqual(reloaded.get(queued.id), queued);
    assert.deepEqual(reloaded.get(taggedAddress.id)?.address, taggedAddress.address);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("marks deliveries sent and removes completed entries", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-queue-"));
  const filePath = join(directory, "outbox.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("queued"));
    const queue = createMessageQueue(filePath);
    const queued = queue.enqueue(envelope, { now: 100 });

    const processed = await queue.retryDue(async () => {}, { now: 100 });
    assert.equal(processed[0]?.status, "sent");
    assert.equal(queue.get(queued.id)?.status, "sent");
    assert.equal(queue.remove(queued.id), true);
    assert.equal(queue.get(queued.id), undefined);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("prunes completed and expired entries while preserving retryable messages", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-queue-"));
  const filePath = join(directory, "outbox.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("queued"));
    const queue = createMessageQueue(filePath);
    const sent = queue.enqueue(envelope, { now: 100 });
    queue.markSent(sent.id, 150);
    const delivered = queue.enqueue(envelope, {
      now: 100,
      routing: {
        packetId: "delivered-packet",
        originId: alice.publicIdentity.id,
        hops: 0,
        visited: [],
        expiresAt: 1_000
      }
    });
    queue.markDelivered(delivered.id, {
      version: 1,
      packetId: "delivered-packet",
      originId: alice.publicIdentity.id,
      recipientId: bob.publicIdentity.id,
      deliveredAt: 150,
      identity: alice.publicIdentity,
      signature: "receipt-signature"
    });
    const expired = queue.enqueue(envelope, {
      now: 100,
      routing: {
        packetId: "expired-packet",
        originId: alice.publicIdentity.id,
        hops: 0,
        visited: [],
        expiresAt: 200
      }
    });
    queue.markFailed(expired.id, "route expired", 150, 300);
    const retryable = queue.enqueue(envelope, { now: 100 });
    queue.markFailed(retryable.id, "temporarily offline", 150, 300);
    const pending = queue.enqueue(envelope, {
      now: 100,
      routing: {
        packetId: "pending-packet",
        originId: alice.publicIdentity.id,
        hops: 0,
        visited: [],
        expiresAt: 1_000
      }
    });

    assert.equal(queue.prune(199), 2);
    assert.ok(queue.get(expired.id));
    assert.equal(queue.get(sent.id), undefined);
    assert.equal(queue.get(delivered.id), undefined);
    assert.ok(queue.get(retryable.id));
    assert.ok(queue.get(pending.id));

    assert.equal(queue.prune(200), 1);
    assert.deepEqual(
      createMessageQueue(filePath).list().map((item) => item.id),
      [retryable.id, pending.id]
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("backs off failed deliveries and respects attempt limits", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-queue-"));
  const filePath = join(directory, "outbox.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("queued"));
    const queue = createMessageQueue(filePath);
    const queued = queue.enqueue(envelope, { now: 100, nextAttemptAt: 100 });

    await queue.retryDue(async () => {
      throw new Error("offline");
    }, { now: 100, retryDelayMs: 1000, maxAttempts: 2 });

    const failed = queue.get(queued.id);
    assert.equal(failed?.status, "failed");
    assert.equal(failed?.attempts, 1);
    assert.equal(failed?.lastError, "offline");
    assert.equal(failed?.nextAttemptAt, 1100);

    await queue.retryDue(async () => {
      throw new Error("offline");
    }, { now: 1100, retryDelayMs: 1000, maxAttempts: 2 });
    assert.equal(queue.get(queued.id)?.attempts, 2);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("enforces configured queue storage bounds without losing existing entries", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-queue-"));
  const filePath = join(directory, "outbox.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const queue = createMessageQueue(filePath, { maxEntries: 1 });
    const first = queue.enqueue(sealMessage(alice, bob.publicIdentity, Buffer.from("one")));

    assert.throws(
      () => queue.enqueue(sealMessage(alice, bob.publicIdentity, Buffer.from("two"))),
      /entry limit/
    );
    assert.deepEqual(queue.list().map((item) => item.id), [first.id]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
