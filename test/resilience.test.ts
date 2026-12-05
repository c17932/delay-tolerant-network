import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  saveIdentity,
  startNode,
  type DtnNode
} from "../src/index.js";

const passphrase = "resilience test passphrase";

async function eventually(check: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > deadline) {
      assert.fail("Timed out waiting for delivery");
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

test("a queued message survives a sender restart and is delivered once the recipient appears", async () => {
  const aliceDir = mkdtempSync(join(tmpdir(), "dtn-res-alice-"));
  const bobDir = mkdtempSync(join(tmpdir(), "dtn-res-bob-"));
  const alice = createIdentity();
  const bob = createIdentity();
  saveIdentity(alice, join(aliceDir, "identity.json"), passphrase);
  saveIdentity(bob, join(bobDir, "identity.json"), passphrase);
  createContactStore(join(aliceDir, "contacts.json")).add("bob", bob.publicIdentity);
  createContactStore(join(bobDir, "contacts.json")).add("alice", alice.publicIdentity);
  const options = (stateDirectory: string) => ({
    stateDirectory,
    identityPassphrase: passphrase,
    listen: { host: "127.0.0.1" },
    retryWorker: { intervalMs: 3_600_000 }
  });

  const nodes: DtnNode[] = [];
  try {
    let aliceNode = await startNode(options(aliceDir));
    nodes.push(aliceNode);
    const outcome = await aliceNode.send("bob", Buffer.from("survives restarts"));
    assert.equal(outcome.status, "queued");
    await aliceNode.stop();

    const bobNode = await startNode(options(bobDir));
    nodes.push(bobNode);
    const received: string[] = [];
    bobNode.onMessage((message) => {
      received.push(Buffer.from(message.plaintext).toString());
    });

    // Alice's saved endpoint for Bob is installed at startup, which triggers
    // an immediate retry of the persisted outbox (no waiting for backoff).
    createContactStore(join(aliceDir, "contacts.json")).setEndpoint("bob", bobNode.address);
    aliceNode = await startNode(options(aliceDir));
    nodes.push(aliceNode);

    await eventually(() => received.length > 0);
    assert.deepEqual(received, ["survives restarts"]);
    await eventually(() => aliceNode.queue.list()[0]?.status === "delivered");
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
  }
});

test("adding a route flushes queued messages without waiting for backoff", async () => {
  const aliceDir = mkdtempSync(join(tmpdir(), "dtn-res2-alice-"));
  const bobDir = mkdtempSync(join(tmpdir(), "dtn-res2-bob-"));
  const alice = createIdentity();
  const bob = createIdentity();
  saveIdentity(alice, join(aliceDir, "identity.json"), passphrase);
  saveIdentity(bob, join(bobDir, "identity.json"), passphrase);
  createContactStore(join(aliceDir, "contacts.json")).add("bob", bob.publicIdentity);
  createContactStore(join(bobDir, "contacts.json")).add("alice", alice.publicIdentity);
  const base = { identityPassphrase: passphrase, listen: { host: "127.0.0.1" } };
  const nodes: DtnNode[] = [];
  try {
    const aliceNode = await startNode({ ...base, stateDirectory: aliceDir, retryWorker: { intervalMs: 3_600_000 } });
    nodes.push(aliceNode);
    assert.equal((await aliceNode.send("bob", Buffer.from("flush"))).status, "queued");

    const bobNode = await startNode({ ...base, stateDirectory: bobDir });
    nodes.push(bobNode);
    const received: string[] = [];
    bobNode.onMessage((message) => {
      received.push(Buffer.from(message.plaintext).toString());
    });
    aliceNode.router.addRoute({ id: bob.publicIdentity.id, kind: "direct", endpoint: bobNode.address });

    await eventually(() => received.length > 0);
    assert.deepEqual(received, ["flush"]);
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
  }
});

test("reports delivery, rejects oversized messages, and dedupes replayed envelopes", async () => {
  const aliceDir = mkdtempSync(join(tmpdir(), "dtn-res3-alice-"));
  const bobDir = mkdtempSync(join(tmpdir(), "dtn-res3-bob-"));
  const alice = createIdentity();
  const bob = createIdentity();
  saveIdentity(alice, join(aliceDir, "identity.json"), passphrase);
  saveIdentity(bob, join(bobDir, "identity.json"), passphrase);
  createContactStore(join(aliceDir, "contacts.json")).add("bob", bob.publicIdentity);
  createContactStore(join(bobDir, "contacts.json")).add("alice", alice.publicIdentity);
  const base = { identityPassphrase: passphrase, listen: { host: "127.0.0.1" } };
  const events: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const aliceNode = await startNode({
      ...base,
      stateDirectory: aliceDir,
      maxMessageBytes: 1024,
      onDelivery: (event) => events.push(event.status)
    });
    nodes.push(aliceNode);
    await assert.rejects(aliceNode.send("bob", Buffer.alloc(2048)), /limit is 1024/);

    const outcome = await aliceNode.send("bob", Buffer.from("hello"));
    assert.equal(outcome.status, "queued");
    assert.equal(outcome.queueId !== undefined && aliceNode.deliveryStatus(outcome.queueId)?.status !== "delivered", true);

    const bobNode = await startNode({ ...base, stateDirectory: bobDir });
    nodes.push(bobNode);
    createContactStore(join(aliceDir, "contacts.json")).setEndpoint("bob", bobNode.address);
    aliceNode.router.addRoute({ id: bob.publicIdentity.id, kind: "direct", endpoint: bobNode.address });
    await eventually(() => events.includes("delivered"));
    assert.equal(aliceNode.deliveryStatus(outcome.queueId!)?.status, "delivered");

    const envelope = bobNode.inbox.list().length === 1
      ? aliceNode.queue.get(outcome.queueId!)!.envelope
      : assert.fail("expected one message");
    const { sendLocalMessage } = await import("../src/index.js");
    const address = bobNode.address as unknown as { address: { host: string; port: number } };
    await sendLocalMessage(address.address, envelope, alice, bob.publicIdentity.id);
    const afterFirst = bobNode.inbox.list().length;
    await sendLocalMessage(address.address, envelope, alice, bob.publicIdentity.id);
    await sendLocalMessage(address.address, envelope, alice, bob.publicIdentity.id);
    assert.equal(bobNode.inbox.list().length, afterFirst);
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
  }
});
