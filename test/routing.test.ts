import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  createContactStore,
  createInbox,
  createMessageQueue,
  createRouter,
  listenLocal,
  sealMessage,
  tcpTransport,
  validateDeliveryReceipt,
  type RoutedPacket
} from "../src/index.js";

const relayId = "a".repeat(64);

test("tries relay routes before direct delivery and scores routes by metrics", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("route me"));
    const attempts: string[] = [];
    const queue = createMessageQueue(join(directory, "outbox.json"));
    const router = createRouter(
      alice,
      queue,
      async (route) => {
        attempts.push(route.id);
      },
      () => {},
      { now: () => 1000 }
    );
    router.addRoute({
      id: bob.publicIdentity.id,
      kind: "direct",
      endpoint: { host: "127.0.0.1", port: 4000 },
      metrics: { latencyMs: 1, successRate: 1, load: 0, carbonGramsPerMb: 0 }
    });
    router.addRoute({
      id: relayId,
      kind: "relay",
      endpoint: { host: "127.0.0.1", port: 4001 },
      metrics: { latencyMs: 60_000, successRate: 0.1, load: 1, carbonGramsPerMb: 1000 }
    });

    const result = await router.send(envelope);
    assert.equal(result.status, "forwarded");
    if (result.status !== "forwarded") {
      assert.fail("Expected relay forwarding");
    }
    assert.equal(result.via, relayId);
    assert.deepEqual(attempts, [relayId]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("falls back to a direct route after relay failures", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("fallback"));
    const attempts: string[] = [];
    const router = createRouter(
      alice,
      createMessageQueue(join(directory, "outbox.json")),
      async (route) => {
        attempts.push(route.id);
        if (route.kind === "relay") {
          throw new Error("relay unavailable");
        }
      },
      () => {},
      { now: () => 1000 }
    );
    router.addRoute({
      id: relayId,
      kind: "relay",
      endpoint: { host: "127.0.0.1", port: 4001 }
    });
    router.addRoute({
      id: bob.publicIdentity.id,
      kind: "direct",
      endpoint: { host: "127.0.0.1", port: 4000 }
    });

    const result = await router.send(envelope);
    assert.equal(result.status, "forwarded");
    assert.equal(result.via, bob.publicIdentity.id);
    assert.deepEqual(attempts, [relayId, bob.publicIdentity.id]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("persists decayed relay metrics and restores the better route order", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-route-metrics-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const poorRelay = createIdentity();
    const reliableRelay = createIdentity();
    const contacts = createContactStore(join(directory, "contacts.json"));
    contacts.add("poor", poorRelay.publicIdentity, {
      relay: true,
      metrics: { latencyMs: 1000, successRate: 0.8, load: 0.5, carbonGramsPerMb: 100 }
    });
    contacts.add("reliable", reliableRelay.publicIdentity, {
      relay: true,
      metrics: { latencyMs: 1000, successRate: 0.8, load: 0.5, carbonGramsPerMb: 100 }
    });
    const attempts: string[] = [];
    const router = createRouter(
      alice,
      createMessageQueue(join(directory, "outbox.json")),
      async (route) => {
        attempts.push(route.id);
        if (route.id === poorRelay.publicIdentity.id) {
          throw new Error("relay unavailable");
        }
      },
      () => {},
      {
        onRouteMetricsUpdated: (routeId, metrics) => {
          const contact = contacts.getById(routeId);
          if (contact !== undefined) {
            contacts.setMetrics(contact.label, metrics);
          }
        }
      }
    );
    for (const contact of contacts.list()) {
      router.addRoute({
        id: contact.publicIdentity.id,
        kind: "relay",
        endpoint: { host: "127.0.0.1", port: 4000 },
        metrics: contact.metrics
      });
    }

    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("rank relays"));
    const first = await router.send(envelope);
    assert.equal(first.status, "forwarded");
    if (first.status !== "forwarded") {
      assert.fail("Expected forwarding through the available relay");
    }
    assert.equal(first.via, reliableRelay.publicIdentity.id);
    assert.deepEqual(attempts, [
      poorRelay.publicIdentity.id,
      reliableRelay.publicIdentity.id
    ]);

    const persistedContacts = createContactStore(join(directory, "contacts.json"));
    assert.ok(Math.abs((persistedContacts.get("poor")?.metrics?.successRate ?? 1) - 0.64) < 1e-10);
    assert.ok(Math.abs((persistedContacts.get("reliable")?.metrics?.successRate ?? 0) - 0.84) < 1e-10);

    const restartAttempts: string[] = [];
    const restartedRouter = createRouter(
      alice,
      createMessageQueue(join(directory, "restarted-outbox.json")),
      async (route) => {
        restartAttempts.push(route.id);
      },
      () => {}
    );
    for (const contact of persistedContacts.list()) {
      restartedRouter.addRoute({
        id: contact.publicIdentity.id,
        kind: "relay",
        endpoint: { host: "127.0.0.1", port: 4000 },
        metrics: contact.metrics
      });
    }
    await restartedRouter.send(envelope);
    assert.deepEqual(restartAttempts, [reliableRelay.publicIdentity.id]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("queues the bounded route state and retries after a route appears", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("retry"));
    const queue = createMessageQueue(join(directory, "outbox.json"));
    let time = 1000;
    const recipientRouter = createRouter(
      bob,
      createMessageQueue(join(directory, "recipient.json")),
      async () => {},
      () => {},
      { now: () => time, maxMessageAgeMs: 60_000 }
    );
    let online = false;
    const router = createRouter(
      alice,
      queue,
      async (_route, packet) => {
        if (!online) {
          throw new Error("offline");
        }
        return recipientRouter.accept(packet);
      },
      () => {},
      { now: () => time, maxHops: 3, maxMessageAgeMs: 60_000 }
    );

    const initial = await router.send(envelope);
    assert.equal(initial.status, "queued");
    if (initial.status !== "queued") {
      assert.fail("Expected message to be queued");
    }
    const queued = queue.get(initial.queueId);
    assert.equal(queued?.routing?.hops, 0);
    assert.deepEqual(queued?.routing?.visited, []);
    assert.equal(queued?.routing?.expiresAt, 61_000);

    router.addRoute({
      id: relayId,
      kind: "relay",
      endpoint: { host: "127.0.0.1", port: 4001 }
    });
    online = true;
    time = 31_000;
    const retried = await router.retryQueued({ now: time });
    assert.equal(retried[0]?.status, "delivered");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects loops, expired packets, and unbounded hop settings", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("bounded"));
    const router = createRouter(
      bob,
      createMessageQueue(join(directory, "outbox.json")),
      async () => {},
      () => {},
      { now: () => 2000, maxHops: 2, maxMessageAgeMs: 5000 }
    );

    const base: RoutedPacket = {
      version: 1,
      packetId: "packet-1",
      originId: alice.publicIdentity.id,
      recipientId: bob.publicIdentity.id,
      envelope,
      hops: 1,
      visited: [alice.publicIdentity.id],
      createdAt: 1000,
      expiresAt: 4000
    };
    assert.equal((await router.forward(base)).status, "delivered");
    assert.equal((await router.forward(base)).status, "delivered");
    await assert.rejects(
      () => router.forward({ ...base, packetId: "packet-loop", visited: [bob.publicIdentity.id], hops: 1 }),
      /routing loop/
    );
    assert.equal(
      (await router.forward({ ...base, packetId: "expired", expiresAt: 1500 })).status,
      "expired"
    );
    assert.throws(
      () => createRouter(alice, createMessageQueue(join(directory, "other.json")), async () => {}, () => {}, {
        maxHops: 9
      }),
      /maxHops/
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("allows a failed local delivery to be retried", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("retry delivery"));
    let deliveryFails = true;
    const router = createRouter(
      bob,
      createMessageQueue(join(directory, "outbox.json")),
      async () => {},
      () => {
        if (deliveryFails) {
          throw new Error("temporary delivery failure");
        }
      },
      { now: () => 2000 }
    );
    const packet: RoutedPacket = {
      version: 1,
      packetId: "delivery-retry",
      originId: alice.publicIdentity.id,
      recipientId: bob.publicIdentity.id,
      envelope,
      hops: 0,
      visited: [],
      createdAt: 1000,
      expiresAt: 4000
    };

    assert.equal((await router.forward(packet)).status, "queued");
    deliveryFails = false;
    assert.equal((await router.forward(packet)).status, "delivered");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("acknowledges durable custody and returns a signed delivery receipt", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-routing-"));
  const alice = createIdentity();
  const bob = createIdentity();
  const aliceQueuePath = join(directory, "alice.json");
  const bobQueuePath = join(directory, "bob.json");
  const aliceQueue = createMessageQueue(aliceQueuePath);
  const bobQueue = createMessageQueue(bobQueuePath);
  const contacts = createContactStore(join(directory, "contacts.json"));
  contacts.add("alice", alice.publicIdentity);
  const inbox = createInbox(join(directory, "inbox.json"), bob, contacts);
  let deliveredCount = 0;
  const bobRouter = createRouter(
    bob,
    bobQueue,
    async () => {},
    (envelope, packetId) => {
      inbox.accept(packetId, envelope);
      deliveredCount += 1;
    }
  );
  const errors: Error[] = [];
  const server = await listenLocal(
    () => {},
    (error) => errors.push(error),
    {
      identity: bob,
      authorizedPeerIds: [alice.publicIdentity.id],
      onRoutedPacket: (packet) => bobRouter.accept(packet)
    }
  );
  const aliceRouter = createRouter(
    alice,
    aliceQueue,
    (route, packet) => tcpTransport.sendRoutedPacket(route.endpoint, packet, alice, route.id),
    () => {}
  );
  aliceRouter.addRoute({
    id: bob.publicIdentity.id,
    kind: "direct",
    endpoint: { host: server.host, port: server.port }
  });

  try {
    const outcome = await aliceRouter.send(
      sealMessage(alice, bob.publicIdentity, Buffer.from("receipt test"))
    );
    assert.equal(outcome.status, "delivered");
    if (outcome.status !== "delivered" || outcome.receipt === undefined) {
      assert.fail("Expected signed end-to-end delivery receipt");
    }
    const receipt = outcome.receipt;
    validateDeliveryReceipt(receipt, outcome.packetId);
    assert.throws(
      () => validateDeliveryReceipt({ ...receipt, deliveredAt: receipt.deliveredAt + 1 }),
      /signature is invalid/
    );
    assert.equal(receipt.originId, alice.publicIdentity.id);
    assert.equal(receipt.recipientId, bob.publicIdentity.id);
    assert.equal(deliveredCount, 1);
    assert.deepEqual(inbox.read(outcome.packetId), Buffer.from("receipt test"));
    assert.equal(aliceQueue.get(aliceQueue.list()[0]?.id ?? "")?.status, "delivered");
    assert.equal(bobQueue.list()[0]?.status, "delivered");
    const stored = aliceQueue.list()[0];
    if (stored?.routing === undefined) {
      assert.fail("Expected persisted routed packet metadata");
    }
    const duplicatePacket: RoutedPacket = {
      version: 1,
      packetId: stored.routing.packetId,
      originId: stored.routing.originId,
      recipientId: stored.recipientId,
      envelope: stored.envelope,
      hops: stored.routing.hops,
      visited: stored.routing.visited,
      createdAt: stored.createdAt,
      expiresAt: stored.routing.expiresAt
    };
    const restartedBobRouter = createRouter(
      bob,
      createMessageQueue(bobQueuePath),
      async () => {},
      () => {
        deliveredCount += 1;
      }
    );
    const duplicateAck = await restartedBobRouter.accept(duplicatePacket);
    assert.equal(duplicateAck.receipt?.packetId, outcome.packetId);
    assert.equal(deliveredCount, 1);
    assert.deepEqual(errors, []);
  } finally {
    await server.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test("does not issue a delivery receipt when the recipient inbox cannot persist", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-inbox-receipt-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const contacts = createContactStore(join(directory, "contacts.json"));
    contacts.add("alice", alice.publicIdentity);
    const inbox = createInbox(join(directory, "inbox.json"), bob, contacts, {
      maxBytes: 64
    });
    const bobRouter = createRouter(
      bob,
      createMessageQueue(join(directory, "bob.json")),
      async () => {},
      (envelope, packetId) => {
        inbox.accept(packetId, envelope);
      }
    );
    const aliceRouter = createRouter(
      alice,
      createMessageQueue(join(directory, "alice.json")),
      async (_route, packet) => bobRouter.accept(packet),
      () => {}
    );
    aliceRouter.addRoute({
      id: bob.publicIdentity.id,
      kind: "direct",
      endpoint: { host: "127.0.0.1", port: 4000 }
    });

    const result = await aliceRouter.send(
      sealMessage(alice, bob.publicIdentity, Buffer.from("must persist"))
    );
    assert.equal(result.status, "forwarded");
    if (result.status !== "forwarded") {
      assert.fail("Expected custody acknowledgement without delivery receipt");
    }
    assert.equal(result.receipt, undefined);
    assert.equal(inbox.list().length, 0);
    assert.equal(createMessageQueue(join(directory, "bob.json")).list()[0]?.status, "failed");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("retains custody at an offline relay and returns the receipt on a later retry", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-custody-"));
  try {
    const alice = createIdentity();
    const relay = createIdentity();
    const bob = createIdentity();
    let time = 10_000;
    let deliveries = 0;
    const aliceQueue = createMessageQueue(join(directory, "alice.json"));
    const relayQueue = createMessageQueue(join(directory, "relay.json"));
    const bobRouter = createRouter(
      bob,
      createMessageQueue(join(directory, "bob.json")),
      async () => {},
      () => {
        deliveries += 1;
      },
      { now: () => time }
    );
    const relayRouter = createRouter(
      relay,
      relayQueue,
      async (route, packet) => {
        assert.equal(route.id, bob.publicIdentity.id);
        return bobRouter.accept(packet);
      },
      () => {},
      { now: () => time }
    );
    const aliceRouter = createRouter(
      alice,
      aliceQueue,
      async (_route, packet) => relayRouter.accept(packet),
      () => {},
      { now: () => time }
    );
    aliceRouter.addRoute({
      id: relay.publicIdentity.id,
      kind: "relay",
      endpoint: { host: "127.0.0.1", port: 4001 }
    });

    const initial = await aliceRouter.send(
      sealMessage(alice, bob.publicIdentity, Buffer.from("custody"))
    );
    assert.equal(initial.status, "forwarded");
    assert.equal(relayQueue.list()[0]?.status, "failed");
    assert.equal(aliceQueue.list()[0]?.status, "awaiting-receipt");

    relayRouter.addRoute({
      id: bob.publicIdentity.id,
      kind: "direct",
      endpoint: { host: "127.0.0.1", port: 4002 }
    });
    time += 30_000;
    const relayRetry = await relayRouter.retryQueued({ now: time });
    assert.equal(relayRetry[0]?.status, "delivered");
    assert.equal(deliveries, 1);

    time += 30_000;
    const originRetry = await aliceRouter.retryQueued({ now: time });
    assert.equal(originRetry[0]?.status, "delivered");
    assert.equal(deliveries, 1);
    assert.equal(aliceQueue.list()[0]?.routing?.receipt?.recipientId, bob.publicIdentity.id);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("managed retry worker automatically processes due messages and stops cleanly", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-retry-worker-"));
  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const now = Date.now();
    const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("automatic retry"));
    const queue = createMessageQueue(join(directory, "outbox.json"));
    const packetId = "retry-worker-packet";
    queue.enqueue(envelope, {
      now,
      routing: {
        packetId,
        originId: alice.publicIdentity.id,
        hops: 0,
        visited: [],
        expiresAt: now + 60_000
      }
    });
    let resolveDelivered: () => void = () => {};
    const delivered = new Promise<void>((resolve) => {
      resolveDelivered = resolve;
    });
    const router = createRouter(
      bob,
      queue,
      async () => {},
      () => resolveDelivered()
    );
    const errors: Error[] = [];
    const worker = router.startRetryWorker({
      intervalMs: 60_000,
      onError: (error) => errors.push(error)
    });
    let timeout: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      timeout = setTimeout(() => reject(new Error("Retry worker did not run")), 2000);
    });

    try {
      await Promise.race([delivered, timedOut]);
      await router.retryQueued();
      assert.equal(queue.list()[0]?.status, "delivered");
      assert.deepEqual(errors, []);
    } finally {
      if (timeout !== undefined) {
        clearTimeout(timeout);
      }
      worker.stop();
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
