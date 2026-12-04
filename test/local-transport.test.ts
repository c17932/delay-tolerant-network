import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  createInbox,
  createMessageQueue,
  createPeerAdvertisement,
  createRouter,
  createTrustedRouteManager,
  listenLocal,
  openMessage,
  sealMessage,
  sendLocalMessage,
  sendLocalRoutedPacket,
  tcpTransport,
  validateDeliveryReceipt,
  type MessageEnvelope,
  type RoutedPacket,
  type TrustedRouteManager
} from "../src/index.js";

test("sends an encrypted message between identities over localhost", async () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const plaintext = Buffer.from("hello over localhost");
  const envelope = sealMessage(alice, bob.publicIdentity, plaintext);
  let resolveReceived: (envelope: MessageEnvelope) => void = () => {};
  const received = new Promise<MessageEnvelope>((resolve) => {
    resolveReceived = resolve;
  });
  const errors: Error[] = [];

  const server = await listenLocal(resolveReceived, (error) => errors.push(error), {
    identity: bob,
    authorizedPeerIds: [alice.publicIdentity.id]
  });
  try {
    await sendLocalMessage(server, envelope, alice, bob.publicIdentity.id);
    const receivedEnvelope = await received;

    assert.deepEqual(openMessage(bob, alice.publicIdentity, receivedEnvelope), plaintext);
    assert.deepEqual(errors, []);
  } finally {
    await server.close();
  }
});

test("forwards an authenticated routed packet over localhost", async () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("opaque relay"));
  const packet: RoutedPacket = {
    version: 1,
    packetId: "packet-test",
    originId: alice.publicIdentity.id,
    recipientId: bob.publicIdentity.id,
    envelope,
    hops: 0,
    visited: [],
    createdAt: Date.now(),
    expiresAt: Date.now() + 30_000
  };
  let resolveReceived: (packet: RoutedPacket) => void = () => {};
  const received = new Promise<RoutedPacket>((resolve) => {
    resolveReceived = resolve;
  });
  const errors: Error[] = [];

  const server = await listenLocal(
    () => {},
    (error) => errors.push(error),
    {
      identity: bob,
      authorizedPeerIds: [alice.publicIdentity.id],
      onRoutedPacket: (receivedPacket) => {
        resolveReceived(receivedPacket);
        return { accepted: true, packetId: receivedPacket.packetId };
      }
    }
  );
  try {
    await sendLocalRoutedPacket(
      server,
      packet,
      alice,
      bob.publicIdentity.id
    );
    assert.deepEqual(await received, packet);
    assert.deepEqual(errors, []);
  } finally {
    await server.close();
  }
});

test("uses a trusted relay over TCP and falls back to a direct route", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-multihop-"));
  const alice = createIdentity();
  const relay = createIdentity();
  const bob = createIdentity();
  const contacts = createContactStore(join(directory, "contacts.json"));
  contacts.add("alice", alice.publicIdentity);
  const inbox = createInbox(join(directory, "inbox.json"), bob, contacts);
  const aliceContacts = createContactStore(join(directory, "alice-contacts.json"));
  aliceContacts.add("relay", relay.publicIdentity, { relay: true });
  aliceContacts.add("bob", bob.publicIdentity);
  const relayContacts = createContactStore(join(directory, "relay-contacts.json"));
  relayContacts.add("bob", bob.publicIdentity);
  const errors: Error[] = [];
  let relayPacketCount = 0;
  let bobPacketCount = 0;
  let aliceRoutes: TrustedRouteManager | undefined;
  let relayRoutes: TrustedRouteManager | undefined;

  const bobRouter = createRouter(
    bob,
    createMessageQueue(join(directory, "bob-queue.json")),
    async () => {},
    (envelope, packetId) => {
      inbox.accept(packetId, envelope);
    }
  );
  const bobServer = await listenLocal(
    () => {},
    (error) => errors.push(error),
    {
      identity: bob,
      authorizedPeerIds: [relay.publicIdentity.id, alice.publicIdentity.id],
      onRoutedPacket: async (packet) => {
        bobPacketCount += 1;
        return bobRouter.accept(packet);
      }
    }
  );
  let relayServer: Awaited<ReturnType<typeof listenLocal>> | undefined;

  try {
    const relayRouter = createRouter(
      relay,
      createMessageQueue(join(directory, "relay-queue.json")),
      (route, packet) => tcpTransport.sendRoutedPacket(route.endpoint, packet, relay, route.id),
      () => {}
    );
    relayRoutes = createTrustedRouteManager(relayContacts, relayRouter, {
      pruneIntervalMs: 0
    });
    assert.equal(relayRoutes.accept(createPeerAdvertisement(
      bob,
      { host: bobServer.host, port: bobServer.port }
    )), true);
    relayServer = await listenLocal(
      () => {},
      (error) => errors.push(error),
      {
        identity: relay,
        authorizedPeerIds: [alice.publicIdentity.id],
        onRoutedPacket: async (packet) => {
          relayPacketCount += 1;
          return relayRouter.accept(packet);
        }
      }
    );

    const aliceQueue = createMessageQueue(join(directory, "alice-queue.json"));
    const aliceRouter = createRouter(
      alice,
      aliceQueue,
      (route, packet) => tcpTransport.sendRoutedPacket(route.endpoint, packet, alice, route.id),
      () => {}
    );
    aliceRoutes = createTrustedRouteManager(aliceContacts, aliceRouter, {
      pruneIntervalMs: 0
    });
    assert.equal(aliceRoutes.accept(createPeerAdvertisement(
      relay,
      { host: relayServer.host, port: relayServer.port }
    )), true);
    assert.equal(aliceRoutes.accept(createPeerAdvertisement(
      bob,
      { host: bobServer.host, port: bobServer.port }
    )), true);
    assert.equal(
      aliceRouter.listRoutes().find((route) => route.id === relay.publicIdentity.id)?.kind,
      "relay"
    );

    const plaintext = Buffer.from("two-hop durable delivery");
    const outcome = await aliceRouter.send(sealMessage(alice, bob.publicIdentity, plaintext));

    assert.equal(
      outcome.status,
      "delivered",
      JSON.stringify({ outcome, relayPacketCount, bobPacketCount, errors: errors.map((error) => error.message) })
    );
    if (outcome.status !== "delivered" || outcome.receipt === undefined) {
      assert.fail("Expected a signed receipt after recipient inbox persistence");
    }
    validateDeliveryReceipt(outcome.receipt, outcome.packetId);
    assert.equal(outcome.receipt.originId, alice.publicIdentity.id);
    assert.equal(outcome.receipt.recipientId, bob.publicIdentity.id);
    assert.equal(relayPacketCount, 1);
    assert.equal(bobPacketCount, 1);
    assert.deepEqual(inbox.read(outcome.packetId), plaintext);
    assert.equal(aliceQueue.list()[0]?.status, "delivered");
    assert.equal(createMessageQueue(join(directory, "relay-queue.json")).list()[0]?.status, "delivered");
    assert.equal(createMessageQueue(join(directory, "bob-queue.json")).list()[0]?.status, "delivered");

    await relayServer.close();
    relayServer = undefined;
    const fallbackPlaintext = Buffer.from("direct fallback");
    const fallback = await aliceRouter.send(
      sealMessage(alice, bob.publicIdentity, fallbackPlaintext)
    );
    assert.equal(fallback.status, "delivered");
    if (fallback.status !== "delivered" || fallback.receipt === undefined) {
      assert.fail("Expected delivery through the direct fallback route");
    }
    validateDeliveryReceipt(fallback.receipt, fallback.packetId);
    assert.deepEqual(inbox.read(fallback.packetId), fallbackPlaintext);
    assert.equal(relayPacketCount, 1);
    assert.equal(bobPacketCount, 2);
    assert.deepEqual(errors, []);
  } finally {
    aliceRoutes?.close();
    relayRoutes?.close();
    if (relayServer !== undefined) {
      await relayServer.close();
    }
    await bobServer.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects unauthorized peers and enforces per-peer packet rate limits", async () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const mallory = createIdentity();
  const errors: Error[] = [];
  let accepted = 0;
  const server = await listenLocal(
    () => {},
    (error) => errors.push(error),
    {
      identity: bob,
      authorizedPeerIds: [alice.publicIdentity.id],
      maxRoutedPacketsPerMinutePerPeer: 1,
      onRoutedPacket: (packet) => {
        accepted += 1;
        return { accepted: true, packetId: packet.packetId };
      }
    }
  );
  const alicePacket = (packetId: string): RoutedPacket => ({
    version: 1,
    packetId,
    originId: alice.publicIdentity.id,
    recipientId: bob.publicIdentity.id,
    envelope: sealMessage(alice, bob.publicIdentity, Buffer.from(packetId)),
    hops: 0,
    visited: [],
    createdAt: Date.now(),
    expiresAt: Date.now() + 30_000
  });
  const malloryEnvelope = sealMessage(mallory, bob.publicIdentity, Buffer.from("unauthorized"));
  const malloryPacket: RoutedPacket = {
    ...alicePacket("mallory-packet"),
    originId: mallory.publicIdentity.id,
    envelope: malloryEnvelope
  };

  try {
    await sendLocalRoutedPacket(server, alicePacket("allowed-packet"), alice, bob.publicIdentity.id);
    await assert.rejects(
      () => sendLocalRoutedPacket(server, alicePacket("rate-limited-packet"), alice, bob.publicIdentity.id)
    );
    await assert.rejects(
      () => sendLocalRoutedPacket(server, malloryPacket, mallory, bob.publicIdentity.id)
    );
    assert.equal(accepted, 1);
    assert.ok(errors.length >= 2);
  } finally {
    await server.close();
  }
});
