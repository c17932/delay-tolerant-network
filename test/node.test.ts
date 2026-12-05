import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  createContactStore,
  isLocalAddress,
  loadIdentity,
  localAddressFromEndpoint,
  saveIdentity,
  startNode,
  tcpTransport,
  type DtnTransport,
  type ReceivedMessage,
  validateDeliveryReceipt
} from "../src/index.js";

test("starts, delivers between, and cleanly stops persistent nodes", async () => {
  const aliceDirectory = mkdtempSync(join(tmpdir(), "dtn-node-alice-"));
  const bobDirectory = mkdtempSync(join(tmpdir(), "dtn-node-bob-"));
  const passphrase = "node test passphrase";
  const aliceIdentity = createIdentity();
  const bobIdentity = createIdentity();
  saveIdentity(aliceIdentity, join(aliceDirectory, "identity.json"), passphrase);
  saveIdentity(bobIdentity, join(bobDirectory, "identity.json"), passphrase);
  const aliceContacts = createContactStore(join(aliceDirectory, "contacts.json"));
  aliceContacts.add("bob", bobIdentity.publicIdentity);
  createContactStore(join(bobDirectory, "contacts.json")).add(
    "alice",
    aliceIdentity.publicIdentity
  );
  const errors: Error[] = [];
  let transportListenCalls = 0;
  let transportSendCalls = 0;
  let lastTransportName: string | undefined;
  const testTransport: DtnTransport = {
    async listen(onEnvelope, onError, options) {
      transportListenCalls += 1;
      const server = await tcpTransport.listen(onEnvelope, onError, options);
      return {
        endpoint: {
          transport: "test-loopback",
          address: { node: "alice" }
        },
        tcpAddress: server.tcpAddress,
        close: () => server.close()
      };
    },
    sendRoutedPacket(address, packet, sender, expectedPeerId) {
      transportSendCalls += 1;
      if ("transport" in address) {
        lastTransportName = address.transport;
        if (address.transport === "test-loopback" && isLocalAddress(address.address)) {
          return tcpTransport.sendRoutedPacket(
            { transport: "tcp", address: address.address },
            packet,
            sender,
            expectedPeerId
          );
        }
      }
      return tcpTransport.sendRoutedPacket(address, packet, sender, expectedPeerId);
    }
  };
  let aliceNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let bobNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    bobNode = await startNode({
      stateDirectory: bobDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1" },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });
    const liveMessages: ReceivedMessage[] = [];
    const unsubscribe = bobNode.onMessage((message) => {
      liveMessages.push(message);
    });
    const bobTcpAddress = localAddressFromEndpoint(bobNode.address);
    assert.ok(bobTcpAddress);
    aliceContacts.setEndpoint("bob", {
      transport: "test-loopback",
      address: bobTcpAddress
    });
    aliceNode = await startNode({
      stateDirectory: aliceDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1" },
      retryWorker: { intervalMs: 60_000 },
      transport: testTransport,
      onError: (error) => errors.push(error)
    });
    assert.equal(
      "transport" in aliceNode.address ? aliceNode.address.transport : undefined,
      "test-loopback"
    );

    const plaintext = Buffer.from("node lifecycle delivery");
    await assert.rejects(() => aliceNode!.send("missing", plaintext), /not bookmarked/);
    const outcome = await aliceNode.send("bob", plaintext);

    assert.equal(outcome.status, "delivered");
    if (outcome.status !== "delivered") {
      assert.fail("Expected delivery through the started node");
    }
    assert.deepEqual(bobNode.inbox.read(outcome.packetId), plaintext);
    assert.equal(transportListenCalls, 1);
    assert.ok(transportSendCalls > 0);
    assert.equal(lastTransportName, "test-loopback");
    assert.equal(liveMessages.length, 1);
    assert.equal(liveMessages[0]?.packetId, outcome.packetId);
    assert.equal(liveMessages[0]?.senderId, aliceIdentity.publicIdentity.id);
    assert.deepEqual(liveMessages[0]?.plaintext, plaintext);
    unsubscribe();
    const byId = await aliceNode.send(bobNode.identity.publicIdentity.id, plaintext);
    assert.equal(byId.status, "delivered");
    aliceNode.groups.create("all");
    aliceNode.groups.addMember("all", { kind: "contact", name: "bob" });
    aliceNode.groups.addMember("all", { kind: "contact", name: "ghost" });
    const groupResults = await aliceNode.sendToGroup("all", plaintext);
    assert.equal(groupResults.length, 2);
    assert.ok(groupResults.some((r) => r.contact === "bob" && "outcome" in r));
    assert.ok(groupResults.some((r) => r.contact === "ghost" && "error" in r));
    assert.equal(bobNode.queue.list()[0]?.status, "delivered");
    const savedMetrics = createContactStore(join(aliceDirectory, "contacts.json"))
      .get("bob")?.metrics;
    const savedSuccessRate = savedMetrics?.successRate;
    assert.ok(typeof savedSuccessRate === "number" && savedSuccessRate > 0.8);

    await Promise.all([aliceNode.stop(), aliceNode.stop(), bobNode.stop()]);
    bobNode = await startNode({
      stateDirectory: bobDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1" },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });
    const reloadedAliceContacts = createContactStore(join(aliceDirectory, "contacts.json"));
    reloadedAliceContacts.setEndpoint("bob", bobNode.address);
    aliceNode = await startNode({
      stateDirectory: aliceDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1" },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });
    assert.equal(bobNode.identity.publicIdentity.id, loadIdentity(
      join(bobDirectory, "identity.json"),
      passphrase
    ).publicIdentity.id);
    assert.deepEqual(bobNode.inbox.read(outcome.packetId), plaintext);
    const replayedMessages: ReceivedMessage[] = [];
    const unsubscribeReplay = bobNode.onMessage(
      (message) => {
        replayedMessages.push(message);
      },
      { replay: true }
    );
    await new Promise<void>((resolvePromise) => setImmediate(resolvePromise));
    assert.equal(replayedMessages.length, 3);
    assert.ok(replayedMessages.some((message) => message.packetId === outcome.packetId));
    assert.deepEqual(replayedMessages[0]?.plaintext, plaintext);
    unsubscribeReplay();
    assert.equal(bobNode.queue.list()[0]?.status, "delivered");
    assert.equal(
      aliceNode.router.listRoutes().find((route) => route.id === bobIdentity.publicIdentity.id)?.metrics?.successRate,
      savedSuccessRate
    );
    assert.deepEqual(errors, []);
  } finally {
    if (aliceNode !== undefined) {
      await aliceNode.stop();
    }
    if (bobNode !== undefined) {
      await bobNode.stop();
    }
    rmSync(aliceDirectory, { recursive: true, force: true });
    rmSync(bobDirectory, { recursive: true, force: true });
  }
});

test("locks a state directory until the node stops", async () => {
  const stateDirectory = mkdtempSync(join(tmpdir(), "dtn-node-lock-"));
  const passphrase = "node lock test passphrase";
  saveIdentity(createIdentity(), join(stateDirectory, "identity.json"), passphrase);
  const options = {
    stateDirectory,
    identityPassphrase: passphrase,
    listen: { host: "127.0.0.1" },
    retryWorker: { intervalMs: 60_000 }
  };
  let node: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    node = await startNode(options);
    await assert.rejects(
      () => startNode(options),
      new RegExp(`already in use by PID ${process.pid}`)
    );

    await node.stop();
    node = undefined;
    node = await startNode(options);
  } finally {
    await node?.stop();
    rmSync(stateDirectory, { recursive: true, force: true });
  }
});

test("retries real TCP relay custody after recipient and relay restarts", async () => {
  const aliceDirectory = mkdtempSync(join(tmpdir(), "dtn-outage-alice-"));
  const relayDirectory = mkdtempSync(join(tmpdir(), "dtn-outage-relay-"));
  const bobDirectory = mkdtempSync(join(tmpdir(), "dtn-outage-bob-"));
  const passphrase = "outage test passphrase";
  const aliceIdentity = createIdentity();
  const relayIdentity = createIdentity();
  const bobIdentity = createIdentity();
  saveIdentity(aliceIdentity, join(aliceDirectory, "identity.json"), passphrase);
  saveIdentity(relayIdentity, join(relayDirectory, "identity.json"), passphrase);
  saveIdentity(bobIdentity, join(bobDirectory, "identity.json"), passphrase);
  const aliceContacts = createContactStore(join(aliceDirectory, "contacts.json"));
  aliceContacts.add("bob", bobIdentity.publicIdentity);
  aliceContacts.add(
    "relay",
    relayIdentity.publicIdentity,
    { relay: true }
  );
  const relayContacts = createContactStore(join(relayDirectory, "contacts.json"));
  relayContacts.add("alice", aliceIdentity.publicIdentity);
  relayContacts.add("bob", bobIdentity.publicIdentity);
  const bobContacts = createContactStore(join(bobDirectory, "contacts.json"));
  bobContacts.add("alice", aliceIdentity.publicIdentity);
  bobContacts.add("relay", relayIdentity.publicIdentity);

  const errors: Error[] = [];
  const start = (stateDirectory: string, port = 0) => startNode({
    stateDirectory,
    identityPassphrase: passphrase,
    listen: { host: "127.0.0.1", port },
    retryWorker: { intervalMs: 60_000 },
    onError: (error) => errors.push(error)
  });
  let aliceNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let relayNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let bobNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    bobNode = await start(bobDirectory);
    const bobAddress = localAddressFromEndpoint(bobNode.address);
    assert.ok(bobAddress);
    await bobNode.stop();
    bobNode = undefined;
    relayContacts.setEndpoint("bob", bobAddress);

    relayNode = await start(relayDirectory);
    const relayAddress = localAddressFromEndpoint(relayNode.address);
    assert.ok(relayAddress);
    aliceContacts.setEndpoint("relay", relayAddress);
    aliceNode = await start(aliceDirectory);
    assert.equal(
      aliceNode.router.listRoutes().find((route) => route.id === relayIdentity.publicIdentity.id)?.kind,
      "relay"
    );

    const plaintext = Buffer.from("held safely while Bob is offline");
    const outcome = await aliceNode.send("bob", plaintext);
    assert.equal(outcome.status, "forwarded");
    assert.equal(relayNode.queue.list()[0]?.status, "failed");
    assert.equal(aliceNode.queue.list()[0]?.status, "awaiting-receipt");
    const packetId = aliceNode.queue.list()[0]?.routing?.packetId;
    assert.ok(packetId);

    await relayNode.stop();
    relayNode = undefined;
    relayNode = await start(relayDirectory, relayAddress.port);
    assert.equal(relayNode.queue.list()[0]?.status, "failed");

    bobNode = await start(bobDirectory, bobAddress.port);
    assert.equal(
      relayNode.router.listRoutes().find((route) => route.id === bobIdentity.publicIdentity.id)?.endpoint.port,
      bobAddress.port
    );

    const retryAt = Date.now() + 31_000;
    const relayRetry = await relayNode.router.retryQueued({ now: retryAt });
    assert.equal(relayRetry[0]?.status, "delivered");
    assert.deepEqual(bobNode.inbox.read(packetId), plaintext);
    assert.equal(bobNode.queue.list()[0]?.status, "delivered");

    const originRetry = await aliceNode.router.retryQueued({ now: retryAt });
    assert.equal(originRetry[0]?.status, "delivered");
    const receipt = aliceNode.queue.list()[0]?.routing?.receipt;
    assert.ok(receipt);
    validateDeliveryReceipt(receipt, packetId);
    assert.equal(receipt.recipientId, bobIdentity.publicIdentity.id);
    assert.equal(relayNode.queue.list()[0]?.status, "delivered");
    assert.deepEqual(bobNode.inbox.list().map((entry) => entry.packetId), [packetId]);
    assert.deepEqual(errors, []);
  } finally {
    await aliceNode?.stop();
    await relayNode?.stop();
    await bobNode?.stop();
    rmSync(aliceDirectory, { recursive: true, force: true });
    rmSync(relayDirectory, { recursive: true, force: true });
    rmSync(bobDirectory, { recursive: true, force: true });
  }
});
