import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  isLocalAddress,
  isUdpTcpEndpoint,
  localAddressFromEndpoint,
  saveIdentity,
  startNode,
  udpTcpFallbackTransport,
  udpTransport,
  type DtnTransport,
  type RoutedPacket,
  type UdpTcpEndpoint
} from "../src/index.js";

test("delivers authenticated messages over UDP and bounds datagram size", async () => {
  const aliceDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-alice-"));
  const bobDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-bob-"));
  const passphrase = "udp transport test passphrase";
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
  let transmittedPacket: RoutedPacket | undefined;
  const capturingUdpTransport: DtnTransport = {
    listen: (...args) => udpTransport.listen(...args),
    sendRoutedPacket(endpoint, packet, sender, expectedPeerId) {
      transmittedPacket = packet;
      return udpTransport.sendRoutedPacket(endpoint, packet, sender, expectedPeerId);
    }
  };
  let aliceNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let bobNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    bobNode = await startNode({
      stateDirectory: bobDirectory,
      identityPassphrase: passphrase,
      transport: udpTransport,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });

    aliceContacts.setEndpoint("bob", bobNode.address);
    aliceNode = await startNode({
      stateDirectory: aliceDirectory,
      identityPassphrase: passphrase,
      transport: capturingUdpTransport,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });

    const outcome = await aliceNode.send("bob", Buffer.from("UDP live delivery"));
    assert.equal(outcome.status, "delivered");
    if (outcome.status !== "delivered") {
      assert.fail("Expected authenticated UDP delivery");
    }
    assert.deepEqual(bobNode.inbox.read(outcome.packetId), Buffer.from("UDP live delivery"));
    const queued = aliceNode.queue.list().find(
      (message) => message.routing?.packetId === outcome.packetId
    );
    assert.ok(queued?.routing);
    assert.ok(transmittedPacket);
    const duplicateAcknowledgement = await udpTransport.sendRoutedPacket(
      bobNode.address,
      transmittedPacket,
      aliceIdentity,
      bobIdentity.publicIdentity.id
    );
    assert.equal(duplicateAcknowledgement.receipt?.packetId, outcome.packetId);

    const oversized = await aliceNode.send("bob", Buffer.alloc(48 * 1024, 1));
    assert.equal(oversized.status, "queued");
    if (oversized.status === "queued") {
      assert.match(oversized.reason, /UDP request exceeds/);
    }
    assert.equal(bobNode.inbox.list().length, 1);
    assert.deepEqual(errors, []);
  } finally {
    await aliceNode?.stop();
    await bobNode?.stop();
    rmSync(aliceDirectory, { recursive: true, force: true });
    rmSync(bobDirectory, { recursive: true, force: true });
  }
});

test("releases a UDP listener after a bind failure", async () => {
  const firstDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-bind-first-"));
  const secondDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-bind-second-"));
  const passphrase = "udp bind test passphrase";
  saveIdentity(createIdentity(), join(firstDirectory, "identity.json"), passphrase);
  saveIdentity(createIdentity(), join(secondDirectory, "identity.json"), passphrase);
  let firstNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let secondNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    firstNode = await startNode({
      stateDirectory: firstDirectory,
      identityPassphrase: passphrase,
      transport: udpTransport,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: () => {}
    });
    const endpoint = firstNode.address;
    assert.ok("transport" in endpoint);
    assert.ok(isLocalAddress(endpoint.address));
    const secondOptions = {
      stateDirectory: secondDirectory,
      identityPassphrase: passphrase,
      transport: udpTransport,
      listen: { host: "127.0.0.1", port: endpoint.address.port },
      retryWorker: { intervalMs: 60_000 },
      onError: () => {}
    };

    await assert.rejects(startNode(secondOptions));
    await firstNode.stop();
    firstNode = undefined;
    secondNode = await startNode(secondOptions);
  } finally {
    await secondNode?.stop();
    await firstNode?.stop();
    rmSync(firstDirectory, { recursive: true, force: true });
    rmSync(secondDirectory, { recursive: true, force: true });
  }
});

test("cleans up UDP when the combined adapter cannot bind TCP", async () => {
  const firstDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-tcp-bind-first-"));
  const secondDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-tcp-bind-second-"));
  const passphrase = "udp tcp bind test passphrase";
  saveIdentity(createIdentity(), join(firstDirectory, "identity.json"), passphrase);
  saveIdentity(createIdentity(), join(secondDirectory, "identity.json"), passphrase);
  let firstNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let secondNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    firstNode = await startNode({
      stateDirectory: firstDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: () => {}
    });
    const tcpAddress = localAddressFromEndpoint(firstNode.address);
    assert.ok(tcpAddress);
    const secondOptions = {
      stateDirectory: secondDirectory,
      identityPassphrase: passphrase,
      transport: udpTcpFallbackTransport,
      listen: { host: "127.0.0.1", port: tcpAddress.port },
      retryWorker: { intervalMs: 60_000 },
      onError: () => {}
    };

    await assert.rejects(startNode(secondOptions));
    await firstNode.stop();
    firstNode = undefined;
    secondNode = await startNode(secondOptions);
  } finally {
    await secondNode?.stop();
    await firstNode?.stop();
    rmSync(firstDirectory, { recursive: true, force: true });
    rmSync(secondDirectory, { recursive: true, force: true });
  }
});

test("builds composite discovery endpoints with the advertised host", async () => {
  const server = await udpTcpFallbackTransport.listen(
    () => {},
    () => {},
    {
      identity: createIdentity(),
      isPeerAuthorized: () => true,
      host: "0.0.0.0",
      port: 0
    }
  );
  const createDiscoveryEndpoint = server.discoveryEndpoint;

  try {
    assert.ok(createDiscoveryEndpoint);
    const endpoint = createDiscoveryEndpoint("192.0.2.10");
    assert.ok(isUdpTcpEndpoint(endpoint));
    assert.equal(endpoint.address.udp.address.host, "192.0.2.10");
    assert.equal(endpoint.address.tcp.address.host, "192.0.2.10");
  } finally {
    await server.close();
  }
});

test("falls back to TCP when UDP is unreachable or the datagram is oversized", async () => {
  const aliceDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-tcp-alice-"));
  const bobDirectory = mkdtempSync(join(tmpdir(), "dtn-udp-tcp-bob-"));
  const passphrase = "udp tcp fallback test passphrase";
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
  let aliceNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let bobNode: Awaited<ReturnType<typeof startNode>> | undefined;

  try {
    bobNode = await startNode({
      stateDirectory: bobDirectory,
      identityPassphrase: passphrase,
      transport: udpTcpFallbackTransport,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });
    const bobEndpoint = bobNode.address;
    assert.ok(isUdpTcpEndpoint(bobEndpoint));
    aliceContacts.setEndpoint("bob", bobEndpoint);
    aliceNode = await startNode({
      stateDirectory: aliceDirectory,
      identityPassphrase: passphrase,
      transport: udpTcpFallbackTransport,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 60_000 },
      onError: (error) => errors.push(error)
    });

    const udpOutcome = await aliceNode.send("bob", Buffer.from("UDP preferred"));
    assert.equal(udpOutcome.status, "delivered");
    if (udpOutcome.status !== "delivered") {
      assert.fail("Expected delivery over UDP");
    }

    aliceNode.router.addRoute({
      id: bobIdentity.publicIdentity.id,
      kind: "direct",
      endpoint: bobEndpoint.address.tcp
    });
    const tcpRouteOutcome = await aliceNode.send("bob", Buffer.from("TCP route"));
    assert.equal(tcpRouteOutcome.status, "delivered");

    const unavailableUdpEndpoint: UdpTcpEndpoint = {
      ...bobEndpoint,
      address: {
        ...bobEndpoint.address,
        udp: {
          ...bobEndpoint.address.udp,
          address: { host: "127.0.0.1", port: 1 }
        }
      }
    };
    aliceNode.router.addRoute({
      id: bobIdentity.publicIdentity.id,
      kind: "direct",
      endpoint: unavailableUdpEndpoint
    });
    const tcpFallbackOutcome = await aliceNode.send(
      "bob",
      Buffer.from("TCP fallback after UDP timeout")
    );
    assert.equal(tcpFallbackOutcome.status, "delivered");

    const oversizedOutcome = await aliceNode.send(
      "bob",
      Buffer.alloc(48 * 1024, 1)
    );
    assert.equal(oversizedOutcome.status, "delivered");
    assert.equal(bobNode.inbox.list().length, 4);
    assert.deepEqual(errors, []);
  } finally {
    await aliceNode?.stop();
    await bobNode?.stop();
    rmSync(aliceDirectory, { recursive: true, force: true });
    rmSync(bobDirectory, { recursive: true, force: true });
  }
});
