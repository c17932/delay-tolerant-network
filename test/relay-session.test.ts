import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  localAddressFromEndpoint,
  saveIdentity,
  startNode
} from "../src/index.js";

async function waitFor(
  predicate: () => boolean,
  timeoutMs = 5000
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error("Timed out waiting for relay session state");
    }
    await new Promise<void>((resolvePromise) => setTimeout(resolvePromise, 10));
  }
}

test("buffers for offline peers and reconnects persistent relay sessions", async () => {
  const relayDirectory = mkdtempSync(join(tmpdir(), "dtn-session-relay-"));
  const aliceDirectory = mkdtempSync(join(tmpdir(), "dtn-session-alice-"));
  const bobDirectory = mkdtempSync(join(tmpdir(), "dtn-session-bob-"));
  const passphrase = "persistent relay session test passphrase";
  const relayIdentity = createIdentity();
  const aliceIdentity = createIdentity();
  const bobIdentity = createIdentity();
  saveIdentity(relayIdentity, join(relayDirectory, "identity.json"), passphrase);
  saveIdentity(aliceIdentity, join(aliceDirectory, "identity.json"), passphrase);
  saveIdentity(bobIdentity, join(bobDirectory, "identity.json"), passphrase);

  createContactStore(join(relayDirectory, "contacts.json")).add(
    "alice",
    aliceIdentity.publicIdentity
  );
  createContactStore(join(relayDirectory, "contacts.json")).add(
    "bob",
    bobIdentity.publicIdentity
  );
  const aliceContacts = createContactStore(join(aliceDirectory, "contacts.json"));
  aliceContacts.add("bob", bobIdentity.publicIdentity);
  const bobContacts = createContactStore(join(bobDirectory, "contacts.json"));
  bobContacts.add("relay", relayIdentity.publicIdentity);
  bobContacts.add("alice", aliceIdentity.publicIdentity);
  const bobSessionStatuses: string[] = [];

  const startRelay = (tcpPort: number, sessionPort: number) => startNode({
    stateDirectory: relayDirectory,
    identityPassphrase: passphrase,
    listen: { host: "127.0.0.1", port: tcpPort },
    relaySessions: {
      server: { host: "127.0.0.1", port: sessionPort }
    },
    retryWorker: { intervalMs: 100 },
    onError: () => {}
  });
  const startBob = (relayAddress: { readonly host: string; readonly port: number }) =>
    startNode({
      stateDirectory: bobDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1", port: 0 },
      relaySessions: {
        client: {
          relayAddress,
          relayIdentityId: relayIdentity.publicIdentity.id,
          reconnectIntervalMs: 100
        }
      },
      retryWorker: { intervalMs: 100 },
      onRelaySessionStatus: (status) => bobSessionStatuses.push(status),
      onError: () => {}
    });

  let relayNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let aliceNode: Awaited<ReturnType<typeof startNode>> | undefined;
  let bobNode: Awaited<ReturnType<typeof startNode>> | undefined;
  try {
    relayNode = await startRelay(0, 0);
    const relayTcpAddress = localAddressFromEndpoint(relayNode.address);
    assert.ok(relayTcpAddress);
    const relaySessionAddress = relayNode.relaySessionAddress;
    assert.ok(relaySessionAddress);
    aliceContacts.add("relay", relayIdentity.publicIdentity, {
      relay: true,
      endpoint: relayNode.address
    });
    aliceNode = await startNode({
      stateDirectory: aliceDirectory,
      identityPassphrase: passphrase,
      listen: { host: "127.0.0.1", port: 0 },
      retryWorker: { intervalMs: 100 },
      onError: () => {}
    });

    bobNode = await startBob(relaySessionAddress);
    await waitFor(() => relayNode?.router.listRoutes().some(
      (route) => route.id === bobIdentity.publicIdentity.id
    ) === true);
    await waitFor(() => bobNode?.relaySessionConnected === true);
    assert.ok(bobSessionStatuses.includes("connected"));

    await relayNode.stop();
    relayNode = undefined;
    await waitFor(() => bobSessionStatuses.includes("reconnecting"));
    relayNode = await startRelay(relayTcpAddress.port, relaySessionAddress.port);
    await waitFor(() => relayNode?.router.listRoutes().some(
      (route) => route.id === bobIdentity.publicIdentity.id
    ) === true);

    await bobNode.stop();
    bobNode = undefined;
    const plaintext = Buffer.from("stored until the peer reconnects");
    const outcome = await aliceNode.send("bob", plaintext);
    assert.equal(outcome.status, "forwarded");
    if (outcome.status !== "forwarded") {
      assert.fail("Expected relay custody while the recipient is offline");
    }
    assert.equal(relayNode.queue.list()[0]?.status, "failed");
    assert.equal(aliceNode.queue.list()[0]?.status, "awaiting-receipt");

    bobNode = await startBob(relaySessionAddress);
    await waitFor(() => bobNode?.relaySessionConnected === true);
    await waitFor(() =>
      bobNode?.inbox.read(outcome.packetId) !== undefined &&
      relayNode?.queue.list()[0]?.status === "delivered"
    );
    assert.deepEqual(bobNode.inbox.read(outcome.packetId), plaintext);
    const receiptResult = await aliceNode.router.retryQueued({ force: true });
    assert.equal(receiptResult[0]?.status, "delivered");

    const afterRestart = await aliceNode.send("bob", Buffer.from("live session"));
    assert.equal(afterRestart.status, "delivered");
    assert.equal(bobNode.inbox.list().length, 2);
  } finally {
    await bobNode?.stop();
    await aliceNode?.stop();
    await relayNode?.stop();
    rmSync(relayDirectory, { recursive: true, force: true });
    rmSync(aliceDirectory, { recursive: true, force: true });
    rmSync(bobDirectory, { recursive: true, force: true });
  }
});
