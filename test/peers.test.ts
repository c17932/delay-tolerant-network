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
  startNode,
  type DtnNode,
  type PeerOptions,
  type ReceivedMessage
} from "../src/index.js";

const passphrase = "peer test passphrase";

async function waitFor(condition: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) {
      throw new Error("Timed out waiting for condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

function setup(directories: string[], peers?: PeerOptions) {
  const directory = mkdtempSync(join(tmpdir(), "dtn-peers-"));
  directories.push(directory);
  saveIdentity(createIdentity(), join(directory, "identity.json"), passphrase);
  return (extra: PeerOptions = {}): Promise<DtnNode> => startNode({
    stateDirectory: directory,
    identityPassphrase: passphrase,
    advertiseHost: "127.0.0.1",
    onError: () => {},
    peers: { gossipIntervalMs: 100, ...peers, ...extra }
  });
}

test("nodes pointed at one node learn each other and exchange messages", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const hub = await setup(directories)();
    nodes.push(hub);
    const hubAddress = localAddressFromEndpoint(hub.address)!;
    const alice = await setup(directories)({ bootstrap: [hubAddress] });
    const carol = await setup(directories)({ bootstrap: [hubAddress] });
    nodes.push(alice, carol);

    const carolId = carol.identity.publicIdentity.id;
    await waitFor(() => alice.contacts.getById(carolId) !== undefined);
    assert.equal(alice.contacts.getById(carolId)?.learned, true);

    const received: ReceivedMessage[] = [];
    carol.onMessage((message) => {
      received.push(message);
    });
    await waitFor(() => alice.router.listRoutes().some((route) => route.id === carolId));
    const outcome = await alice.send(carolId, Buffer.from("hello without a pre-shared key"));
    assert.equal(outcome.status, "delivered");
    await waitFor(() => received.length === 1);
    assert.equal(received[0]?.plaintext.toString(), "hello without a pre-shared key");
    assert.equal(received[0]?.senderId, alice.identity.publicIdentity.id);
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
    for (const directory of directories) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("known-only trust rejects strangers and remembered peers can be forgotten", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const closed = await setup(directories)({ trust: "known" });
    nodes.push(closed);
    const stranger = await setup(directories)();
    nodes.push(stranger);
    await assert.rejects(stranger.connect(localAddressFromEndpoint(closed.address)!));
    assert.equal(closed.contacts.list().length, 0);

    const open = await setup(directories)({ forgetAfterMs: 200 });
    nodes.push(open);
    const visitor = await setup(directories)({ gossipIntervalMs: 0 });
    nodes.push(visitor);
    await visitor.connect(localAddressFromEndpoint(open.address)!);
    const visitorId = visitor.identity.publicIdentity.id;
    assert.equal(open.contacts.getById(visitorId)?.learned, true);
    await waitFor(() => open.contacts.getById(visitorId) === undefined);
    assert.equal(open.router.listRoutes().some((route) => route.id === visitorId), false);
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
    for (const directory of directories) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("bookmarked peers are never forgotten", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-peers-"));
  try {
    const contacts = createContactStore(join(directory, "contacts.json"));
    contacts.add("kept", createIdentity().publicIdentity);
    contacts.learn(createIdentity().publicIdentity, { now: 1 });
    const met = createIdentity().publicIdentity;
    contacts.learn(met, { now: 1 });
    assert.equal(contacts.keep(met.id, "friend")?.learned, undefined);
    assert.equal(contacts.forgetLearned(1000).length, 1);
    assert.deepEqual(contacts.list().map((contact) => contact.label).sort(), ["friend", "kept"]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("messages to an offline peer are stored and delivered when it returns", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const hub = await setup(directories)();
    nodes.push(hub);
    const hubAddress = localAddressFromEndpoint(hub.address)!;
    const alice = await setup(directories)({ bootstrap: [hubAddress] });
    nodes.push(alice);
    const startCarol = setup(directories);
    let carol = await startCarol({ bootstrap: [hubAddress] });
    const carolId = carol.identity.publicIdentity.id;
    const carolPort = localAddressFromEndpoint(carol.address)!.port;
    await waitFor(() => alice.router.listRoutes().some((route) => route.id === carolId));
    await carol.stop();

    const queued = await alice.send(carolId, Buffer.from("see you later"));
    assert.notEqual(queued.status, "delivered");

    const received: ReceivedMessage[] = [];
    carol = await startNodeAt(directories.at(-1)!, carolPort, hubAddress);
    nodes.push(carol);
    carol.onMessage((message) => {
      received.push(message);
    });
    await waitFor(() => received.length === 1, 15000);
    assert.equal(received[0]?.plaintext.toString(), "see you later");
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
    for (const directory of directories) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

function startNodeAt(
  stateDirectory: string,
  port: number,
  hub: { readonly host: string; readonly port: number }
): Promise<DtnNode> {
  return startNode({
    stateDirectory,
    identityPassphrase: passphrase,
    advertiseHost: "127.0.0.1",
    listen: { host: "127.0.0.1", port },
    onError: () => {},
    retryWorker: { intervalMs: 200 },
    peers: { gossipIntervalMs: 100, bootstrap: [hub] }
  });
}
