import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  exportIdentityKeys,
  localAddressFromEndpoint,
  restoreIdentity,
  saveIdentity,
  startNode,
  type DtnNode,
  type Identity,
  type NodeVaultOptions
} from "../src/index.js";

const passphrase = "vault test passphrase";

function device(
  directories: string[],
  identity: Identity,
  vault?: NodeVaultOptions
): () => Promise<DtnNode> {
  const directory = mkdtempSync(join(tmpdir(), "dtn-vault-"));
  directories.push(directory);
  saveIdentity(identity, join(directory, "identity.json"), passphrase);
  return () => startNode({
    stateDirectory: directory,
    identityPassphrase: passphrase,
    advertiseHost: "127.0.0.1",
    onError: () => {},
    peers: { gossipIntervalMs: 0 },
    ...(vault === undefined ? {} : { vault })
  });
}

const addressOf = (node: DtnNode) => localAddressFromEndpoint(node.address)!;

async function cleanup(nodes: DtnNode[], directories: string[]): Promise<void> {
  await Promise.all(nodes.map((node) => node.stop()));
  for (const directory of directories) {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("contacts, sent traffic and deletions follow the identity across devices", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const shared = createIdentity();
    const carol = await device(directories, createIdentity())();
    const phone = await device(directories, shared)();
    const laptop = await device(directories, restoreIdentity(exportIdentityKeys(shared)))();
    nodes.push(carol, phone, laptop);
    await laptop.connect(addressOf(phone));

    phone.contacts.add("carol", carol.identity.publicIdentity, { endpoint: carol.address });
    await laptop.sync();
    assert.equal(laptop.contacts.get("carol")?.publicIdentity.id, carol.identity.publicIdentity.id);
    assert.deepEqual(laptop.inbox.list(), []);

    await phone.send("carol", Buffer.from("hello carol"), { service: "chat" });
    await laptop.sync();
    const [sent] = laptop.history();
    assert.equal(sent?.direction, "out");
    assert.equal(sent?.service, "chat");
    assert.equal(sent?.body.toString(), "hello carol");

    assert.ok(laptop.delete(sent!.packetId));
    await phone.sync();
    assert.deepEqual(phone.history(), []);

    await assert.rejects(phone.send("carol", Buffer.from("x"), { service: "dtn.sent" }), /reserved/);
    phone.contacts.remove("carol");
    await laptop.sync();
    assert.equal(laptop.contacts.get("carol"), undefined);
  } finally {
    await cleanup(nodes, directories);
  }
});

test("data is kept on other nodes, fetched back with only the keys, and deleted everywhere", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const owner = createIdentity();
    const home = await device(directories, owner, { replicas: 2 })();
    const holderA = await device(directories, createIdentity())();
    const holderB = await device(directories, createIdentity())();
    const friend = await device(directories, createIdentity())();
    nodes.push(home, holderA, holderB, friend);

    await home.connect(addressOf(holderA));
    await home.connect(addressOf(holderB));
    await friend.connect(addressOf(home));
    await friend.send(owner.publicIdentity.id, Buffer.from("keep me"));
    await home.replicate();

    const report = home.economy();
    assert.equal(report.blobs, 1);
    assert.equal(report.fullyReplicated, 1);
    assert.ok(report.storedOutBytes > 0);
    assert.ok(report.peers.every((peer) => peer.heldByThem > 0));
    assert.ok(holderA.economy().peers.some((peer) => peer.heldForThem > 0));

    // The home node vanishes; a brand-new device only has the keys.
    await home.stop();
    nodes.splice(nodes.indexOf(home), 1);
    const fresh = await device(directories, restoreIdentity(exportIdentityKeys(owner)))();
    nodes.push(fresh);
    await fresh.connect(addressOf(holderB));
    const [message] = fresh.history();
    assert.equal(message?.direction, "in");
    assert.equal(message?.body.toString(), "keep me");

    // Deleting from one device releases the copies held out on the network.
    assert.ok(fresh.delete(message!.packetId));
    await fresh.replicate();
    const later = await device(directories, restoreIdentity(exportIdentityKeys(owner)))();
    nodes.push(later);
    await later.connect(addressOf(holderB));
    assert.deepEqual(later.history(), []);
  } finally {
    await cleanup(nodes, directories);
  }
});

test("a peer only stores for others within its credit line", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const owner = createIdentity();
    const stingy = await device(directories, createIdentity(), { creditLineByteSeconds: 0 })();
    const home = await device(directories, owner, { replicas: 2 })();
    const friend = await device(directories, createIdentity())();
    nodes.push(stingy, home, friend);
    await home.connect(addressOf(stingy));
    await friend.connect(addressOf(home));
    await friend.send(owner.publicIdentity.id, Buffer.from("too big for a free ride"));
    await home.replicate();
    // The free-riding peer is refused, so only one of two wanted copies exists.
    assert.equal(home.economy().fullyReplicated, 0);
    assert.equal(stingy.economy().heldBytes, 0);
  } finally {
    await cleanup(nodes, directories);
  }
});

test("bit-moments are earned by storing, and credit notes hand them to someone else", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const owner = createIdentity();
    const home = await device(directories, owner, { replicas: 1 })();
    const dedicated = await device(directories, createIdentity())();
    const client = await device(directories, createIdentity())();
    const friend = await device(directories, createIdentity())();
    nodes.push(home, dedicated, client, friend);
    await home.connect(addressOf(dedicated));
    await friend.connect(addressOf(home));
    await friend.send(owner.publicIdentity.id, Buffer.from("store this"));
    await home.replicate();
    await new Promise((resolve) => setTimeout(resolve, 150));

    const dedicatedId = dedicated.identity.publicIdentity.id;
    const creditOf = (node: DtnNode, id: string): number =>
      node.economy().peers.find((peer) => peer.peerId === id)?.balanceByteSeconds ?? 0;
    // The dedicated node stored for home, so home owes it bit-moments.
    assert.ok(creditOf(home, dedicatedId) > 1);

    const note = dedicated.issueCredit({
      to: client.identity.publicIdentity.id,
      at: home.identity.publicIdentity.id,
      byteSeconds: 1
    });
    await client.connect(addressOf(home));
    assert.equal(await client.redeemCredit(note), true);
    assert.equal(creditOf(home, client.identity.publicIdentity.id), 1);
    assert.equal(await client.redeemCredit(note), false);

    const forged = { ...note, amount: 1e12 };
    assert.equal(await client.redeemCredit(forged), false);
  } finally {
    await cleanup(nodes, directories);
  }
});

test("a holder evicts a peer that runs far past its credit line, and the owner finds out", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const owner = createIdentity();
    const home = await device(directories, owner, { replicas: 1 })();
    const holder = await device(
      directories,
      createIdentity(),
      { creditLineByteSeconds: 1, minimumHoldSeconds: 0 }
    )();
    const friend = await device(directories, createIdentity(), { creditLineByteSeconds: 0 })();
    nodes.push(home, holder, friend);
    await home.connect(addressOf(holder));
    await friend.connect(addressOf(home));
    await friend.send(owner.publicIdentity.id, Buffer.from("will be evicted"));
    await home.replicate();
    assert.equal(home.economy().fullyReplicated, 1);

    await new Promise((resolve) => setTimeout(resolve, 150));
    await home.connect(addressOf(holder));
    assert.equal(holder.economy().heldBytes, 0);
    assert.equal(home.economy().fullyReplicated, 0);
  } finally {
    await cleanup(nodes, directories);
  }
});
