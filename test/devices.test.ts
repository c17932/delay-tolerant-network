import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  decodeServiceMessage,
  encodeServiceMessage,
  exportIdentityKeys,
  localAddressFromEndpoint,
  restoreIdentity,
  saveIdentity,
  sealMessage,
  openMessage,
  startNode,
  type DtnNode,
  type Identity,
  type ReceivedMessage
} from "../src/index.js";

const passphrase = "device test passphrase";

async function waitFor(condition: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) {
      throw new Error("Timed out waiting for condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

function device(directories: string[], identity: Identity): () => Promise<DtnNode> {
  const directory = mkdtempSync(join(tmpdir(), "dtn-device-"));
  directories.push(directory);
  saveIdentity(identity, join(directory, "identity.json"), passphrase);
  return () => startNode({
    stateDirectory: directory,
    identityPassphrase: passphrase,
    advertiseHost: "127.0.0.1",
    onError: () => {},
    peers: { gossipIntervalMs: 0 }
  });
}

test("an identity is rebuilt on another device from its two private keys", () => {
  const original = createIdentity();
  const restored = restoreIdentity(exportIdentityKeys(original));
  assert.deepEqual(restored.publicIdentity, original.publicIdentity);

  const sender = createIdentity();
  const sealed = sealMessage(sender, original.publicIdentity, Buffer.from("same person"));
  assert.equal(openMessage(restored, sender.publicIdentity, sealed).toString(), "same person");

  const keys = exportIdentityKeys(original);
  assert.throws(() => restoreIdentity({
    signingPrivateKey: keys.encryptionPrivateKey,
    encryptionPrivateKey: keys.signingPrivateKey
  }));
});

test("service framing round-trips and leaves plain messages alone", () => {
  const framed = encodeServiceMessage(Buffer.from("body"), "mail");
  assert.deepEqual(decodeServiceMessage(framed), { service: "mail", body: Buffer.from("body") });

  const plain = encodeServiceMessage(Buffer.from("just text"));
  assert.equal(plain.toString(), "just text");
  assert.deepEqual(decodeServiceMessage(plain), { body: Buffer.from("just text") });

  const lookalike = encodeServiceMessage(framed);
  assert.deepEqual(decodeServiceMessage(lookalike), { body: framed });
  assert.throws(() => encodeServiceMessage(Buffer.from("x"), "bad name!"));
});

test("messages are routed to services and forwarded to local ports", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  const received: Buffer[] = [];
  const listener = createServer((socket) => {
    const chunks: Buffer[] = [];
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("end", () => received.push(Buffer.concat(chunks)));
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  try {
    const alice = await device(directories, createIdentity())();
    const bob = await device(directories, createIdentity())();
    nodes.push(alice, bob);
    await alice.connect(localAddressFromEndpoint(bob.address)!);

    const chat: ReceivedMessage[] = [];
    const everything: ReceivedMessage[] = [];
    bob.onMessage((message) => { chat.push(message); }, { service: "chat" });
    bob.onMessage((message) => { everything.push(message); });
    const port = (listener.address() as { port: number }).port;
    bob.forward("mail", { port });

    await alice.send(bob.identity.publicIdentity.id, Buffer.from("hi"), { service: "chat" });
    await alice.send(bob.identity.publicIdentity.id, Buffer.from("dear bob"), { service: "mail" });
    await alice.send(bob.identity.publicIdentity.id, Buffer.from("plain"));

    await waitFor(() => everything.length === 3 && received.length === 1);
    assert.deepEqual(chat.map((message) => message.plaintext.toString()), ["hi"]);
    assert.equal(received[0]?.toString(), "dear bob");
    assert.deepEqual(
      everything.map((message) => [message.service, message.plaintext.toString()]),
      [["chat", "hi"], ["mail", "dear bob"], [undefined, "plain"]]
    );
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
    listener.close();
    for (const directory of directories) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("devices sharing an identity sync their inboxes without resurrecting deletions", async () => {
  const directories: string[] = [];
  const nodes: DtnNode[] = [];
  try {
    const shared = createIdentity();
    const alice = await device(directories, createIdentity())();
    const phone = await device(directories, shared)();
    nodes.push(alice, phone);
    const bobId = shared.publicIdentity.id;
    await alice.connect(localAddressFromEndpoint(phone.address)!);
    await alice.send(bobId, Buffer.from("first"));
    assert.equal(phone.inbox.list().length, 1);

    const laptop = await device(directories, restoreIdentity(exportIdentityKeys(shared)))();
    nodes.push(laptop);
    const arrived: ReceivedMessage[] = [];
    laptop.onMessage((message) => { arrived.push(message); });

    const peer = await laptop.connect(localAddressFromEndpoint(phone.address)!);
    assert.equal(peer.id, bobId);
    assert.equal(laptop.contacts.list().some((contact) => contact.publicIdentity.id === bobId), false);
    assert.equal(laptop.inbox.list().length, 1);
    await waitFor(() => arrived.length === 1);
    assert.equal(arrived[0]?.plaintext.toString(), "first");
    await waitFor(() => phone.siblings.list().length === 1);

    await alice.send(bobId, Buffer.from("second"));
    assert.equal(await laptop.sync(), 1);
    assert.equal(await laptop.sync(), 0);
    assert.equal(laptop.inbox.list().length, 2);

    const [first] = laptop.inbox.list();
    assert.ok(first !== undefined && laptop.inbox.remove(first.packetId));
    assert.equal(await laptop.sync(), 0);
    assert.equal(laptop.inbox.list().length, 1);
    // The deletion itself travels as a ledger entry and is applied on the phone too.
    assert.equal(await phone.sync(), 1);
    assert.equal(phone.inbox.list().length, 1);
  } finally {
    await Promise.all(nodes.map((node) => node.stop()));
    for (const directory of directories) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});
