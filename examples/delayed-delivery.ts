// Run: npm run example
// Alice sends to Bob while Bob is offline; the message is held in Alice's
// durable outbox and delivered once Bob comes online.
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createContactStore, createIdentity, saveIdentity, startNode } from "../src/index.js";

const passphrase = "example passphrase";
const root = mkdtempSync(join(tmpdir(), "dtn-example-"));

function setup(name: string) {
  const dir = join(root, name);
  mkdirSync(dir);
  const identity = createIdentity();
  saveIdentity(identity, join(dir, "identity.json"), passphrase);
  return { dir, identity };
}

const alice = setup("alice");
const bob = setup("bob");
createContactStore(join(alice.dir, "contacts.json")).add("bob", bob.identity.publicIdentity);
createContactStore(join(bob.dir, "contacts.json")).add("alice", alice.identity.publicIdentity);

const aliceNode = await startNode({
  stateDirectory: alice.dir,
  identityPassphrase: passphrase,
  listen: { host: "127.0.0.1" },
  retryWorker: { intervalMs: 200 }
});

// Bob is offline: no route exists, so the encrypted message is queued.
const outcome = await aliceNode.send(bob.identity.publicIdentity.id, Buffer.from("hello, eventually"));
console.log("send while offline:", outcome.status);

const bobNode = await startNode({
  stateDirectory: bob.dir,
  identityPassphrase: passphrase,
  listen: { host: "127.0.0.1" }
});
const received = new Promise<string>((resolve) =>
  bobNode.onMessage((m) => resolve(Buffer.from(m.plaintext).toString()), { replay: true })
);

// Bob comes online; Alice learns his endpoint (via discovery or a static route).
aliceNode.contacts.setEndpoint("bob", bobNode.address);
aliceNode.router.addRoute({
  id: bob.identity.publicIdentity.id,
  kind: "direct",
  endpoint: bobNode.address
});
// The background worker retries with exponential backoff (30s base); flush now
// since we know a route just appeared.
await aliceNode.router.retryQueued({ force: true });

console.log("bob received:", await received);
await Promise.all([aliceNode.stop(), bobNode.stop()]);
