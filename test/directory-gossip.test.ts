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
  type DtnNode,
  type Identity
} from "../src/index.js";

const passphrase = "gossip test passphrase";

async function eventually(check: () => boolean, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > deadline) {
      assert.fail("Timed out waiting for gossip");
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

test("gossips signed records transitively, hides protocol traffic, and bookmarks from the directory", async () => {
  const names = ["alice", "bob", "carol"] as const;
  const identities = new Map<string, Identity>();
  const directories = new Map<string, string>();
  for (const name of names) {
    const dir = mkdtempSync(join(tmpdir(), `dtn-gossip-${name}-`));
    const identity = createIdentity();
    saveIdentity(identity, join(dir, "identity.json"), passphrase);
    identities.set(name, identity);
    directories.set(name, dir);
  }
  const bookmark = (owner: string, peers: readonly string[]): void => {
    const contacts = createContactStore(join(directories.get(owner)!, "contacts.json"));
    for (const peer of peers) {
      contacts.add(peer, identities.get(peer)!.publicIdentity);
    }
  };
  bookmark("alice", ["bob"]);
  bookmark("bob", ["alice", "carol"]);
  bookmark("carol", ["bob"]);

  const nodes = new Map<string, DtnNode>();
  const errors: Error[] = [];
  try {
    for (const name of names) {
      nodes.set(
        name,
        await startNode({
          stateDirectory: directories.get(name)!,
          identityPassphrase: passphrase,
          listen: { host: "127.0.0.1" },
          retryWorker: { intervalMs: 60_000 },
          directoryGossip: { intervalMs: 100, name },
          onError: (error) => errors.push(error)
        })
      );
    }
    const link = (from: string, to: string): void => {
      nodes.get(from)!.router.addRoute({
        id: identities.get(to)!.publicIdentity.id,
        kind: "direct",
        endpoint: nodes.get(to)!.address
      });
    };
    link("alice", "bob");
    link("bob", "alice");
    link("bob", "carol");
    link("carol", "bob");

    const alice = identities.get("alice")!.publicIdentity.id;
    const carol = nodes.get("carol")!;
    const appMessages: unknown[] = [];
    carol.onMessage((message) => {
      appMessages.push(message);
    }, { replay: true });

    // Carol never bookmarked Alice; Alice's record reaches her through Bob.
    await eventually(() => carol.directory.lookup(alice) !== undefined);
    assert.equal(carol.directory.lookup(alice)?.name, "alice");

    const found = await carol.searchDirectory("alic", { timeoutMs: 2_000 });
    assert.equal(found.length, 1);

    const contact = carol.bookmarkFromDirectory(alice, "alice", { useEndpoint: true });
    assert.equal(contact.publicIdentity.id, alice);
    assert.equal(contact.endpoint !== undefined, true);
    assert.throws(() => carol.bookmarkFromDirectory("unknown", "x"), /No live directory record/);

    assert.deepEqual(appMessages, []);
    assert.equal(carol.inbox.list().length, 0);
    assert.deepEqual(errors, []);
  } finally {
    await Promise.all([...nodes.values()].map((node) => node.stop()));
  }
});
