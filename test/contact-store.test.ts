import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity
} from "../src/index.js";

test("bookmarks public identities by label", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const alice = createIdentity();
    const store = createContactStore(filePath);
    const contact = store.add("Alice", alice.publicIdentity);

    assert.equal(store.get("  alice  ")?.label, "Alice");
    assert.equal(store.getById(alice.publicIdentity.id)?.label, "Alice");
    assert.deepEqual(store.list(), [contact]);
    assert.equal((statSync(filePath).mode & 0o777), 0o600);

    const reloaded = createContactStore(filePath);
    assert.deepEqual(reloaded.list(), [contact]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects duplicate labels and identities", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const store = createContactStore(filePath);
    store.add("Alice", alice.publicIdentity);

    assert.throws(() => store.add("alice", bob.publicIdentity), /label already exists/);
    assert.throws(() => store.add("Bob", alice.publicIdentity), /already bookmarked/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("removes and reloads bookmarks", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const alice = createIdentity();
    const store = createContactStore(filePath);
    store.add("Alice", alice.publicIdentity);

    assert.equal(store.remove("ALICE"), true);
    assert.equal(store.remove("ALICE"), false);
    assert.deepEqual(createContactStore(filePath).list(), []);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("keeps contact state unchanged and cleans up when atomic persistence fails", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");
  const store = createContactStore(filePath);
  mkdirSync(filePath);
  writeFileSync(join(filePath, "keep"), "existing data");

  try {
    assert.throws(
      () => store.add("Alice", createIdentity().publicIdentity),
      /EISDIR|ENOTEMPTY|directory/i
    );
    assert.deepEqual(store.list(), []);
    assert.deepEqual(readdirSync(directory), ["contacts.json"]);
    assert.deepEqual(readdirSync(filePath), ["keep"]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("persists relay permissions and supports changing a contact's relay role", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const alice = createIdentity();
    const bob = createIdentity();
    const store = createContactStore(filePath);
    store.add("Alice", alice.publicIdentity);
    store.add("Bob", bob.publicIdentity, { relay: true });

    assert.equal(store.get("Alice")?.relay, undefined);
    assert.equal(store.get("Bob")?.relay, true);
    assert.equal(store.setEndpoint("Bob", { host: "127.0.0.1", port: 4000 }), true);
    assert.deepEqual(store.get("Bob")?.endpoint, { host: "127.0.0.1", port: 4000 });
    assert.equal(store.setEndpoint("Bob", { host: "127.0.0.1", port: 4000 }), false);
    assert.equal(store.setRelay("Alice", true), true);
    assert.equal(store.get("Alice")?.relay, true);
    assert.equal(store.setRelay("Alice", true), false);
    assert.equal(store.setRelay("Missing", true), false);

    const reloaded = createContactStore(filePath);
    assert.equal(reloaded.get("Alice")?.relay, true);
    assert.equal(reloaded.get("Bob")?.relay, true);
    assert.deepEqual(reloaded.get("Bob")?.endpoint, { host: "127.0.0.1", port: 4000 });
    assert.equal(reloaded.setRelay("Alice", false), true);
    assert.equal(reloaded.setEndpoint("Bob"), true);
    assert.equal(reloaded.setEndpoint("Missing"), false);
    assert.equal(createContactStore(filePath).get("Alice")?.relay, undefined);
    assert.equal(createContactStore(filePath).get("Bob")?.endpoint, undefined);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("preserves endpoint and route metrics when removing relay permission", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const identity = createIdentity();
    const store = createContactStore(filePath);
    const endpoint = { host: "127.0.0.1", port: 4000 };
    const metrics = { latencyMs: 12, successRate: 0.9 };
    store.add("relay", identity.publicIdentity, {
      relay: true,
      endpoint,
      metrics
    });

    assert.equal(store.setRelay("relay", false), true);
    assert.deepEqual(store.get("relay"), {
      label: "relay",
      publicIdentity: identity.publicIdentity,
      endpoint,
      metrics
    });
    assert.deepEqual(createContactStore(filePath).get("relay"), store.get("relay"));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("persists transport-tagged contact endpoints", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-contacts-"));
  const filePath = join(directory, "contacts.json");

  try {
    const identity = createIdentity();
    const store = createContactStore(filePath);
    const endpoint = {
      transport: "mesh-radio",
      address: { node: "node-17", channel: 4 }
    };
    store.add("peer", identity.publicIdentity, { endpoint });

    assert.deepEqual(createContactStore(filePath).get("peer")?.endpoint, endpoint);
    assert.equal(
      store.setEndpoint("peer", {
        transport: "mesh-radio",
        address: { node: "node-17", channel: 5 }
      }),
      true
    );
    assert.deepEqual(
      store.get("peer")?.endpoint,
      { transport: "mesh-radio", address: { node: "node-17", channel: 5 } }
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
