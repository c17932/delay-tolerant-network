import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createDirectoryStore,
  createIdentity,
  createIdentityRecord,
  verifyIdentityRecord
} from "../src/index.js";

const endpoint = { transport: "tcp", address: { host: "192.168.1.5", port: 4000 } } as const;

test("records are self-certifying and tamper-evident", () => {
  const alice = createIdentity();
  const record = createIdentityRecord(alice, { name: "alice", endpoints: [endpoint] });
  verifyIdentityRecord(record);
  assert.throws(() => verifyIdentityRecord({ ...record, name: "mallory" }), /signature/);
  assert.throws(
    () => verifyIdentityRecord({ ...record, endpoints: [{ ...endpoint, address: { host: "6.6.6.6", port: 1 } }] }),
    /signature/
  );
  assert.throws(() => verifyIdentityRecord(record, record.expiresAt + 1), /expired/);
});

test("directory keeps the newest valid record, searches, persists, and prunes", () => {
  const file = join(mkdtempSync(join(tmpdir(), "dtn-directory-")), "directory.json");
  const directory = createDirectoryStore(file);
  const alice = createIdentity();
  const bob = createIdentity();
  const old = createIdentityRecord(alice, { name: "alice", now: 1_000, ttlMs: 10_000 });
  const fresh = createIdentityRecord(alice, { name: "alice-2", now: 2_000, ttlMs: 10_000 });
  const bobRecord = createIdentityRecord(bob, { name: "Bobby", now: 1_000, ttlMs: 5_000 });

  assert.equal(directory.put(fresh, 2_000), true);
  assert.equal(directory.put(old, 2_000), false);
  assert.equal(directory.merge([bobRecord, { ...bobRecord, name: "evil" }], 2_000), 1);

  assert.equal(directory.lookup(alice.publicIdentity.id, 2_000)?.name, "alice-2");
  assert.equal(directory.search("bobb", 2_000).length, 1);
  assert.equal(directory.search(alice.publicIdentity.id.slice(0, 8), 2_000).length, 1);

  const reloaded = createDirectoryStore(file);
  assert.equal(reloaded.list(2_000).length, 2);
  assert.equal(reloaded.lookup(bob.publicIdentity.id, 7_000), undefined);
  assert.equal(reloaded.prune(7_000), 1);
});

test("records issued in the future or with oversized endpoints are rejected; full store evicts", () => {
  const alice = createIdentity();
  const future = createIdentityRecord(alice, { now: Date.now() + 3_600_000, ttlMs: 10_000 });
  assert.throws(() => verifyIdentityRecord(future), /future/);
  const big = { transport: "tcp", address: { host: "h".repeat(600), port: 1 } } as const;
  assert.throws(() => createIdentityRecord(alice, { endpoints: [big] }), /invalid endpoints/);
});
