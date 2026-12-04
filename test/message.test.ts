import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createIdentity,
  loadIdentity,
  openMessage,
  saveIdentity,
  sealMessage
} from "../src/index.js";

test("identities exchange an encrypted, signed message", () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const message = Buffer.from("hello over the overlay");

  const envelope = sealMessage(alice, bob.publicIdentity, message);

  assert.notEqual(envelope.ciphertext, message.toString("base64url"));
  assert.deepEqual(openMessage(bob, alice.publicIdentity, envelope), message);
});

test("rejects a modified message", () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("hello"));

  assert.throws(
    () => openMessage(bob, alice.publicIdentity, { ...envelope, ciphertext: "AAAA" }),
    /signature is invalid/
  );
});

test("rejects delivery to a different identity", () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const mallory = createIdentity();
  const envelope = sealMessage(alice, bob.publicIdentity, Buffer.from("hello"));

  assert.throws(
    () => openMessage(mallory, alice.publicIdentity, envelope),
    /different identity/
  );
});

test("rejects an identity with a mismatched encryption key proof", () => {
  const alice = createIdentity();
  const bob = createIdentity();
  const alteredIdentity = {
    ...bob.publicIdentity,
    encryptionKey: alice.publicIdentity.encryptionKey
  };

  assert.throws(
    () => sealMessage(alice, alteredIdentity, Buffer.from("hello")),
    /proof is invalid/
  );
});

test("persists an identity with encrypted private keys", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-identity-"));
  const filePath = join(directory, "identity.json");
  const alice = createIdentity();

  try {
    saveIdentity(alice, filePath, "a sufficiently long test passphrase");
    const restored = loadIdentity(filePath, "a sufficiently long test passphrase");
    const bob = createIdentity();
    const plaintext = Buffer.from("persisted identity");
    const envelope = sealMessage(restored, bob.publicIdentity, plaintext);

    assert.deepEqual(openMessage(bob, restored.publicIdentity, envelope), plaintext);
    assert.equal((statSync(filePath).mode & 0o777), 0o600);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("atomically replaces a persisted identity without leaving temporary files", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-identity-"));
  const filePath = join(directory, "identity.json");
  const passphrase = "identity replacement passphrase";
  const original = createIdentity();
  const replacement = createIdentity();

  try {
    saveIdentity(original, filePath, passphrase);
    saveIdentity(replacement, filePath, passphrase);

    assert.equal(loadIdentity(filePath, passphrase).publicIdentity.id, replacement.publicIdentity.id);
    assert.equal((statSync(filePath).mode & 0o777), 0o600);
    assert.deepEqual(readdirSync(directory), ["identity.json"]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects loading an identity with the wrong passphrase", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-identity-"));
  const filePath = join(directory, "identity.json");

  try {
    saveIdentity(createIdentity(), filePath, "correct passphrase");
    assert.throws(
      () => loadIdentity(filePath, "wrong passphrase"),
      /bad decrypt|incorrect passphrase|unsupported/i
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
