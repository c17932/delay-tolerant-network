import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  createInbox,
  sealMessage
} from "../src/index.js";

test("accepts bookmarked senders and persists encrypted inbox entries across reloads", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-inbox-"));
  const contacts = createContactStore(join(directory, "contacts.json"));
  const recipient = createIdentity();
  const sender = createIdentity();
  const plaintext = Buffer.from("durably accepted");
  const envelope = sealMessage(sender, recipient.publicIdentity, plaintext);
  const filePath = join(directory, "inbox.json");

  try {
    contacts.add("sender", sender.publicIdentity);
    const inbox = createInbox(filePath, recipient, contacts);
    const record = inbox.accept("packet-1", envelope);

    assert.equal(record.packetId, "packet-1");
    assert.deepEqual(inbox.read("packet-1"), plaintext);
    assert.deepEqual(inbox.list(), [{
      packetId: "packet-1",
      senderId: sender.publicIdentity.id,
      receivedAt: record.receivedAt
    }]);
    assert.equal((statSync(filePath).mode & 0o777), 0o600);

    const persistedContents = readFileSync(filePath, "utf8");
    assert.equal(persistedContents.includes(plaintext.toString()), false);
    const restored = createInbox(filePath, recipient, contacts);
    assert.deepEqual(restored.read("packet-1"), plaintext);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("treats identical packet IDs idempotently and rejects conflicting reuse", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-inbox-"));
  try {
    const recipient = createIdentity();
    const sender = createIdentity();
    const otherSender = createIdentity();
    const contacts = createContactStore(join(directory, "contacts.json"));
    contacts.add("sender", sender.publicIdentity);
    contacts.add("other", otherSender.publicIdentity);
    const inbox = createInbox(join(directory, "inbox.json"), recipient, contacts);
    const envelope = sealMessage(sender, recipient.publicIdentity, Buffer.from("first"));

    const accepted = inbox.accept("packet-1", envelope);
    assert.equal(inbox.accept("packet-1", envelope), accepted);
    assert.throws(
      () => inbox.accept("packet-1", sealMessage(otherSender, recipient.publicIdentity, Buffer.from("second"))),
      /reused for a different message/
    );
    assert.equal(inbox.list().length, 1);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects unbookmarked, tampered, wrong-recipient, and over-capacity messages", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-inbox-"));
  try {
    const recipient = createIdentity();
    const sender = createIdentity();
    const otherRecipient = createIdentity();
    const contacts = createContactStore(join(directory, "contacts.json"));
    const inbox = createInbox(join(directory, "inbox.json"), recipient, contacts, {
      maxEntries: 1
    });
    const envelope = sealMessage(sender, recipient.publicIdentity, Buffer.from("first"));

    assert.throws(() => inbox.accept("untrusted", envelope), /not bookmarked/);
    contacts.add("sender", sender.publicIdentity);
    assert.throws(
      () => inbox.accept("tampered", { ...envelope, ciphertext: "AAAA" }),
      /signature is invalid/
    );
    assert.throws(
      () => inbox.accept("wrong-recipient", sealMessage(sender, otherRecipient.publicIdentity, Buffer.from("wrong"))),
      /different identity/
    );
    inbox.accept("packet-1", envelope);
    assert.throws(
      () => inbox.accept("packet-2", sealMessage(sender, recipient.publicIdentity, Buffer.from("second"))),
      /entry limit/
    );
    assert.equal(inbox.list().length, 1);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
