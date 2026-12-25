import {
  existsSync,
  readFileSync
} from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import { openMessage, validatePublicIdentity } from "./index.js";
import type { ContactStore } from "./contact-store.js";

export interface InboxRecord {
  readonly packetId: string;
  readonly senderIdentity: PublicIdentity;
  readonly envelope: MessageEnvelope;
  readonly receivedAt: number;
}

export interface InboxMessageSummary {
  readonly packetId: string;
  readonly senderId: string;
  readonly receivedAt: number;
}

export interface InboxOptions {
  readonly maxEntries?: number;
  readonly maxBytes?: number;
  readonly now?: () => number;
  /** Decides whether a message from an unbookmarked, self-introduced sender is accepted. */
  readonly acceptUnknownSender?: (identity: PublicIdentity) => boolean;
  readonly onSenderAccepted?: (identity: PublicIdentity) => void;
}

export interface AcceptOptions {
  /** Accept the envelope's sender introduction without consulting the unknown-sender policy. */
  readonly trustIntroduction?: boolean;
}

export interface MessageInbox {
  readonly filePath: string;
  accept(packetId: string, envelope: MessageEnvelope, options?: AcceptOptions): InboxRecord;
  has(packetId: string): boolean;
  /** The stored record for this exact message, whatever packet ID delivered it. */
  find(envelope: MessageEnvelope): InboxRecord | undefined;
  /** Whether this message was deleted here and should not be restored by device sync. */
  isRemoved(envelope: MessageEnvelope): boolean;
  /** Stored records in arrival order; receivedAt is strictly increasing. */
  entries(): readonly InboxRecord[];
  read(packetId: string): Buffer | undefined;
  list(): readonly InboxMessageSummary[];
  remove(packetId: string): boolean;
  /** Deletes a message by identity, remembering it even if it has not arrived yet. */
  bury(senderId: string, signature: string): void;
}

interface StoredInbox {
  readonly version: 1;
  readonly messages: readonly InboxRecord[];
  readonly removed?: readonly string[];
}

const MAX_REMOVED_MARKERS = 10_000;

const DEFAULT_MAX_INBOX_ENTRIES = 10_000;
const DEFAULT_MAX_INBOX_BYTES = 256 * 1024 * 1024;

function isEnvelope(value: unknown): value is MessageEnvelope {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const envelope = value as Record<string, unknown>;
  return envelope.version === 1 &&
    typeof envelope.senderId === "string" &&
    typeof envelope.recipientId === "string" &&
    typeof envelope.ephemeralKey === "string" &&
    typeof envelope.nonce === "string" &&
    typeof envelope.ciphertext === "string" &&
    typeof envelope.signature === "string";
}

function loadRecords(
  filePath: string
): { readonly records: readonly InboxRecord[]; readonly removed: readonly string[] } {
  if (!existsSync(filePath)) {
    return { records: [], removed: [] };
  }

  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("messages" in value) ||
    !Array.isArray(value.messages)
  ) {
    throw new Error("Message inbox has an invalid format");
  }

  const records: InboxRecord[] = [];
  const packetIds = new Set<string>();
  for (const item of value.messages) {
    if (
      typeof item !== "object" ||
      item === null ||
      !("packetId" in item) ||
      typeof item.packetId !== "string" ||
      item.packetId.length === 0 ||
      !("senderIdentity" in item) ||
      typeof item.senderIdentity !== "object" ||
      item.senderIdentity === null ||
      !("envelope" in item) ||
      !isEnvelope(item.envelope) ||
      !("receivedAt" in item) ||
      typeof item.receivedAt !== "number"
    ) {
      throw new Error("Message inbox contains an invalid entry");
    }

    const senderIdentity = item.senderIdentity as PublicIdentity;
    validatePublicIdentity(senderIdentity);
    if (
      item.envelope.senderId !== senderIdentity.id ||
      packetIds.has(item.packetId)
    ) {
      throw new Error("Message inbox contains a mismatched or duplicate entry");
    }

    packetIds.add(item.packetId);
    records.push({
      packetId: item.packetId,
      senderIdentity,
      envelope: item.envelope,
      receivedAt: item.receivedAt
    });
  }

  const removed = "removed" in value && Array.isArray(value.removed)
    ? value.removed.filter((item): item is string => typeof item === "string")
    : [];
  return { records, removed };
}

function persist(
  filePath: string,
  records: readonly InboxRecord[],
  removed: readonly string[]
): void {
  const stored: StoredInbox = {
    version: 1,
    messages: records,
    ...(removed.length === 0 ? {} : { removed })
  };
  writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
}

export function createInbox(
  filePath: string,
  recipient: Identity,
  contacts: ContactStore,
  options: InboxOptions = {}
): MessageInbox {
  const loaded = loadRecords(filePath);
  let records = [...loaded.records];
  let removedMarkers = [...loaded.removed];
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_INBOX_ENTRIES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_INBOX_BYTES;
  const now = options.now ?? Date.now;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new Error("Message inbox maxEntries must be a positive integer");
  }
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error("Message inbox maxBytes must be a positive integer");
  }

  const assertWithinLimits = (nextRecords: readonly InboxRecord[]): void => {
    if (nextRecords.length > maxEntries) {
      throw new Error(`Message inbox reached its ${maxEntries}-entry limit`);
    }
    if (Buffer.byteLength(JSON.stringify({ version: 1, messages: nextRecords }, null, 2)) > maxBytes) {
      throw new Error(`Message inbox reached its ${maxBytes}-byte storage limit`);
    }
  };

  assertWithinLimits(records);
  for (const record of records) {
    openMessage(recipient, record.senderIdentity, record.envelope);
  }

  const commit = (
    nextRecords: readonly InboxRecord[],
    nextRemoved: readonly string[] = removedMarkers
  ): void => {
    assertWithinLimits(nextRecords);
    const trimmed = nextRemoved.slice(-MAX_REMOVED_MARKERS);
    persist(filePath, nextRecords, trimmed);
    records = [...nextRecords];
    removedMarkers = [...trimmed];
  };
  const marker = (envelope: MessageEnvelope): string => `${envelope.senderId}:${envelope.signature}`;
  const findEnvelope = (envelope: MessageEnvelope): InboxRecord | undefined =>
    records.find((record) =>
      record.envelope.signature === envelope.signature &&
      record.envelope.senderId === envelope.senderId
    );
  const nextReceivedAt = (): number => {
    const last = records[records.length - 1]?.receivedAt ?? 0;
    return Math.max(now(), last + 1);
  };

  return {
    filePath,
    accept(packetId, envelope, acceptOptions = {}) {
      if (typeof packetId !== "string" || packetId.length === 0 || packetId.length > 128) {
        throw new Error("Inbox packet ID is invalid");
      }
      if (!isEnvelope(envelope)) {
        throw new Error("Inbox received an invalid message envelope");
      }

      const { senderIdentity: introduction, ...bareEnvelope } = envelope;
      const existing = records.find((record) => record.packetId === packetId);
      if (existing !== undefined) {
        if (JSON.stringify(existing.envelope) !== JSON.stringify(bareEnvelope)) {
          throw new Error("Packet ID was reused for a different message");
        }
        openMessage(recipient, existing.senderIdentity, existing.envelope);
        return existing;
      }

      const duplicate = findEnvelope(bareEnvelope as MessageEnvelope);
      if (duplicate !== undefined) {
        return duplicate;
      }

      let senderIdentity = contacts.getById(envelope.senderId)?.publicIdentity;
      const introduced = senderIdentity === undefined;
      if (senderIdentity === undefined) {
        if (
          introduction === undefined ||
          acceptOptions.trustIntroduction !== true &&
            options.acceptUnknownSender?.(introduction) !== true
        ) {
          throw new Error("Message sender is not bookmarked");
        }
        validatePublicIdentity(introduction);
        senderIdentity = introduction;
      }
      openMessage(recipient, senderIdentity, envelope);
      const record: InboxRecord = {
        packetId,
        senderIdentity,
        envelope: bareEnvelope,
        receivedAt: nextReceivedAt()
      };
      commit([...records, record]);
      if (introduced) {
        options.onSenderAccepted?.(senderIdentity);
      }
      return record;
    },
    has(packetId) {
      return records.some((record) => record.packetId === packetId);
    },
    find(envelope) {
      return findEnvelope(envelope);
    },
    isRemoved(envelope) {
      return removedMarkers.includes(marker(envelope));
    },
    entries() {
      return [...records];
    },
    read(packetId) {
      const record = records.find((message) => message.packetId === packetId);
      return record === undefined
        ? undefined
        : openMessage(recipient, record.senderIdentity, record.envelope);
    },
    list() {
      return records.map((record) => ({
        packetId: record.packetId,
        senderId: record.senderIdentity.id,
        receivedAt: record.receivedAt
      }));
    },
    bury(senderId, signature) {
      const key = `${senderId}:${signature}`;
      const target = records.find((record) =>
        record.envelope.senderId === senderId && record.envelope.signature === signature
      );
      if (target === undefined && removedMarkers.includes(key)) {
        return;
      }
      commit(
        records.filter((record) => record !== target),
        removedMarkers.includes(key) ? removedMarkers : [...removedMarkers, key]
      );
    },
    remove(packetId) {
      const target = records.find((record) => record.packetId === packetId);
      if (target === undefined) {
        return false;
      }
      commit(
        records.filter((record) => record !== target),
        [...removedMarkers, marker(target.envelope)]
      );
      return true;
    }
  };
}
