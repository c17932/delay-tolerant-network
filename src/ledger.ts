import { existsSync, readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";
import type { Contact, ContactStore } from "./contact-store.js";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import { sealMessage, validatePublicIdentity } from "./index.js";
import type { MessageInbox } from "./inbox.js";
import {
  decodeServiceMessage,
  encodeServiceMessage,
  isSystemService
} from "./services.js";
import { isTransportEndpoint, type TransportEndpoint } from "./transport-types.js";

/**
 * The identity's own durable record: contacts, a log of everything sent, and
 * deletions. Each entry is a message sealed to the identity itself, so it rides
 * the same inbox, device sync and vault replication as everything else, and
 * only someone holding the keys can read it.
 */
export type LedgerEntry =
  | {
    readonly op: "contact";
    readonly at: number;
    readonly label: string;
    readonly identity: PublicIdentity;
    readonly endpoint?: TransportEndpoint;
  }
  | { readonly op: "contact-removed"; readonly at: number; readonly id: string }
  | {
    readonly op: "sent";
    readonly at: number;
    readonly to: string;
    readonly service?: string;
    readonly body: string;
  }
  | {
    readonly op: "delete";
    readonly at: number;
    readonly sender: string;
    readonly signature: string;
  };

export interface TrafficEntry {
  readonly direction: "in" | "out";
  /** The other party's identity ID. */
  readonly peerId: string;
  readonly at: number;
  readonly service?: string;
  readonly body: Buffer;
  /** Inbox ID of the stored message, usable with delete. */
  readonly packetId: string;
}

export interface Ledger {
  /** Seals an entry to this identity and appends it to the inbox. */
  record(entry: LedgerEntry): void;
  /**
   * Handles an inbox message if it is a ledger entry written by this identity.
   * Returns true when the message was a ledger entry (valid or not).
   */
  apply(senderId: string, plaintext: Uint8Array): boolean;
  /** Every message in and out, oldest first. */
  history(): readonly TrafficEntry[];
}

export interface LedgerOptions {
  readonly identity: Identity;
  readonly filePath: string;
  readonly contacts: ContactStore;
  readonly inbox: MessageInbox;
  /** Stores a sealed entry; the node routes it through its normal accept path. */
  readonly append: (envelope: MessageEnvelope) => void;
  /** Called after a synced bookmark arrives so it can be given a route. */
  readonly onContactApplied?: (contact: Contact) => void;
  readonly onError: (error: Error) => void;
  readonly now?: () => number;
}

const SERVICE_FOR_OP: Record<LedgerEntry["op"], string> = {
  contact: "dtn.contact",
  "contact-removed": "dtn.contact",
  sent: "dtn.sent",
  delete: "dtn.delete"
};

interface Stamp {
  at: number;
  removed: boolean;
}

function loadClock(filePath: string): Map<string, Stamp> {
  const clock = new Map<string, Stamp>();
  if (!existsSync(filePath)) {
    return clock;
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (typeof value !== "object" || value === null || !("contacts" in value)) {
    throw new Error("Ledger has an invalid format");
  }
  for (const [id, stamp] of Object.entries(value.contacts as Record<string, unknown>)) {
    if (
      typeof stamp === "object" && stamp !== null &&
      "at" in stamp && typeof stamp.at === "number" &&
      "removed" in stamp && typeof stamp.removed === "boolean"
    ) {
      clock.set(id, { at: stamp.at, removed: stamp.removed });
    }
  }
  return clock;
}

function parseEntry(plaintext: Uint8Array): LedgerEntry | undefined {
  const { service, body } = decodeServiceMessage(plaintext);
  if (!isSystemService(service)) {
    return undefined;
  }
  try {
    const value = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
    if (typeof value.at !== "number" || !Number.isFinite(value.at)) {
      return undefined;
    }
    const entry = value as unknown as LedgerEntry;
    if (SERVICE_FOR_OP[entry.op] !== service) {
      return undefined;
    }
    switch (entry.op) {
      case "contact":
        validatePublicIdentity(entry.identity);
        return typeof entry.label === "string" &&
          (entry.endpoint === undefined || isTransportEndpoint(entry.endpoint))
          ? entry
          : undefined;
      case "contact-removed":
        return typeof entry.id === "string" ? entry : undefined;
      case "sent":
        return typeof entry.to === "string" && typeof entry.body === "string" ? entry : undefined;
      case "delete":
        return typeof entry.sender === "string" && typeof entry.signature === "string"
          ? entry
          : undefined;
      default:
        return undefined;
    }
  } catch {
    return undefined;
  }
}

export function createLedger(options: LedgerOptions): Ledger {
  const { identity, contacts, inbox, onError } = options;
  const selfId = identity.publicIdentity.id;
  const now = options.now ?? Date.now;
  const clock = loadClock(options.filePath);
  let applying = false;

  const save = (): void => {
    writeFileAtomically(
      options.filePath,
      JSON.stringify({ version: 1, contacts: Object.fromEntries(clock) })
    );
  };

  const record = (entry: LedgerEntry): void => {
    const payload = encodeServiceMessage(
      Buffer.from(JSON.stringify(entry)),
      SERVICE_FOR_OP[entry.op]
    );
    const envelope = sealMessage(identity, identity.publicIdentity, payload);
    options.append({ ...envelope, senderIdentity: identity.publicIdentity });
  };

  // Bookmarks are shared across devices; learned peers and metrics stay local.
  contacts.onBookmarkChange(({ kind, contact }) => {
    if (applying) {
      return;
    }
    const id = contact.publicIdentity.id;
    const at = Math.max(now(), (clock.get(id)?.at ?? 0) + 1);
    clock.set(id, { at, removed: kind === "removed" });
    save();
    try {
      record(
        kind === "kept"
          ? {
            op: "contact",
            at,
            label: contact.label,
            identity: contact.publicIdentity,
            ...(contact.endpoint === undefined ? {} : { endpoint: contact.endpoint })
          }
          : { op: "contact-removed", at, id }
      );
    } catch (error) {
      onError(error instanceof Error ? error : new Error(String(error)));
    }
  });

  const applyContact = (entry: LedgerEntry & { op: "contact" }): void => {
    const id = entry.identity.id;
    const stamp = clock.get(id);
    if (id === selfId || stamp !== undefined && stamp.at >= entry.at) {
      return;
    }
    clock.set(id, { at: entry.at, removed: false });
    save();
    applying = true;
    try {
      const existing = contacts.getById(id);
      if (existing !== undefined) {
        if (existing.learned === true || existing.label !== entry.label) {
          try {
            contacts.keep(id, entry.label);
          } catch {
            contacts.keep(id);
          }
        }
        if (existing.endpoint === undefined && entry.endpoint !== undefined) {
          contacts.setEndpoint(existing.label, entry.endpoint);
        }
      } else {
        const label = contacts.get(entry.label) === undefined
          ? entry.label
          : `${entry.label}-${id.slice(0, 6)}`;
        contacts.add(label, entry.identity, {
          ...(entry.endpoint === undefined ? {} : { endpoint: entry.endpoint })
        });
      }
      const contact = contacts.getById(id);
      if (contact !== undefined) {
        options.onContactApplied?.(contact);
      }
    } finally {
      applying = false;
    }
  };

  const applyRemoval = (entry: LedgerEntry & { op: "contact-removed" }): void => {
    const stamp = clock.get(entry.id);
    if (stamp !== undefined && stamp.at >= entry.at) {
      return;
    }
    clock.set(entry.id, { at: entry.at, removed: true });
    save();
    const existing = contacts.getById(entry.id);
    if (existing !== undefined && existing.learned !== true) {
      applying = true;
      try {
        contacts.remove(existing.label);
      } finally {
        applying = false;
      }
    }
  };

  return {
    record,
    apply(senderId, plaintext) {
      const { service } = decodeServiceMessage(plaintext);
      if (!isSystemService(service)) {
        return false;
      }
      // Only this identity's own devices may write its ledger.
      if (senderId !== selfId) {
        return true;
      }
      const entry = parseEntry(plaintext);
      try {
        if (entry?.op === "contact") {
          applyContact(entry);
        } else if (entry?.op === "contact-removed") {
          applyRemoval(entry);
        } else if (entry?.op === "delete") {
          inbox.bury(entry.sender, entry.signature);
        }
      } catch (error) {
        onError(error instanceof Error ? error : new Error(String(error)));
      }
      return true;
    },
    history() {
      const traffic: TrafficEntry[] = [];
      for (const stored of inbox.entries()) {
        const plaintext = inbox.read(stored.packetId);
        if (plaintext === undefined) {
          continue;
        }
        const { service, body } = decodeServiceMessage(plaintext);
        if (!isSystemService(service)) {
          traffic.push({
            direction: "in",
            peerId: stored.senderIdentity.id,
            at: stored.receivedAt,
            ...(service === undefined ? {} : { service }),
            body,
            packetId: stored.packetId
          });
        } else if (stored.senderIdentity.id === selfId && service === "dtn.sent") {
          const entry = parseEntry(plaintext);
          if (entry?.op === "sent") {
            traffic.push({
              direction: "out",
              peerId: entry.to,
              at: entry.at,
              ...(entry.service === undefined ? {} : { service: entry.service }),
              body: Buffer.from(entry.body, "base64"),
              packetId: stored.packetId
            });
          }
        }
      }
      return traffic.sort((a, b) => a.at - b.at);
    }
  };
}

export { isSystemService };
