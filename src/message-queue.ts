import {
  existsSync,
  readFileSync
} from "node:fs";
import { randomUUID } from "node:crypto";
import { writeFileAtomically } from "./atomic-write.js";
import type { MessageEnvelope, PublicIdentity } from "./index.js";
import { isTransportEndpoint, type TransportEndpoint } from "./transport-types.js";

export type QueueStatus = "pending" | "awaiting-receipt" | "delivered" | "sent" | "failed";

export interface DeliveryReceipt {
  readonly version: 1;
  readonly packetId: string;
  readonly originId: string;
  readonly recipientId: string;
  readonly deliveredAt: number;
  readonly identity: PublicIdentity;
  readonly signature: string;
}

export interface QueueRoutingMetadata {
  readonly packetId: string;
  readonly originId: string;
  readonly hops: number;
  readonly visited: readonly string[];
  readonly expiresAt: number;
  readonly receipt?: DeliveryReceipt;
}

export interface QueuedMessage {
  readonly id: string;
  readonly recipientId: string;
  readonly envelope: MessageEnvelope;
  readonly address?: TransportEndpoint;
  readonly routing?: QueueRoutingMetadata;
  readonly status: QueueStatus;
  readonly attempts: number;
  readonly nextAttemptAt: number;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly lastError?: string;
}

export interface EnqueueOptions {
  readonly address?: TransportEndpoint;
  readonly recipientId?: string;
  readonly now?: number;
  readonly nextAttemptAt?: number;
  readonly routing?: QueueRoutingMetadata;
}

export interface QueueDeliveryOptions {
  readonly now?: number;
  readonly retryDelayMs?: number;
  readonly maxAttempts?: number;
  readonly requireDeliveryReceipt?: boolean;
  readonly force?: boolean;
}

export type QueueDelivery = (
  item: QueuedMessage
) => void | DeliveryReceipt | Promise<void | DeliveryReceipt>;

export interface MessageQueue {
  readonly filePath: string;
  enqueue(envelope: MessageEnvelope, options?: EnqueueOptions): QueuedMessage;
  get(id: string): QueuedMessage | undefined;
  list(status?: QueueStatus): readonly QueuedMessage[];
  markSent(id: string, now?: number): QueuedMessage;
  markAwaitingReceipt(id: string, now: number, nextAttemptAt: number): QueuedMessage;
  markDelivered(id: string, receipt: DeliveryReceipt): QueuedMessage;
  markFailed(id: string, error: unknown, now?: number, nextAttemptAt?: number): QueuedMessage;
  remove(id: string): boolean;
  prune(now?: number): number;
  retryDue(delivery: QueueDelivery, options?: QueueDeliveryOptions): Promise<readonly QueuedMessage[]>;
}

interface StoredQueue {
  readonly version: 1;
  readonly messages: readonly QueuedMessage[];
}

export interface MessageQueueOptions {
  readonly maxEntries?: number;
  readonly maxBytes?: number;
}

const MAX_RETRY_DELAY_MS = 60 * 60 * 1000;
const DEFAULT_MAX_QUEUE_ENTRIES = 10_000;
const DEFAULT_MAX_QUEUE_BYTES = 256 * 1024 * 1024;

function isQueueStatus(value: unknown): value is QueueStatus {
  return value === "pending" ||
    value === "awaiting-receipt" ||
    value === "delivered" ||
    value === "sent" ||
    value === "failed";
}

function isDeliveryReceipt(value: unknown): value is DeliveryReceipt {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const receipt = value as Record<string, unknown>;
  return receipt.version === 1 &&
    typeof receipt.packetId === "string" &&
    typeof receipt.originId === "string" &&
    typeof receipt.recipientId === "string" &&
    typeof receipt.deliveredAt === "number" &&
    typeof receipt.identity === "object" &&
    receipt.identity !== null &&
    typeof receipt.signature === "string";
}

function isEnvelope(value: unknown): value is MessageEnvelope {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const envelope = value as Record<string, unknown>;
  return (
    envelope.version === 1 &&
    typeof envelope.senderId === "string" &&
    typeof envelope.recipientId === "string" &&
    typeof envelope.ephemeralKey === "string" &&
    typeof envelope.nonce === "string" &&
    typeof envelope.ciphertext === "string" &&
    typeof envelope.signature === "string"
  );
}

export function loadQueue(filePath: string): readonly QueuedMessage[] {
  if (!existsSync(filePath)) {
    return [];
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
    throw new Error("Message queue has an invalid format");
  }

  const messages: QueuedMessage[] = [];
  const ids = new Set<string>();
  for (const item of value.messages) {
    if (
      typeof item !== "object" ||
      item === null ||
      !("id" in item) ||
      typeof item.id !== "string" ||
      !("recipientId" in item) ||
      typeof item.recipientId !== "string" ||
      !("envelope" in item) ||
      !isEnvelope(item.envelope) ||
      !("status" in item) ||
      !isQueueStatus(item.status) ||
      !("attempts" in item) ||
      typeof item.attempts !== "number" ||
      !("nextAttemptAt" in item) ||
      typeof item.nextAttemptAt !== "number" ||
      !("createdAt" in item) ||
      typeof item.createdAt !== "number" ||
      !("updatedAt" in item) ||
      typeof item.updatedAt !== "number"
    ) {
      throw new Error("Message queue contains an invalid entry");
    }
    if (ids.has(item.id)) {
      throw new Error("Message queue contains duplicate IDs");
    }
    if (item.recipientId !== item.envelope.recipientId) {
      throw new Error("Queued message recipient does not match its envelope");
    }

    let address: TransportEndpoint | undefined;
    if ("address" in item && item.address !== undefined) {
      if (!isTransportEndpoint(item.address)) {
        throw new Error("Queued message contains an invalid address");
      }
      address = structuredClone(item.address);
    }

    let lastError: string | undefined;
    if ("lastError" in item) {
      if (typeof item.lastError !== "string" && item.lastError !== undefined) {
        throw new Error("Queued message contains an invalid error");
      }
      lastError = item.lastError;
    }

    let routing: QueueRoutingMetadata | undefined;
    if ("routing" in item && item.routing !== undefined) {
      if (
        typeof item.routing !== "object" ||
        item.routing === null ||
        !("packetId" in item.routing) ||
        typeof item.routing.packetId !== "string" ||
        !("originId" in item.routing) ||
        typeof item.routing.originId !== "string" ||
        !("hops" in item.routing) ||
        !Number.isInteger(item.routing.hops) ||
        !("visited" in item.routing) ||
        !Array.isArray(item.routing.visited) ||
        !item.routing.visited.every((id: unknown) => typeof id === "string") ||
        !("expiresAt" in item.routing) ||
        typeof item.routing.expiresAt !== "number" ||
        "receipt" in item.routing &&
        item.routing.receipt !== undefined &&
        !isDeliveryReceipt(item.routing.receipt)
      ) {
        throw new Error("Queued message contains invalid routing metadata");
      }
      routing = {
        packetId: item.routing.packetId,
        originId: item.routing.originId,
        hops: item.routing.hops,
        visited: item.routing.visited,
        expiresAt: item.routing.expiresAt,
        ...(
          "receipt" in item.routing && isDeliveryReceipt(item.routing.receipt)
            ? { receipt: item.routing.receipt }
            : {}
        )
      };
    }

    ids.add(item.id);
    const queued: QueuedMessage = {
      id: item.id,
      recipientId: item.recipientId,
      envelope: item.envelope,
      address,
      status: item.status,
      attempts: item.attempts,
      nextAttemptAt: item.nextAttemptAt,
      createdAt: item.createdAt,
      updatedAt: item.updatedAt
    };
    messages.push({
      ...queued,
      ...(lastError === undefined ? {} : { lastError }),
      ...(routing === undefined ? {} : { routing })
    });
  }

  return messages;
}

export function saveQueue(filePath: string, messages: readonly QueuedMessage[]): void {
  const stored: StoredQueue = { version: 1, messages };
  writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
}

export function createMessageQueue(
  filePath: string,
  options: MessageQueueOptions = {}
): MessageQueue {
  let messages = [...loadQueue(filePath)];
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_QUEUE_ENTRIES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_QUEUE_BYTES;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new Error("Message queue maxEntries must be a positive integer");
  }
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error("Message queue maxBytes must be a positive integer");
  }

  const persist = (nextMessages: readonly QueuedMessage[]): void => {
    if (nextMessages.length > maxEntries) {
      throw new Error(`Message queue reached its ${maxEntries}-entry limit`);
    }
    if (Buffer.byteLength(JSON.stringify({ version: 1, messages: nextMessages }, null, 2)) > maxBytes) {
      throw new Error(`Message queue reached its ${maxBytes}-byte storage limit`);
    }
    saveQueue(filePath, nextMessages);
  };

  if (
    messages.length > maxEntries ||
    Buffer.byteLength(JSON.stringify({ version: 1, messages }, null, 2)) > maxBytes
  ) {
    throw new Error("Loaded message queue exceeds configured storage limits");
  }

  const replace = (next: QueuedMessage): QueuedMessage => {
    const updated = messages.map((item) => (item.id === next.id ? next : item));
    persist(updated);
    messages = updated;
    return next;
  };

  return {
    filePath,
    enqueue(envelope, options = {}) {
      if (!isEnvelope(envelope)) {
        throw new Error("Cannot queue an invalid message envelope");
      }
      const recipientId = options.recipientId ?? envelope.recipientId;
      if (recipientId !== envelope.recipientId) {
        throw new Error("Queued recipient does not match the message envelope");
      }
      if (options.address !== undefined) {
        if (!isTransportEndpoint(options.address)) {
          throw new Error("Queued message contains an invalid address");
        }
      }

      const now = options.now ?? Date.now();
      const nextAttemptAt = options.nextAttemptAt ?? now;
      const item: QueuedMessage = {
        id: randomUUID(),
        recipientId,
        envelope,
        ...(options.address === undefined
          ? {}
          : { address: structuredClone(options.address) }),
        ...(options.routing === undefined ? {} : { routing: options.routing }),
        status: "pending",
        attempts: 0,
        nextAttemptAt,
        createdAt: now,
        updatedAt: now
      };
      if (messages.length >= maxEntries) {
        throw new Error(`Message queue reached its ${maxEntries}-entry limit`);
      }
      const updated = [...messages, item];
      persist(updated);
      messages = updated;
      return item;
    },
    get(id) {
      return messages.find((item) => item.id === id);
    },
    list(status) {
      return messages
        .filter((item) => status === undefined || item.status === status)
        .map((item) => ({ ...item }));
    },
    markSent(id, now = Date.now()) {
      const item = messages.find((candidate) => candidate.id === id);
      if (!item) {
        throw new Error("Queued message not found");
      }
      return replace({
        ...item,
        status: "sent",
        updatedAt: now,
        lastError: undefined
      });
    },
    markAwaitingReceipt(id, now, nextAttemptAt) {
      const item = messages.find((candidate) => candidate.id === id);
      if (!item) {
        throw new Error("Queued message not found");
      }
      return replace({
        ...item,
        status: "awaiting-receipt",
        updatedAt: now,
        nextAttemptAt
      });
    },
    markDelivered(id, receipt) {
      const item = messages.find((candidate) => candidate.id === id);
      if (!item) {
        throw new Error("Queued message not found");
      }
      if (item.routing === undefined || item.routing.packetId !== receipt.packetId) {
        throw new Error("Delivery receipt does not match the queued message");
      }
      return replace({
        ...item,
        status: "delivered",
        updatedAt: receipt.deliveredAt,
        routing: { ...item.routing, receipt },
        lastError: undefined
      });
    },
    markFailed(id, error, now = Date.now(), nextAttemptAt) {
      const item = messages.find((candidate) => candidate.id === id);
      if (!item) {
        throw new Error("Queued message not found");
      }
      const message = error instanceof Error ? error.message : String(error);
      return replace({
        ...item,
        status: "failed",
        updatedAt: now,
        nextAttemptAt: nextAttemptAt ?? now,
        lastError: message
      });
    },
    remove(id) {
      const next = messages.filter((item) => item.id !== id);
      if (next.length === messages.length) {
        return false;
      }
      persist(next);
      messages = next;
      return true;
    },
    prune(now = Date.now()) {
      if (!Number.isFinite(now)) {
        throw new Error("Queue prune time must be finite");
      }
      const next = messages.filter((item) =>
        item.status !== "sent" &&
        item.status !== "delivered" &&
        !(item.routing !== undefined && item.routing.expiresAt <= now)
      );
      const removed = messages.length - next.length;
      if (removed > 0) {
        persist(next);
        messages = next;
      }
      return removed;
    },
    async retryDue(delivery, options = {}) {
      const now = options.now ?? Date.now();
      const retryDelayMs = options.retryDelayMs ?? 30_000;
      const maxAttempts = options.maxAttempts ?? 0;
      const processed: QueuedMessage[] = [];

      for (const item of messages) {
        if (
          item.status === "sent" ||
          item.status === "delivered" ||
          item.status === "failed" && maxAttempts > 0 && item.attempts >= maxAttempts ||
          options.force !== true && item.nextAttemptAt > now
        ) {
          continue;
        }

        const attempted = replace({
          ...item,
          status: "pending",
          attempts: item.attempts + 1,
          updatedAt: now
        });
        try {
          const receipt = await delivery(attempted);
          if (receipt !== undefined) {
            if (
              !isDeliveryReceipt(receipt) ||
              attempted.routing === undefined ||
              receipt.packetId !== attempted.routing.packetId
            ) {
              throw new Error("Delivery receipt does not match the queued message");
            }
            processed.push(replace({
              ...attempted,
              status: "delivered",
              updatedAt: receipt.deliveredAt,
              routing: { ...attempted.routing, receipt },
              lastError: undefined
            }));
          } else if (options.requireDeliveryReceipt) {
            throw new Error("Awaiting end-to-end delivery receipt");
          } else {
            processed.push(replace({
              ...attempted,
              status: "sent",
              updatedAt: now,
              lastError: undefined
            }));
          }
        } catch (error) {
          const attemptsAtFailure = attempted.attempts;
          const retryDelay = Math.min(
            retryDelayMs * (2 ** Math.min(attemptsAtFailure - 1, 10)),
            MAX_RETRY_DELAY_MS
          );
          const message = error instanceof Error ? error.message : String(error);
          processed.push(replace({
            ...attempted,
            status: "failed",
            updatedAt: now,
            nextAttemptAt: maxAttempts > 0 && attemptsAtFailure >= maxAttempts
              ? Number.MAX_SAFE_INTEGER
              : now + retryDelay,
            lastError: message
          }));
        }
      }

      return processed;
    }
  };
}
