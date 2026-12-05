import { randomBytes } from "node:crypto";
import type { ContactStore } from "./contact-store.js";
import {
  createIdentityRecord,
  type DirectoryStore,
  type IdentityRecord
} from "./directory.js";
import type { Identity } from "./index.js";
import type { TransportEndpoint } from "./transport-types.js";

/**
 * Directory gossip rides on ordinary DTN messages between bookmarked contacts,
 * so it inherits store-and-forward, retries, and end-to-end encryption. A peer
 * that is offline simply receives the gossip when it next becomes reachable.
 *
 * Messages (JSON after PREFIX):
 *   announce  { records }                 push records; never answered
 *   sync      { digest, wantBack }        "here is what I hold"; answered with
 *                                         the records the sender lacks and, if
 *                                         wantBack, a sync of our own
 *   query     { nonce, query }            answered with a result
 *   result    { nonce, records }          merged like an announce
 * No message type triggers an unbounded chain of replies.
 */
export const DIRECTORY_MESSAGE_PREFIX = "DTN-DIR/1\n";

const MAX_MESSAGE_BYTES = 2 * 1024 * 1024;
const RECORDS_PER_MESSAGE = 20;
const MAX_RECORDS_PER_REPLY = 200;
const MAX_DIGEST_ENTRIES = 2_000;
const MAX_QUERY_LENGTH = 128;
const MAX_PENDING_SEARCHES = 64;
const MAX_MESSAGES_PER_SENDER_PER_MINUTE = 30;
const SKIP_ROUNDS_AFTER_QUEUED = 5;

export interface DirectoryGossipOptions {
  readonly intervalMs?: number;
  readonly fanout?: number;
  /** Handle published in this node's own record. */
  readonly name?: string;
  /** Endpoints to publish. Defaults to the node's own listening endpoint. */
  readonly endpoints?: readonly TransportEndpoint[];
  readonly recordTtlMs?: number;
}

export interface DirectoryGossip {
  /** True if the message is directory protocol traffic (and was consumed). */
  handle(senderId: string, plaintext: Uint8Array): boolean;
  /** Publishes our own record (if due) and syncs with a few contacts. */
  round(): Promise<void>;
  /**
   * Searches the local directory after asking contacts' directories. Replies
   * may arrive late (this is a delay-tolerant network); late records are still
   * merged and will appear in later searches.
   */
  search(query: string, options?: { readonly timeoutMs?: number }): Promise<readonly IdentityRecord[]>;
  start(): void;
  stop(): void;
}

export interface DirectoryGossipDependencies {
  readonly identity: Identity;
  readonly directory: DirectoryStore;
  readonly contacts: ContactStore;
  readonly endpoint: () => TransportEndpoint;
  readonly send: (contactId: string, plaintext: Buffer) => Promise<{ readonly status: string }>;
  readonly onError: (error: Error) => void;
  readonly now?: () => number;
}

function isWildcardHost(endpoint: TransportEndpoint): boolean {
  const address = "transport" in endpoint ? endpoint.address : endpoint;
  const host = typeof address === "object" && address !== null && "host" in address
    ? address.host
    : undefined;
  return host === "0.0.0.0" || host === "::";
}

function encodeMessage(body: Record<string, unknown>): Buffer {
  return Buffer.from(DIRECTORY_MESSAGE_PREFIX + JSON.stringify(body));
}

function chunk<T>(items: readonly T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let index = 0; index < items.length; index += size) {
    chunks.push(items.slice(index, index + size));
  }
  return chunks;
}

export function createDirectoryGossip(
  dependencies: DirectoryGossipDependencies,
  options: DirectoryGossipOptions = {}
): DirectoryGossip {
  const { identity, directory, contacts, onError } = dependencies;
  const now = dependencies.now ?? Date.now;
  const intervalMs = options.intervalMs ?? 60_000;
  const fanout = options.fanout ?? 3;
  const recordTtlMs = options.recordTtlMs ?? 24 * 60 * 60 * 1000;
  if (!Number.isInteger(intervalMs) || intervalMs < 100 || intervalMs > 3_600_000) {
    throw new Error("Directory gossip intervalMs must be between 100 and 3600000");
  }
  if (!Number.isInteger(fanout) || fanout < 1 || fanout > 100) {
    throw new Error("Directory gossip fanout must be between 1 and 100");
  }
  const selfId = identity.publicIdentity.id;
  const skipRounds = new Map<string, number>();
  const pendingSearches = new Map<string, () => void>();
  let timer: NodeJS.Timeout | undefined;
  let rounding: Promise<void> | undefined;
  let stopped = false;

  const post = (contactId: string, body: Record<string, unknown>): Promise<string> =>
    dependencies.send(contactId, encodeMessage(body)).then(
      (outcome) => outcome.status,
      (error: unknown) => {
        onError(error instanceof Error ? error : new Error(String(error)));
        return "error";
      }
    );

  const announce = async (contactId: string, records: readonly IdentityRecord[]): Promise<void> => {
    for (const batch of chunk(records.slice(0, MAX_RECORDS_PER_REPLY), RECORDS_PER_MESSAGE)) {
      await post(contactId, { type: "announce", records: batch });
    }
  };

  const digest = (): [string, number][] =>
    [...directory.list(now())]
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .slice(0, MAX_DIGEST_ENTRIES)
      .map((record): [string, number] => [record.identity.id, record.issuedAt]);

  const missingFrom = (theirDigest: readonly [string, number][]): IdentityRecord[] => {
    const theirs = new Map(theirDigest);
    return directory
      .list(now())
      .filter((record) => (theirs.get(record.identity.id) ?? -1) < record.issuedAt)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .slice(0, MAX_RECORDS_PER_REPLY);
  };

  const parseDigest = (value: unknown): [string, number][] => {
    if (!Array.isArray(value) || value.length > MAX_DIGEST_ENTRIES) {
      throw new Error("Directory sync digest is invalid");
    }
    return value.map((entry): [string, number] => {
      if (!Array.isArray(entry) || typeof entry[0] !== "string" || !Number.isInteger(entry[1])) {
        throw new Error("Directory sync digest is invalid");
      }
      return [entry[0], entry[1] as number];
    });
  };

  const parseRecords = (value: unknown): IdentityRecord[] => {
    if (!Array.isArray(value) || value.length > MAX_RECORDS_PER_REPLY) {
      throw new Error("Directory message has invalid records");
    }
    return value as IdentityRecord[];
  };

  const publishSelf = (): void => {
    const existing = directory.lookup(selfId, now());
    const dueForRefresh = existing === undefined ||
      now() - existing.issuedAt > recordTtlMs / 3 ||
      options.name !== existing.name;
    if (!dueForRefresh) {
      return;
    }
    const endpoints = options.endpoints ??
      [dependencies.endpoint()].filter((endpoint) => !isWildcardHost(endpoint));
    directory.put(
      createIdentityRecord(identity, {
        ...(options.name === undefined ? {} : { name: options.name }),
        endpoints,
        ttlMs: recordTtlMs,
        now: now()
      }),
      now()
    );
  };

  const process = (senderId: string, body: Record<string, unknown>): void => {
    switch (body.type) {
      case "announce":
      case "result": {
        directory.merge(parseRecords(body.records), now());
        if (body.type === "result" && typeof body.nonce === "string") {
          pendingSearches.get(body.nonce)?.();
        }
        return;
      }
      case "sync": {
        const theirDigest = parseDigest(body.digest);
        void (async () => {
          await announce(senderId, missingFrom(theirDigest));
          if (body.wantBack === true) {
            await post(senderId, { type: "sync", digest: digest(), wantBack: false });
          }
        })();
        return;
      }
      case "query": {
        if (typeof body.nonce !== "string" || typeof body.query !== "string" ||
          body.query.length > MAX_QUERY_LENGTH || body.nonce.length > 64) {
          throw new Error("Directory query is invalid");
        }
        const records = directory.search(body.query, now()).slice(0, RECORDS_PER_MESSAGE);
        void post(senderId, { type: "result", nonce: body.nonce, records });
        return;
      }
      default:
        throw new Error("Unknown directory message type");
    }
  };

  const runRound = async (): Promise<void> => {
    publishSelf();
    directory.prune(now());
    const candidates = contacts.list().filter((contact) => {
      const remaining = skipRounds.get(contact.publicIdentity.id) ?? 0;
      if (remaining > 0) {
        skipRounds.set(contact.publicIdentity.id, remaining - 1);
        return false;
      }
      return true;
    });
    for (let index = candidates.length - 1; index > 0; index -= 1) {
      const swap = randomBytes(4).readUInt32BE() % (index + 1);
      [candidates[index], candidates[swap]] = [candidates[swap]!, candidates[index]!];
    }
    await Promise.all(
      candidates.slice(0, fanout).map(async (contact) => {
        const status = await post(contact.publicIdentity.id, {
          type: "sync",
          digest: digest(),
          wantBack: true
        });
        // A queued sync will be delivered on reconnect; don't pile up more.
        if (status === "queued") {
          skipRounds.set(contact.publicIdentity.id, SKIP_ROUNDS_AFTER_QUEUED);
        }
      })
    );
  };

  const round = (): Promise<void> => {
    rounding ??= runRound().finally(() => {
      rounding = undefined;
    });
    return rounding;
  };

  const senderWindows = new Map<string, number[]>();
  const withinRateLimit = (senderId: string): boolean => {
    const time = Date.now();
    const recent = (senderWindows.get(senderId) ?? []).filter((at) => at > time - 60_000);
    if (recent.length >= MAX_MESSAGES_PER_SENDER_PER_MINUTE) {
      senderWindows.set(senderId, recent);
      return false;
    }
    recent.push(time);
    senderWindows.set(senderId, recent);
    return true;
  };

  return {
    handle(senderId, plaintext) {
      if (plaintext.length < DIRECTORY_MESSAGE_PREFIX.length ||
        Buffer.from(plaintext.subarray(0, DIRECTORY_MESSAGE_PREFIX.length)).toString() !==
          DIRECTORY_MESSAGE_PREFIX) {
        return false;
      }
      if (!withinRateLimit(senderId)) {
        onError(new Error(`Directory gossip from ${senderId} exceeded the rate limit`));
        return true;
      }
      try {
        if (plaintext.length > MAX_MESSAGE_BYTES) {
          throw new Error("Directory message is too large");
        }
        const body: unknown = JSON.parse(
          Buffer.from(plaintext.subarray(DIRECTORY_MESSAGE_PREFIX.length)).toString()
        );
        if (typeof body !== "object" || body === null || Array.isArray(body)) {
          throw new Error("Directory message is malformed");
        }
        process(senderId, body as Record<string, unknown>);
      } catch (error) {
        onError(error instanceof Error ? error : new Error(String(error)));
      }
      return true;
    },
    round,
    async search(query, searchOptions = {}) {
      const timeoutMs = searchOptions.timeoutMs ?? 5_000;
      if (pendingSearches.size >= MAX_PENDING_SEARCHES) {
        throw new Error("Too many directory searches in flight");
      }
      const targets = contacts.list();
      if (targets.length > 0 && timeoutMs > 0) {
        const nonce = randomBytes(12).toString("base64url");
        let remaining = targets.length;
        await new Promise<void>((resolve) => {
          const finish = (): void => {
            clearTimeout(deadline);
            pendingSearches.delete(nonce);
            resolve();
          };
          const deadline = setTimeout(finish, timeoutMs);
          pendingSearches.set(nonce, () => {
            remaining -= 1;
            if (remaining <= 0) {
              finish();
            }
          });
          for (const contact of targets) {
            void post(contact.publicIdentity.id, { type: "query", nonce, query });
          }
        });
      }
      return directory.search(query, now());
    },
    start() {
      if (timer !== undefined || stopped) {
        return;
      }
      timer = setInterval(() => {
        round().catch((error: unknown) => {
          onError(error instanceof Error ? error : new Error(String(error)));
        });
      }, intervalMs);
      timer.unref();
      round().catch((error: unknown) => {
        onError(error instanceof Error ? error : new Error(String(error)));
      });
    },
    stop() {
      stopped = true;
      if (timer !== undefined) {
        clearInterval(timer);
        timer = undefined;
      }
    }
  };
}
