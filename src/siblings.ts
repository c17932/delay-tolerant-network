import { existsSync, readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";
import type { Identity, MessageEnvelope } from "./index.js";
import type { MessageInbox } from "./inbox.js";
import {
  MAX_SYNC_ENVELOPES,
  sendLocalHello,
  type PeerHint,
  type SyncPayload
} from "./local-transport.js";
import {
  isTransportEndpoint,
  localAddressFromEndpoint,
  type LocalAddress,
  type TransportEndpoint
} from "./transport-types.js";

/**
 * Other devices running the same identity. Anyone who completes the handshake
 * with this identity's keys is the user, so siblings are trusted outright and
 * simply pull each other's inbox history.
 */
export interface SiblingSync {
  /** Remembers a sibling's address; true when it was not known before. */
  add(endpoint: TransportEndpoint | undefined): boolean;
  list(): readonly TransportEndpoint[];
  /** Introductions for the siblings we know, to share with another sibling. */
  hints(): readonly PeerHint[];
  /** Adopts sibling addresses reported by a verified sibling. */
  learnHints(hints: readonly PeerHint[]): void;
  /** Answers a sibling's pull with the next batch of stored messages. */
  serve(since: number): SyncPayload;
  /** Pulls missing messages from one sibling; returns how many were new. */
  pull(address: LocalAddress): Promise<number>;
  /** Pulls from every known sibling; unreachable ones are retried next time. */
  pullAll(): Promise<number>;
}

export interface SiblingSyncOptions {
  readonly identity: Identity;
  readonly filePath: string;
  readonly inbox: MessageInbox;
  readonly selfEndpoint?: () => TransportEndpoint | undefined;
  /** Stores a synced envelope; returns true when it was new. */
  readonly accept: (envelope: MessageEnvelope) => boolean;
  readonly onError: (error: Error) => void;
  readonly maxSiblings?: number;
}

interface SiblingRecord {
  readonly endpoint: TransportEndpoint;
  cursor: number;
}

const BATCH_BYTES = 400 * 1024;
const MAX_ROUNDS = 256;

function siblingKey(address: LocalAddress): string {
  return `${address.host}:${address.port}`;
}

function loadSiblings(filePath: string): Map<string, SiblingRecord> {
  const siblings = new Map<string, SiblingRecord>();
  if (!existsSync(filePath)) {
    return siblings;
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("siblings" in value) ||
    !Array.isArray(value.siblings)
  ) {
    throw new Error("Sibling list has an invalid format");
  }
  for (const item of value.siblings as unknown[]) {
    if (
      typeof item !== "object" ||
      item === null ||
      !("endpoint" in item) ||
      !isTransportEndpoint(item.endpoint) ||
      !("cursor" in item) ||
      typeof item.cursor !== "number"
    ) {
      throw new Error("Sibling list contains an invalid entry");
    }
    const address = localAddressFromEndpoint(item.endpoint);
    if (address !== undefined) {
      siblings.set(siblingKey(address), { endpoint: item.endpoint, cursor: item.cursor });
    }
  }
  return siblings;
}

export function createSiblingSync(options: SiblingSyncOptions): SiblingSync {
  const { identity, inbox, onError } = options;
  const maxSiblings = options.maxSiblings ?? 16;
  const siblings = loadSiblings(options.filePath);

  const persist = (): void => {
    writeFileAtomically(
      options.filePath,
      JSON.stringify({
        version: 1,
        siblings: [...siblings.values()].map(({ endpoint, cursor }) => ({ endpoint, cursor }))
      }, null, 2)
    );
  };

  const isSelf = (address: LocalAddress): boolean => {
    const own = options.selfEndpoint?.();
    const ownAddress = own === undefined ? undefined : localAddressFromEndpoint(own);
    return ownAddress !== undefined && siblingKey(ownAddress) === siblingKey(address);
  };

  const add = (endpoint: TransportEndpoint | undefined): boolean => {
    const address = endpoint === undefined ? undefined : localAddressFromEndpoint(endpoint);
    if (endpoint === undefined || address === undefined || isSelf(address)) {
      return false;
    }
    const key = siblingKey(address);
    if (siblings.has(key) || siblings.size >= maxSiblings) {
      return false;
    }
    siblings.set(key, { endpoint, cursor: 0 });
    persist();
    return true;
  };

  const pull = async (address: LocalAddress): Promise<number> => {
    const key = siblingKey(address);
    let fresh = 0;
    for (let round = 0; round < MAX_ROUNDS; round += 1) {
      const sibling = siblings.get(key);
      const own = options.selfEndpoint?.();
      const result = await sendLocalHello(
        address,
        {
          ...(own === undefined ? {} : { endpoint: own }),
          peers: manager.hints(),
          sync: { since: sibling?.cursor ?? 0 }
        },
        identity,
        identity.publicIdentity.id
      );
      manager.learnHints(result.hello.peers);
      const sync = result.hello.sync;
      if (sync === undefined) {
        break;
      }
      for (const envelope of sync.envelopes ?? []) {
        try {
          if (options.accept(envelope)) {
            fresh += 1;
          }
        } catch (error) {
          onError(error instanceof Error ? error : new Error(String(error)));
        }
      }
      if (sibling !== undefined && sync.until !== undefined && sync.until > sibling.cursor) {
        sibling.cursor = sync.until;
        persist();
      }
      if (sync.more !== true) {
        break;
      }
    }
    return fresh;
  };

  const manager: SiblingSync = {
    add,
    list: () => [...siblings.values()].map((sibling) => sibling.endpoint),
    hints: () => [...siblings.values()].map((sibling) => ({
      identity: identity.publicIdentity,
      endpoint: sibling.endpoint
    })),
    learnHints(hints) {
      for (const hint of hints) {
        if (hint.identity.id === identity.publicIdentity.id) {
          add(hint.endpoint);
        }
      }
    },
    serve(since) {
      const envelopes: MessageEnvelope[] = [];
      let bytes = 0;
      let until = since;
      let more = false;
      for (const record of inbox.entries()) {
        if (record.receivedAt <= since) {
          continue;
        }
        const envelope: MessageEnvelope = {
          ...record.envelope,
          senderIdentity: record.senderIdentity
        };
        const size = Buffer.byteLength(JSON.stringify(envelope));
        if (
          envelopes.length >= MAX_SYNC_ENVELOPES ||
          envelopes.length > 0 && bytes + size > BATCH_BYTES
        ) {
          more = true;
          break;
        }
        until = record.receivedAt;
        if (size <= BATCH_BYTES) {
          envelopes.push(envelope);
          bytes += size;
        }
      }
      return { envelopes, until, more };
    },
    pull,
    async pullAll() {
      let fresh = 0;
      for (const sibling of [...siblings.values()]) {
        const address = localAddressFromEndpoint(sibling.endpoint);
        if (address === undefined) {
          continue;
        }
        try {
          fresh += await pull(address);
        } catch {
          // Sibling offline; delay tolerance means we ask again later.
        }
      }
      return fresh;
    }
  };
  return manager;
}
