import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";
import type { ContactStore } from "./contact-store.js";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import type { MessageInbox } from "./inbox.js";
import {
  MAX_SYNC_DROPS,
  MAX_SYNC_ENVELOPES,
  sendLocalHello,
  type SyncPayload
} from "./local-transport.js";
import type { RouteMetrics } from "./routing.js";
import {
  localAddressFromEndpoint,
  type LocalAddress,
  type TransportEndpoint
} from "./transport-types.js";

/**
 * Long-term store-and-forward. Everything an identity owns (received messages
 * and its self-sealed ledger) is replicated, still encrypted, onto other
 * nodes so the identity can fetch it back with nothing but its keys, until it
 * deletes it. Storage is an economy: a node holds data for a peer in
 * proportion to what that peer holds for it, plus a small free allowance.
 */
export interface VaultOptions {
  readonly identity: Identity;
  readonly filePath: string;
  readonly inbox: MessageInbox;
  readonly contacts: ContactStore;
  readonly selfEndpoint?: () => TransportEndpoint | undefined;
  /** Stores a fetched envelope; returns true when it was new. */
  readonly accept: (envelope: MessageEnvelope) => boolean;
  readonly onError: (error: Error) => void;
  /** Copies kept out on the network for each blob. Default 3. */
  readonly replicas?: number;
  /** Free bytes any peer may store with us. Default 8 MiB. */
  readonly baseQuotaBytes?: number;
  /** Extra bytes a peer may store per byte we store with them. Default 1. */
  readonly reciprocity?: number;
  /** Most bytes we hold for others in total. Default 256 MiB. */
  readonly capacityBytes?: number;
  /** Most peers contacted per replication round. Default 6. */
  readonly peersPerRound?: number;
  readonly now?: () => number;
}

export interface PeerAccount {
  readonly peerId: string;
  /** Bytes we hold for them. */
  readonly heldForThem: number;
  /** Bytes of ours they hold. */
  readonly heldByThem: number;
  /** Smoothed measured throughput to them, bytes per second. */
  readonly bytesPerSecond: number;
  /** Fraction of exchanges that succeeded, softened for new peers. */
  readonly reliability: number;
  /** Placement score; higher is preferred. */
  readonly score: number;
}

export interface EconomyReport {
  readonly replicasWanted: number;
  readonly blobs: number;
  /** Blobs with every wanted copy placed. */
  readonly fullyReplicated: number;
  /** Bytes of our data out on the network, counting every copy. */
  readonly storedOutBytes: number;
  /** Bytes we hold for others, against capacity. */
  readonly heldBytes: number;
  readonly capacityBytes: number;
  readonly peers: readonly PeerAccount[];
}

export interface Vault {
  /** Answers a peer's vault request: serves their blobs and stores what they send. */
  hold(peer: PublicIdentity, request: SyncPayload): SyncPayload;
  /** One replication round: place missing copies and deliver pending deletions. */
  replicate(): Promise<void>;
  /**
   * Fetches what the node at this address holds for this identity: only what is
   * new since last time, or everything with `full`. Returns how many were new.
   */
  pull(address: LocalAddress, peerId: string, options?: { readonly full?: boolean }): Promise<number>;
  /** Stops keeping a deleted message out on the network. */
  release(envelope: MessageEnvelope): void;
  economy(): EconomyReport;
}

interface HeldBlob {
  readonly owner: string;
  readonly envelope?: MessageEnvelope;
  readonly size: number;
  readonly seq: number;
}

interface PeerStats {
  bytesPerSecond: number;
  exchanges: number;
  failures: number;
  cursor: number;
}

interface VaultState {
  seq: number;
  held: Record<string, HeldBlob>;
  placements: Record<string, { size: number; peers: string[] }>;
  pendingDrops: Record<string, string[]>;
  peers: Record<string, PeerStats>;
}

const BATCH_BYTES = 400 * 1024;
const MAX_ROUNDS = 64;
const MAX_TOMBSTONES = 20_000;
const EMA_WEIGHT = 0.3;

export function blobId(envelope: Pick<MessageEnvelope, "signature">): string {
  return createHash("sha256").update(envelope.signature).digest("hex").slice(0, 32);
}

function sizeOf(envelope: MessageEnvelope): number {
  return Buffer.byteLength(JSON.stringify(envelope));
}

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

function loadState(filePath: string): VaultState {
  const empty: VaultState = { seq: 0, held: {}, placements: {}, pendingDrops: {}, peers: {} };
  if (!existsSync(filePath)) {
    return empty;
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" || value === null ||
    !("version" in value) || value.version !== 1
  ) {
    throw new Error("Vault has an invalid format");
  }
  const record = value as Record<string, unknown>;
  const object = (item: unknown): Record<string, never> =>
    typeof item === "object" && item !== null && !Array.isArray(item)
      ? item as Record<string, never>
      : {};
  return {
    seq: typeof record.seq === "number" ? record.seq : 0,
    held: object(record.held),
    placements: object(record.placements),
    pendingDrops: object(record.pendingDrops),
    peers: object(record.peers)
  };
}

export function createVault(options: VaultOptions): Vault {
  const { identity, inbox, contacts, onError } = options;
  const selfId = identity.publicIdentity.id;
  const replicas = options.replicas ?? 3;
  const baseQuota = options.baseQuotaBytes ?? 8 * 1024 * 1024;
  const reciprocity = options.reciprocity ?? 1;
  const capacity = options.capacityBytes ?? 256 * 1024 * 1024;
  const peersPerRound = options.peersPerRound ?? 6;
  const now = options.now ?? Date.now;
  if (
    !Number.isInteger(replicas) || replicas < 0 ||
    !Number.isFinite(baseQuota) || baseQuota < 0 ||
    !Number.isFinite(reciprocity) || reciprocity < 0 ||
    !Number.isFinite(capacity) || capacity < 0 ||
    !Number.isInteger(peersPerRound) || peersPerRound < 1
  ) {
    throw new Error("Vault options are invalid");
  }
  const state = loadState(options.filePath);
  let replicating: Promise<void> | undefined;

  const persist = (): void => {
    writeFileAtomically(options.filePath, JSON.stringify({ version: 1, ...state }));
  };

  const statsFor = (peerId: string): PeerStats => {
    state.peers[peerId] ??= { bytesPerSecond: 0, exchanges: 0, failures: 0, cursor: 0 };
    return state.peers[peerId]!;
  };

  const heldFor = (owner: string): number => {
    let total = 0;
    for (const blob of Object.values(state.held)) {
      if (blob.owner === owner && blob.envelope !== undefined) {
        total += blob.size;
      }
    }
    return total;
  };
  const heldTotal = (): number => {
    let total = 0;
    for (const blob of Object.values(state.held)) {
      total += blob.envelope === undefined ? 0 : blob.size;
    }
    return total;
  };
  const heldBy = (peerId: string): number => {
    let total = 0;
    for (const placement of Object.values(state.placements)) {
      if (placement.peers.includes(peerId)) {
        total += placement.size;
      }
    }
    return total;
  };

  const reliability = (peerId: string): number => {
    const stats = state.peers[peerId];
    return stats === undefined ? 0.5 : (stats.exchanges - stats.failures + 1) / (stats.exchanges + 2);
  };

  const score = (peerId: string, metrics?: Partial<RouteMetrics>): number => {
    const stats = state.peers[peerId];
    const speed = 1 + Math.log10(1 + (stats?.bytesPerSecond ?? 0));
    const latency = 1 + (metrics?.latencyMs ?? 0) / 1000;
    const carbon = 1 + (metrics?.carbonGramsPerMb ?? 0) / 10;
    const load = 1 + (metrics?.load ?? 0);
    return reliability(peerId) * (metrics?.successRate ?? 1) * speed / (latency * carbon * load);
  };

  const prune = (): void => {
    const tombstones = Object.entries(state.held)
      .filter(([, blob]) => blob.envelope === undefined)
      .sort((a, b) => a[1].seq - b[1].seq);
    for (const [id] of tombstones.slice(0, Math.max(0, tombstones.length - MAX_TOMBSTONES))) {
      delete state.held[id];
    }
  };

  const hold: Vault["hold"] = (peer, request) => {
    let changed = false;
    const reply: { envelopes?: MessageEnvelope[]; until?: number; more?: boolean; stored?: string[] } = {};

    // Serve before storing so a peer is never sent back what it just handed us.
    if (request.since !== undefined) {
      const envelopes: MessageEnvelope[] = [];
      let bytes = 0;
      let until = request.since;
      let more = false;
      const owned = Object.values(state.held)
        .filter((blob) => blob.owner === peer.id && blob.envelope !== undefined && blob.seq > request.since!)
        .sort((a, b) => a.seq - b.seq);
      for (const blob of owned) {
        if (
          envelopes.length >= MAX_SYNC_ENVELOPES ||
          envelopes.length > 0 && bytes + blob.size > BATCH_BYTES
        ) {
          more = true;
          break;
        }
        until = blob.seq;
        if (blob.size <= BATCH_BYTES) {
          envelopes.push(blob.envelope!);
          bytes += blob.size;
        }
      }
      reply.envelopes = envelopes;
      reply.until = more ? until : Math.max(until, state.seq);
      reply.more = more;
    }

    for (const id of (request.drop ?? []).slice(0, MAX_SYNC_DROPS)) {
      const blob = state.held[id];
      if (blob === undefined) {
        state.held[id] = { owner: peer.id, size: 0, seq: ++state.seq };
        changed = true;
      } else if (blob.owner === peer.id && blob.envelope !== undefined) {
        state.held[id] = { owner: peer.id, size: 0, seq: ++state.seq };
        changed = true;
      }
    }

    if (request.put !== undefined) {
      const stored: string[] = [];
      let owned = heldFor(peer.id);
      let total = heldTotal();
      const allowance = baseQuota + heldBy(peer.id) * reciprocity;
      for (const envelope of request.put.slice(0, MAX_SYNC_ENVELOPES)) {
        if (!isEnvelope(envelope) || envelope.recipientId !== peer.id) {
          continue;
        }
        const id = blobId(envelope);
        const existing = state.held[id];
        if (existing !== undefined) {
          if (existing.owner === peer.id && existing.envelope !== undefined) {
            stored.push(id);
          }
          continue;
        }
        const size = sizeOf(envelope);
        if (size > BATCH_BYTES || owned + size > allowance || total + size > capacity) {
          continue;
        }
        state.held[id] = { owner: peer.id, envelope, size, seq: ++state.seq };
        owned += size;
        total += size;
        stored.push(id);
        changed = true;
      }
      reply.stored = stored;
      if (reply.until !== undefined && reply.more !== true) {
        reply.until = Math.max(reply.until, state.seq);
      }
    }

    if (changed) {
      prune();
      persist();
    }
    return reply;
  };

  const record = (peerId: string, bytes: number, startedAt: number, ok: boolean): void => {
    const stats = statsFor(peerId);
    stats.exchanges += 1;
    if (ok) {
      const seconds = Math.max(now() - startedAt, 1) / 1000;
      const rate = bytes / seconds;
      stats.bytesPerSecond = stats.bytesPerSecond === 0
        ? rate
        : stats.bytesPerSecond * (1 - EMA_WEIGHT) + rate * EMA_WEIGHT;
    } else {
      stats.failures += 1;
    }
  };

  const ownBlobs = (): Array<{ id: string; envelope: MessageEnvelope; size: number }> =>
    inbox.entries()
      .filter((entry) => entry.envelope.recipientId === selfId)
      .map((entry) => {
        const envelope: MessageEnvelope = { ...entry.envelope, senderIdentity: entry.senderIdentity };
        return { id: blobId(envelope), envelope, size: sizeOf(envelope) };
      });

  const exchange = async (
    address: LocalAddress,
    peerId: string | undefined,
    sync: SyncPayload
  ): Promise<SyncPayload | undefined> => {
    const endpoint = options.selfEndpoint?.();
    const result = await sendLocalHello(
      address,
      { ...(endpoint === undefined ? {} : { endpoint }), peers: [], sync },
      identity,
      peerId
    );
    return result.hello.sync;
  };

  const pull = async (
    address: LocalAddress,
    peerId: string,
    full: boolean
  ): Promise<number> => {
    const stats = statsFor(peerId);
    let cursor = full ? 0 : stats.cursor;
    let fresh = 0;
    for (let round = 0; round < MAX_ROUNDS; round += 1) {
      const startedAt = now();
      const reply = await exchange(address, peerId, { since: cursor });
      if (reply === undefined) {
        break;
      }
      let bytes = 0;
      for (const envelope of reply.envelopes ?? []) {
        bytes += sizeOf(envelope);
        try {
          if (envelope.recipientId !== selfId) {
            continue;
          }
          if (options.accept(envelope)) {
            fresh += 1;
          }
          const id = blobId(envelope);
          if (inbox.isRemoved(envelope)) {
            // The holder still has something we deleted: tell it to let go.
            const pending = state.pendingDrops[peerId] ??= [];
            if (!pending.includes(id)) {
              pending.push(id);
            }
          } else if (inbox.find(envelope) !== undefined) {
            const placement = state.placements[id] ??= { size: sizeOf(envelope), peers: [] };
            if (!placement.peers.includes(peerId)) {
              placement.peers.push(peerId);
            }
          }
        } catch (error) {
          onError(error instanceof Error ? error : new Error(String(error)));
        }
      }
      if (bytes > 0) {
        record(peerId, bytes, startedAt, true);
      }
      if (reply.until !== undefined && (full || reply.until > cursor)) {
        cursor = reply.until;
        stats.cursor = cursor;
      }
      persist();
      if (reply.more !== true) {
        break;
      }
    }
    return fresh;
  };

  const replicateOnce = async (): Promise<void> => {
    const blobs = ownBlobs();
    const live = new Set(blobs.map((blob) => blob.id));
    for (const id of Object.keys(state.placements)) {
      if (!live.has(id)) {
        delete state.placements[id];
      }
    }
    const candidates = contacts.list()
      .filter((contact) =>
        contact.publicIdentity.id !== selfId &&
        contact.endpoint !== undefined &&
        localAddressFromEndpoint(contact.endpoint) !== undefined
      )
      .map((contact) => ({ contact, rank: score(contact.publicIdentity.id, contact.metrics) }))
      .sort((a, b) => b.rank - a.rank)
      .slice(0, peersPerRound);

    for (const { contact } of candidates) {
      const peerId = contact.publicIdentity.id;
      const address = localAddressFromEndpoint(contact.endpoint!)!;
      const drops = (state.pendingDrops[peerId] ?? []).slice(0, MAX_SYNC_DROPS);
      const batch: typeof blobs = [];
      let bytes = 0;
      for (const blob of blobs) {
        const placement = state.placements[blob.id];
        if (
          (placement?.peers.length ?? 0) >= replicas ||
          placement?.peers.includes(peerId) === true ||
          blob.size > BATCH_BYTES
        ) {
          continue;
        }
        if (batch.length >= MAX_SYNC_ENVELOPES || bytes + blob.size > BATCH_BYTES) {
          break;
        }
        batch.push(blob);
        bytes += blob.size;
      }
      if (batch.length === 0 && drops.length === 0) {
        continue;
      }
      const startedAt = now();
      try {
        const reply = await exchange(address, peerId, {
          ...(batch.length === 0 ? {} : { put: batch.map((blob) => blob.envelope) }),
          ...(drops.length === 0 ? {} : { drop: drops })
        });
        record(peerId, bytes, startedAt, true);
        for (const id of reply?.stored ?? []) {
          const blob = batch.find((item) => item.id === id);
          if (blob === undefined) {
            continue;
          }
          const placement = state.placements[id] ??= { size: blob.size, peers: [] };
          if (!placement.peers.includes(peerId)) {
            placement.peers.push(peerId);
          }
        }
        if (drops.length > 0) {
          state.pendingDrops[peerId] = (state.pendingDrops[peerId] ?? []).filter((id) => !drops.includes(id));
          if (state.pendingDrops[peerId]!.length === 0) {
            delete state.pendingDrops[peerId];
          }
        }
      } catch {
        record(peerId, 0, startedAt, false);
      }
      persist();
    }
  };

  return {
    hold,
    replicate() {
      replicating ??= replicateOnce().finally(() => {
        replicating = undefined;
      });
      return replicating;
    },
    pull: (address, peerId, pullOptions = {}) => pull(address, peerId, pullOptions.full === true),
    release(envelope) {
      const id = blobId(envelope);
      const placement = state.placements[id];
      if (placement === undefined) {
        return;
      }
      for (const peerId of placement.peers) {
        const pending = state.pendingDrops[peerId] ??= [];
        if (!pending.includes(id)) {
          pending.push(id);
        }
      }
      delete state.placements[id];
      persist();
    },
    economy() {
      const blobs = ownBlobs();
      const peerIds = new Set<string>([
        ...Object.keys(state.peers),
        ...Object.values(state.held).map((blob) => blob.owner),
        ...Object.values(state.placements).flatMap((placement) => placement.peers)
      ]);
      const peers: PeerAccount[] = [...peerIds].map((peerId) => ({
        peerId,
        heldForThem: heldFor(peerId),
        heldByThem: heldBy(peerId),
        bytesPerSecond: Math.round(state.peers[peerId]?.bytesPerSecond ?? 0),
        reliability: reliability(peerId),
        score: score(peerId, contacts.getById(peerId)?.metrics)
      })).sort((a, b) => b.score - a.score);
      let storedOut = 0;
      for (const placement of Object.values(state.placements)) {
        storedOut += placement.size * placement.peers.length;
      }
      return {
        replicasWanted: replicas,
        blobs: blobs.length,
        fullyReplicated: blobs.filter((blob) =>
          (state.placements[blob.id]?.peers.length ?? 0) >= replicas
        ).length,
        storedOutBytes: storedOut,
        heldBytes: heldTotal(),
        capacityBytes: capacity,
        peers
      };
    }
  };
}
