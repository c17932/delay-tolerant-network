import { createPublicKey, sign, verify } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";
import type { Identity, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";
import { isTransportEndpoint, type TransportEndpoint } from "./transport-types.js";

/**
 * A self-certifying statement signed by an identity: "this is me, this is my
 * handle, and these are the endpoints where I can currently be reached".
 * Anyone can relay or cache a record without being trusted, because the
 * signature is verified against the identity's own key. Records only help find
 * an identity; sending still requires bookmarking the contact.
 */
export interface IdentityRecord {
  readonly version: 1;
  readonly identity: PublicIdentity;
  readonly name?: string;
  readonly endpoints: readonly TransportEndpoint[];
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly signature: string;
}

export interface IdentityRecordOptions {
  readonly name?: string;
  readonly endpoints?: readonly TransportEndpoint[];
  readonly ttlMs?: number;
  readonly now?: number;
}

const MAX_NAME_LENGTH = 128;
const MAX_ENDPOINTS = 16;
const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_RECORDS = 10_000;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_ENDPOINT_BYTES = 512;

type UnsignedRecord = Omit<IdentityRecord, "signature">;

function payload(record: UnsignedRecord): Buffer {
  return Buffer.from(
    JSON.stringify([
      "delay-tolerant-network/identity-record/v1",
      record.identity,
      record.name ?? null,
      record.endpoints,
      record.issuedAt,
      record.expiresAt
    ])
  );
}

export function createIdentityRecord(
  identity: Identity,
  options: IdentityRecordOptions = {}
): IdentityRecord {
  const issuedAt = options.now ?? Date.now();
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_TTL_MS) {
    throw new Error("Identity record ttlMs must be between 1 and 30 days");
  }
  const unsigned: UnsignedRecord = {
    version: 1,
    identity: identity.publicIdentity,
    ...(options.name === undefined ? {} : { name: options.name.trim() }),
    endpoints: structuredClone([...(options.endpoints ?? [])]),
    issuedAt,
    expiresAt: issuedAt + ttlMs
  };
  assertShape(unsigned);
  return {
    ...unsigned,
    signature: sign(null, payload(unsigned), identity.signingPrivateKey).toString("base64url")
  };
}

function assertShape(record: UnsignedRecord): void {
  if (record.name !== undefined && (record.name.length === 0 || record.name.length > MAX_NAME_LENGTH)) {
    throw new Error("Identity record name must be 1-128 characters");
  }
  if (
    record.endpoints.length > MAX_ENDPOINTS ||
    !record.endpoints.every(isTransportEndpoint) ||
    record.endpoints.some((endpoint) => JSON.stringify(endpoint).length > MAX_ENDPOINT_BYTES)
  ) {
    throw new Error("Identity record has invalid endpoints");
  }
}

/** Throws unless the record is well-formed, unexpired, and signed by its identity. */
export function verifyIdentityRecord(record: IdentityRecord, now = Date.now()): void {
  if (
    typeof record !== "object" ||
    record === null ||
    record.version !== 1 ||
    typeof record.identity !== "object" ||
    record.identity === null ||
    typeof record.signature !== "string" ||
    !Array.isArray(record.endpoints) ||
    !Number.isInteger(record.issuedAt) ||
    !Number.isInteger(record.expiresAt) ||
    (record.name !== undefined && typeof record.name !== "string")
  ) {
    throw new Error("Identity record is malformed");
  }
  const { signature, ...unsigned } = record;
  if (unsigned.expiresAt <= unsigned.issuedAt || unsigned.expiresAt - unsigned.issuedAt > MAX_TTL_MS) {
    throw new Error("Identity record has an invalid lifetime");
  }
  if (unsigned.issuedAt > now + MAX_CLOCK_SKEW_MS) {
    throw new Error("Identity record is issued in the future");
  }
  if (unsigned.expiresAt <= now) {
    throw new Error("Identity record has expired");
  }
  assertShape(unsigned);
  validatePublicIdentity(record.identity);
  const key = createPublicKey({
    key: Buffer.from(record.identity.signingKey, "base64url"),
    format: "der",
    type: "spki"
  });
  if (!verify(null, payload(unsigned), key, Buffer.from(signature, "base64url"))) {
    throw new Error("Identity record signature is invalid");
  }
}

export interface DirectoryStore {
  readonly filePath: string;
  /** Verifies and stores a record; returns false if a newer one is already held. */
  put(record: IdentityRecord, now?: number): boolean;
  /** Stores every valid record; returns how many were accepted. */
  merge(records: readonly IdentityRecord[], now?: number): number;
  lookup(id: string, now?: number): IdentityRecord | undefined;
  /** Case-insensitive match on name substring or identity ID prefix. */
  search(query: string, now?: number): readonly IdentityRecord[];
  list(now?: number): readonly IdentityRecord[];
  prune(now?: number): number;
}

interface StoredDirectory {
  readonly version: 1;
  readonly records: readonly IdentityRecord[];
}

function load(filePath: string): IdentityRecord[] {
  if (!existsSync(filePath)) {
    return [];
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("records" in value) ||
    !Array.isArray(value.records)
  ) {
    throw new Error("Directory store has an invalid format");
  }
  const records = new Map<string, IdentityRecord>();
  for (const item of value.records as IdentityRecord[]) {
    // Expiry is applied at read time, so persisted records only need to be authentic.
    verifyIdentityRecord(item, item.issuedAt);
    records.set(item.identity.id, item);
  }
  return [...records.values()];
}

export function createDirectoryStore(filePath: string): DirectoryStore {
  const records = new Map(load(filePath).map((record) => [record.identity.id, record]));

  const persist = (): void => {
    const stored: StoredDirectory = { version: 1, records: [...records.values()] };
    writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
  };
  const live = (now: number): IdentityRecord[] =>
    [...records.values()].filter((record) => record.expiresAt > now);
  const insert = (record: IdentityRecord, now: number): boolean => {
    verifyIdentityRecord(record, now);
    const existing = records.get(record.identity.id);
    if (existing !== undefined && existing.expiresAt > now && existing.issuedAt >= record.issuedAt) {
      return false;
    }
    if (existing === undefined && records.size >= MAX_RECORDS) {
      for (const [id, candidate] of records) {
        if (candidate.expiresAt <= now) {
          records.delete(id);
        }
      }
      if (records.size >= MAX_RECORDS) {
        // Evict the record closest to expiry rather than refusing new identities.
        let victim: IdentityRecord | undefined;
        for (const candidate of records.values()) {
          if (victim === undefined || candidate.expiresAt < victim.expiresAt) {
            victim = candidate;
          }
        }
        if (victim === undefined || victim.expiresAt >= record.expiresAt) {
          throw new Error("Directory store is full");
        }
        records.delete(victim.identity.id);
      }
    }
    records.set(record.identity.id, record);
    return true;
  };

  return {
    filePath,
    put(record, now = Date.now()) {
      const accepted = insert(record, now);
      if (accepted) {
        persist();
      }
      return accepted;
    },
    merge(incoming, now = Date.now()) {
      let accepted = 0;
      for (const record of incoming) {
        try {
          if (insert(record, now)) {
            accepted += 1;
          }
        } catch {
          // Skip invalid or expired records from untrusted peers.
        }
      }
      if (accepted > 0) {
        persist();
      }
      return accepted;
    },
    lookup(id, now = Date.now()) {
      const record = records.get(id);
      return record !== undefined && record.expiresAt > now ? record : undefined;
    },
    search(query, now = Date.now()) {
      const needle = query.trim().toLocaleLowerCase();
      if (needle.length === 0) {
        return [];
      }
      return live(now).filter(
        (record) =>
          record.identity.id.toLocaleLowerCase().startsWith(needle) ||
          (record.name?.toLocaleLowerCase().includes(needle) ?? false)
      );
    },
    list: (now = Date.now()) => live(now),
    prune(now = Date.now()) {
      let removed = 0;
      for (const [id, record] of records) {
        if (record.expiresAt <= now) {
          records.delete(id);
          removed += 1;
        }
      }
      if (removed > 0) {
        persist();
      }
      return removed;
    }
  };
}
