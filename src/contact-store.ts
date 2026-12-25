import { existsSync, readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { writeFileAtomically } from "./atomic-write.js";
import type { PublicIdentity } from "./index.js";
import type { RouteMetrics } from "./routing.js";
import { isTransportEndpoint, type TransportEndpoint } from "./transport-types.js";
import { validatePublicIdentity } from "./index.js";

export interface Contact {
  readonly label: string;
  readonly publicIdentity: PublicIdentity;
  readonly endpoint?: TransportEndpoint;
  readonly metrics?: Partial<RouteMetrics>;
  /** Set when the node picked this peer up itself rather than being told to bookmark it. */
  readonly learned?: boolean;
  readonly lastSeenAt?: number;
}

export interface ContactOptions {
  readonly endpoint?: TransportEndpoint;
  readonly metrics?: Partial<RouteMetrics>;
}

interface StoredContacts {
  readonly version: 1;
  readonly contacts: readonly Contact[];
}

type MutableRouteMetrics = {
  -readonly [Key in keyof RouteMetrics]?: RouteMetrics[Key];
};

const LAST_SEEN_RESOLUTION_MS = 60_000;

export interface ContactStore {
  readonly filePath: string;
  add(label: string, publicIdentity: PublicIdentity, options?: ContactOptions): Contact;
  learn(
    publicIdentity: PublicIdentity,
    options?: { readonly endpoint?: TransportEndpoint; readonly now?: number }
  ): Contact;
  forgetLearned(lastSeenBefore: number): readonly Contact[];
  /** Promotes a met peer (by label or identity ID) to a permanent bookmark, optionally renaming it. */
  keep(labelOrId: string, newLabel?: string): Contact | undefined;
  setEndpoint(label: string, endpoint?: TransportEndpoint): boolean;
  setMetrics(label: string, metrics: Partial<RouteMetrics>): boolean;
  remove(label: string): boolean;
  get(label: string): Contact | undefined;
  getById(id: string): Contact | undefined;
  list(): readonly Contact[];
  /** Called after a bookmark is added, kept or removed; not for learned peers or metrics. */
  onBookmarkChange(listener: (change: BookmarkChange) => void): () => void;
}

export interface BookmarkChange {
  readonly kind: "kept" | "removed";
  readonly contact: Contact;
}

function normalizeLabel(label: string): string {
  const normalized = label.trim();
  if (normalized.length === 0) {
    throw new Error("Contact label must not be empty");
  }
  if (normalized.length > 128) {
    throw new Error("Contact label is too long");
  }
  return normalized;
}

function labelKey(label: string): string {
  return normalizeLabel(label).toLocaleLowerCase();
}

function normalizeMetrics(value: unknown): Partial<RouteMetrics> {
  const keys = ["latencyMs", "successRate", "load", "carbonGramsPerMb"] as const;
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).length === 0 ||
    Object.keys(value).some((key) => !keys.includes(key as typeof keys[number]))
  ) {
    throw new Error("Contact route metrics are invalid");
  }

  const record = value as Record<string, unknown>;
  const metrics: MutableRouteMetrics = {};
  for (const key of keys) {
    if (!(key in record)) {
      continue;
    }
    const metric = record[key];
    if (typeof metric !== "number" || !Number.isFinite(metric)) {
      throw new Error("Contact route metrics are invalid");
    }
    if (
      key === "latencyMs" && (metric < 0 || metric > 60_000) ||
      key === "successRate" && (metric < 0 || metric > 1) ||
      key === "load" && (metric < 0 || metric > 1) ||
      key === "carbonGramsPerMb" && (metric < 0 || metric > 1_000)
    ) {
      throw new Error("Contact route metrics are outside supported bounds");
    }
    metrics[key] = metric;
  }
  return metrics;
}

export function loadContacts(filePath: string): readonly Contact[] {
  if (!existsSync(filePath)) {
    return [];
  }

  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("contacts" in value) ||
    !Array.isArray(value.contacts)
  ) {
    throw new Error("Contact store has an invalid format");
  }

  const contacts: Contact[] = [];
  const labels = new Set<string>();
  const identities = new Set<string>();
  for (const item of value.contacts) {
    if (
      typeof item !== "object" ||
      item === null ||
      !("label" in item) ||
      typeof item.label !== "string" ||
      !("publicIdentity" in item) ||
      typeof item.publicIdentity !== "object" ||
      item.publicIdentity === null ||
      "learned" in item && typeof item.learned !== "boolean" ||
      "lastSeenAt" in item && !Number.isFinite(item.lastSeenAt) ||
      "endpoint" in item && !isTransportEndpoint(item.endpoint) ||
      "metrics" in item && item.metrics !== undefined &&
        (typeof item.metrics !== "object" || item.metrics === null)
    ) {
      throw new Error("Contact store contains an invalid contact");
    }

    const identity = item.publicIdentity as PublicIdentity;
    validatePublicIdentity(identity);
    const label = normalizeLabel(item.label);
    const key = labelKey(label);
    if (labels.has(key)) {
      throw new Error("Contact store contains duplicate labels");
    }
    if (identities.has(identity.id)) {
      throw new Error("Contact store contains duplicate identities");
    }
    labels.add(key);
    identities.add(identity.id);
    contacts.push({
      label,
      publicIdentity: identity,
      ...("learned" in item && item.learned === true ? { learned: true } : {}),
      ...("lastSeenAt" in item ? { lastSeenAt: item.lastSeenAt as number } : {}),
      ...("endpoint" in item && isTransportEndpoint(item.endpoint)
        ? { endpoint: structuredClone(item.endpoint) }
        : {}),
      ...("metrics" in item && item.metrics !== undefined
        ? { metrics: normalizeMetrics(item.metrics) }
        : {})
    });
  }

  return contacts;
}

export function saveContacts(filePath: string, contacts: readonly Contact[]): void {
  const stored: StoredContacts = { version: 1, contacts };
  writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
}

export function createContactStore(filePath: string): ContactStore {
  let contacts = [...loadContacts(filePath)];

  const persist = (nextContacts: readonly Contact[]): void => {
    saveContacts(filePath, nextContacts);
    contacts = [...nextContacts];
  };

  const listeners = new Set<(change: BookmarkChange) => void>();
  const emit = (change: BookmarkChange): void => {
    for (const listener of listeners) {
      listener(change);
    }
  };
  return {
    filePath,
    onBookmarkChange(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    add(label, publicIdentity, options = {}) {
      const normalizedLabel = normalizeLabel(label);
      validatePublicIdentity(publicIdentity);
      if (options.endpoint !== undefined && !isTransportEndpoint(options.endpoint)) {
        throw new Error("Contact route endpoint is invalid");
      }
      const metrics = options.metrics === undefined
        ? undefined
        : normalizeMetrics(options.metrics);
      const key = labelKey(normalizedLabel);
      if (contacts.some((contact) => labelKey(contact.label) === key)) {
        throw new Error("A contact with this label already exists");
      }
      if (contacts.some((contact) => contact.publicIdentity.id === publicIdentity.id)) {
        throw new Error("This identity is already bookmarked");
      }

      const contact: Contact = {
        label: normalizedLabel,
        publicIdentity,
        ...(options.endpoint === undefined
          ? {}
          : { endpoint: structuredClone(options.endpoint) }),
        ...(metrics === undefined ? {} : { metrics })
      };
      persist([...contacts, contact]);
      emit({ kind: "kept", contact });
      return contact;
    },
    learn(publicIdentity, options = {}) {
      validatePublicIdentity(publicIdentity);
      if (options.endpoint !== undefined && !isTransportEndpoint(options.endpoint)) {
        throw new Error("Contact route endpoint is invalid");
      }
      const time = options.now ?? Date.now();
      const existing = contacts.find((contact) => contact.publicIdentity.id === publicIdentity.id);
      if (existing !== undefined) {
        const endpointChanged = options.endpoint !== undefined && (
          existing.endpoint === undefined ||
          existing.learned === true && !isDeepStrictEqual(existing.endpoint, options.endpoint)
        );
        const stale = existing.lastSeenAt === undefined ||
          time - existing.lastSeenAt >= LAST_SEEN_RESOLUTION_MS;
        if (!endpointChanged && !stale) {
          return existing;
        }
        const updated: Contact = {
          ...existing,
          lastSeenAt: time,
          ...(endpointChanged ? { endpoint: structuredClone(options.endpoint!) } : {})
        };
        persist(contacts.map((contact) => contact === existing ? updated : contact));
        return updated;
      }
      let length = 12;
      while (
        length < publicIdentity.id.length &&
        contacts.some((contact) => labelKey(contact.label) === `peer-${publicIdentity.id.slice(0, length)}`)
      ) {
        length += 4;
      }
      const contact: Contact = {
        label: `peer-${publicIdentity.id.slice(0, length)}`,
        publicIdentity,
        learned: true,
        lastSeenAt: time,
        ...(options.endpoint === undefined
          ? {}
          : { endpoint: structuredClone(options.endpoint) })
      };
      persist([...contacts, contact]);
      return contact;
    },
    keep(labelOrId, newLabel) {
      const existing = contacts.find((contact) =>
        contact.publicIdentity.id === labelOrId || labelKey(contact.label) === labelKey(labelOrId)
      );
      if (existing === undefined) {
        return undefined;
      }
      const label = newLabel === undefined ? existing.label : normalizeLabel(newLabel);
      if (
        labelKey(label) !== labelKey(existing.label) &&
        contacts.some((contact) => labelKey(contact.label) === labelKey(label))
      ) {
        throw new Error("A contact with this label already exists");
      }
      const { learned: _learned, ...rest } = existing;
      const kept: Contact = { ...rest, label };
      persist(contacts.map((contact) => contact === existing ? kept : contact));
      emit({ kind: "kept", contact: kept });
      return kept;
    },
    forgetLearned(lastSeenBefore) {
      const forgotten = contacts.filter((contact) =>
        contact.learned === true && (contact.lastSeenAt ?? 0) < lastSeenBefore
      );
      if (forgotten.length > 0) {
        persist(contacts.filter((contact) => !forgotten.includes(contact)));
      }
      return forgotten;
    },
    setMetrics(label, metrics) {
      const key = labelKey(label);
      const existing = contacts.find((contact) => labelKey(contact.label) === key);
      if (existing === undefined) {
        return false;
      }
      const updatedMetrics = { ...existing.metrics, ...normalizeMetrics(metrics) };
      if (
        Object.keys(updatedMetrics).every((metric) =>
          existing.metrics?.[metric as keyof RouteMetrics] ===
          updatedMetrics[metric as keyof RouteMetrics]
        )
      ) {
        return false;
      }
      const nextContacts = contacts.map((contact) =>
        labelKey(contact.label) === key
          ? { ...contact, metrics: updatedMetrics }
          : contact
      );
      persist(nextContacts);
      return true;
    },
    setEndpoint(label, endpoint) {
      const key = labelKey(label);
      const existing = contacts.find((contact) => labelKey(contact.label) === key);
      if (existing === undefined) {
        return false;
      }
      if (endpoint !== undefined && !isTransportEndpoint(endpoint)) {
        throw new Error("Contact route endpoint is invalid");
      }
      if (
        endpoint === undefined && existing.endpoint === undefined ||
        endpoint !== undefined &&
        existing.endpoint !== undefined &&
        isDeepStrictEqual(existing.endpoint, endpoint)
      ) {
        return false;
      }

      const nextContacts = contacts.map((contact) => {
        if (labelKey(contact.label) !== key) {
          return contact;
        }
        const { endpoint: _existingEndpoint, ...withoutEndpoint } = contact;
        return endpoint === undefined
          ? withoutEndpoint
          : { ...withoutEndpoint, endpoint: structuredClone(endpoint) };
      });
      persist(nextContacts);
      return true;
    },
    remove(label) {
      const key = labelKey(label);
      const removed = contacts.find((contact) => labelKey(contact.label) === key);
      const next = contacts.filter((contact) => contact !== removed);
      if (removed === undefined) {
        return false;
      }
      persist(next);
      if (removed.learned !== true) {
        emit({ kind: "removed", contact: removed });
      }
      return true;
    },
    get(label) {
      const key = labelKey(label);
      return contacts.find((contact) => labelKey(contact.label) === key);
    },
    getById(id) {
      return contacts.find((contact) => contact.publicIdentity.id === id);
    },
    list() {
      return [...contacts];
    }
  };
}
