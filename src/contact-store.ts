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
  readonly relay?: boolean;
  readonly endpoint?: TransportEndpoint;
  readonly metrics?: Partial<RouteMetrics>;
}

export interface ContactOptions {
  readonly relay?: boolean;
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

export interface ContactStore {
  readonly filePath: string;
  add(label: string, publicIdentity: PublicIdentity, options?: ContactOptions): Contact;
  setRelay(label: string, relay: boolean): boolean;
  setEndpoint(label: string, endpoint?: TransportEndpoint): boolean;
  setMetrics(label: string, metrics: Partial<RouteMetrics>): boolean;
  remove(label: string): boolean;
  get(label: string): Contact | undefined;
  getById(id: string): Contact | undefined;
  list(): readonly Contact[];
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
      "relay" in item && typeof item.relay !== "boolean" ||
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
      ...("relay" in item && item.relay === true ? { relay: true } : {}),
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

  return {
    filePath,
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
        ...(options.relay === true ? { relay: true } : {}),
        ...(options.endpoint === undefined
          ? {}
          : { endpoint: structuredClone(options.endpoint) }),
        ...(metrics === undefined ? {} : { metrics })
      };
      persist([...contacts, contact]);
      return contact;
    },
    setRelay(label, relay) {
      const key = labelKey(label);
      const existing = contacts.find((contact) => labelKey(contact.label) === key);
      if (existing === undefined || (existing.relay === true) === relay) {
        return false;
      }

      const nextContacts = contacts.map((contact) => {
        if (labelKey(contact.label) !== key) {
          return contact;
        }
        return relay
          ? { ...contact, relay: true }
          : {
              label: contact.label,
              publicIdentity: contact.publicIdentity,
              ...(contact.endpoint === undefined
                ? {}
                : { endpoint: structuredClone(contact.endpoint) }),
              ...(contact.metrics === undefined
                ? {}
                : { metrics: { ...contact.metrics } })
            };
      });
      persist(nextContacts);
      return true;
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
      const next = contacts.filter((contact) => labelKey(contact.label) !== key);
      if (next.length === contacts.length) {
        return false;
      }
      persist(next);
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
