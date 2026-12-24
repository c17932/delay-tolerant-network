import type { Contact, ContactStore } from "./contact-store.js";
import type { TransportEndpoint } from "./transport-types.js";
import {
  listenForPeers,
  validatePeerAdvertisement,
  type DiscoveryErrorHandler,
  type DiscoveryOptions,
  type PeerAdvertisement,
  type PeerDiscovery
} from "./peer-discovery.js";
import type { Identity, PublicIdentity } from "./index.js";
import type { Router, RouterRoute } from "./routing.js";

export interface TrustedRouteManagerOptions {
  readonly now?: () => number;
  readonly pruneIntervalMs?: number;
  /** Consulted for advertisers that are not yet contacts; applies the node's peer policy. */
  readonly admit?: (identity: PublicIdentity) => boolean;
}

export interface TrustedRouteManager {
  accept(advertisement: PeerAdvertisement): boolean;
  prune(): void;
  close(): void;
}

export interface TrustedPeerDiscovery extends PeerDiscovery {
  close(): Promise<void>;
}

function sameIdentity(
  a: PeerAdvertisement["identity"],
  b: PeerAdvertisement["identity"]
): boolean {
  return a.id === b.id &&
    a.signingKey === b.signingKey &&
    a.encryptionKey === b.encryptionKey &&
    a.encryptionKeyProof === b.encryptionKeyProof;
}

export function createTrustedRouteManager(
  contacts: ContactStore,
  router: Router,
  options: TrustedRouteManagerOptions = {}
): TrustedRouteManager {
  const now = options.now ?? Date.now;
  const pruneIntervalMs = options.pruneIntervalMs ?? 1000;
  if (!Number.isInteger(pruneIntervalMs) || pruneIntervalMs < 0 || pruneIntervalMs > 60_000) {
    throw new Error("Trusted route pruneIntervalMs must be between 0 and 60000");
  }
  const activeAdvertisements = new Map<
    string,
    {
      readonly expiresAt: number;
      readonly identity: PeerAdvertisement["identity"];
      readonly endpoint: TransportEndpoint;
    }
  >();
  const previousRoutes = new Map<string, RouterRoute | undefined>();

  const restore = (id: string): void => {
    router.removeRoute(id);
    const previous = previousRoutes.get(id);
    if (previous !== undefined) {
      router.addRoute(previous);
    }
    previousRoutes.delete(id);
    activeAdvertisements.delete(id);
  };

  const prune = (): void => {
    const time = now();
    for (const [id, advertisement] of activeAdvertisements) {
      const contact = contacts.getById(id);
      if (
        advertisement.expiresAt <= time ||
        contact === undefined ||
        !sameIdentity(contact.publicIdentity, advertisement.identity)
      ) {
        restore(id);
        continue;
      }
    }
  };

  const interval = pruneIntervalMs === 0
    ? undefined
    : setInterval(prune, pruneIntervalMs);

  return {
    accept(advertisement) {
      const peerId = advertisement?.identity?.id;
      if (typeof peerId !== "string") {
        return false;
      }
      if (peerId === router.identityId) {
        return false;
      }
      let contact = contacts.getById(peerId);
      if (contact === undefined && options.admit !== undefined) {
        validatePeerAdvertisement(advertisement, now());
        if (options.admit(advertisement.identity)) {
          contact = contacts.getById(peerId);
        }
      }
      if (
        contact === undefined ||
        !sameIdentity(contact.publicIdentity, advertisement.identity)
      ) {
        return false;
      }
      validatePeerAdvertisement(advertisement, now());
      const endpoint = advertisement.transportEndpoint ?? advertisement.endpoint;

      if (!previousRoutes.has(peerId)) {
        previousRoutes.set(
          peerId,
          router.listRoutes().find((route) => route.id === peerId)
        );
      }
      router.addRoute({
        id: peerId,
        endpoint
      });
      activeAdvertisements.set(peerId, {
        expiresAt: advertisement.expiresAt,
        identity: advertisement.identity,
        endpoint
      });
      return true;
    },
    prune,
    close() {
      if (interval !== undefined) {
        clearInterval(interval);
      }
      for (const id of activeAdvertisements.keys()) {
        restore(id);
      }
    }
  };
}

export async function listenForTrustedPeers(
  identity: Identity,
  contacts: ContactStore,
  router: Router,
  onError: DiscoveryErrorHandler,
  options: DiscoveryOptions = {},
  admit?: (identity: PublicIdentity) => boolean
): Promise<TrustedPeerDiscovery> {
  const routes = createTrustedRouteManager(contacts, router, { admit });
  try {
    const discovery = await listenForPeers(
      identity,
      (advertisement) => {
        routes.accept(advertisement);
      },
      onError,
      {
        ...options,
        ...(admit === undefined
          ? { isPeerTrusted: (peerId: string) => contacts.getById(peerId) !== undefined }
          : {})
      }
    );
    return {
      multicastAddress: discovery.multicastAddress,
      multicastPort: discovery.multicastPort,
      publish: (endpoint, transportEndpoint) =>
        discovery.publish(endpoint, transportEndpoint),
      close: async () => {
        try {
          await discovery.close();
        } finally {
          routes.close();
        }
      }
    };
  } catch (error) {
    routes.close();
    throw error;
  }
}
