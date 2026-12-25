import type { Identity, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";
import type { ContactStore } from "./contact-store.js";
import {
  MAX_HELLO_PEERS,
  sendLocalHello,
  type HelloPayload,
  type PeerHint
} from "./local-transport.js";
import type { Router } from "./routing.js";
import type { SiblingSync } from "./siblings.js";
import type { Vault } from "./vault.js";
import {
  localAddressFromEndpoint,
  type LocalAddress,
  type TransportEndpoint
} from "./transport-types.js";

/**
 * Who may connect, forward, and send messages to this node.
 * "open" admits anyone who proves their identity, "known" only bookmarked
 * or already-remembered peers, and a function decides per identity.
 */
export type PeerTrust = "open" | "known" | ((identity: PublicIdentity) => boolean);

export interface PeerOptions {
  /** Default "open". Bookmarked and remembered peers are always admitted. */
  readonly trust?: PeerTrust;
  /** Remember admitted peers so they survive restarts. Default true. */
  readonly remember?: boolean | ((identity: PublicIdentity) => boolean);
  /** Forget remembered peers not heard from for this long. Default: never. */
  readonly forgetAfterMs?: number;
  /** Nodes to greet at startup; their identity is learned from the handshake. */
  readonly bootstrap?: readonly LocalAddress[];
  /** Exchange peer lists with other nodes. Default true. */
  readonly gossip?: boolean;
  /** How often to greet known peers and retry bootstrap nodes. Default 30000; 0 disables. */
  readonly gossipIntervalMs?: number;
  /** Cap on remembered peers. Default 256. */
  readonly maxLearnedPeers?: number;
}

export interface PeerManager {
  admit(identity: PublicIdentity): boolean;
  acceptSender(identity: PublicIdentity): boolean;
  rememberSender(identity: PublicIdentity): void;
  handleHello(peer: PublicIdentity, hello: HelloPayload): HelloPayload;
  greet(address: LocalAddress): Promise<PublicIdentity>;
  gossipNow(): Promise<void>;
  forget(): readonly string[];
  close(): void;
}

export interface PeerManagerDependencies {
  readonly identity: Identity;
  readonly contacts: ContactStore;
  readonly router: Router;
  readonly siblings: SiblingSync;
  readonly vault?: Vault;
  readonly selfEndpoint?: () => TransportEndpoint | undefined;
  readonly onError: (error: Error) => void;
  readonly now?: () => number;
}

const GOSSIP_FANOUT = 3;

export function createPeerManager(
  dependencies: PeerManagerDependencies,
  options: PeerOptions = {}
): PeerManager {
  const { identity, contacts, router, siblings, vault, onError } = dependencies;
  const now = dependencies.now ?? Date.now;
  const trust = options.trust ?? "open";
  const remember = options.remember ?? true;
  const gossip = options.gossip ?? true;
  const gossipIntervalMs = options.gossipIntervalMs ?? 30_000;
  const maxLearned = options.maxLearnedPeers ?? 256;
  if (
    !Number.isInteger(gossipIntervalMs) || gossipIntervalMs < 0 ||
    !Number.isInteger(maxLearned) || maxLearned < 0 ||
    options.forgetAfterMs !== undefined &&
      (!Number.isFinite(options.forgetAfterMs) || options.forgetAfterMs <= 0)
  ) {
    throw new Error("Peer options are invalid");
  }
  const pendingBootstrap = [...options.bootstrap ?? []];
  let closed = false;

  const trusts = (peer: PublicIdentity): boolean => {
    if (contacts.getById(peer.id) !== undefined) {
      return true;
    }
    return typeof trust === "function" ? trust(peer) : trust === "open";
  };

  const shouldRemember = (peer: PublicIdentity): boolean => {
    if (contacts.getById(peer.id) !== undefined) {
      return true;
    }
    if (remember === false || (typeof remember === "function" && !remember(peer))) {
      return false;
    }
    return contacts.list().filter((contact) => contact.learned === true).length < maxLearned;
  };

  const installRoute = (id: string): void => {
    const contact = contacts.getById(id);
    if (contact?.endpoint === undefined) {
      return;
    }
    const current = router.listRoutes().find((route) => route.id === id);
    const replaceable = current !== undefined &&
      contact.learned === true &&
      localAddressFromEndpoint(current.endpoint) !== undefined &&
      JSON.stringify(current.endpoint) !== JSON.stringify(contact.endpoint);
    if (current === undefined || replaceable) {
      router.addRoute({ id, endpoint: contact.endpoint, metrics: contact.metrics });
    }
  };

  const learnPeer = (peer: PublicIdentity, endpoint?: TransportEndpoint): boolean => {
    if (peer.id === identity.publicIdentity.id || !shouldRemember(peer)) {
      return false;
    }
    contacts.learn(peer, { ...(endpoint === undefined ? {} : { endpoint }), now: now() });
    installRoute(peer.id);
    return true;
  };

  const ingest = (hints: readonly PeerHint[]): void => {
    if (!gossip) {
      return;
    }
    for (const hint of hints.slice(0, MAX_HELLO_PEERS)) {
      try {
        validatePublicIdentity(hint.identity);
        if (trusts(hint.identity)) {
          const existing = contacts.getById(hint.identity.id);
          // Hearsay may introduce a peer or fill a missing route, never overwrite one.
          learnPeer(hint.identity, existing?.endpoint === undefined ? hint.endpoint : undefined);
        }
      } catch {
        continue;
      }
    }
  };

  const sample = (excludeId?: string): readonly PeerHint[] => {
    if (!gossip) {
      return [];
    }
    return contacts.list()
      .filter((contact) =>
        contact.publicIdentity.id !== excludeId &&
        contact.endpoint !== undefined &&
        localAddressFromEndpoint(contact.endpoint) !== undefined
      )
      .sort((a, b) => (b.lastSeenAt ?? 0) - (a.lastSeenAt ?? 0))
      .slice(0, MAX_HELLO_PEERS)
      .map((contact) => ({ identity: contact.publicIdentity, endpoint: contact.endpoint! }));
  };

  const greeting = (excludeId?: string): HelloPayload => {
    const endpoint = dependencies.selfEndpoint?.();
    return { ...(endpoint === undefined ? {} : { endpoint }), peers: sample(excludeId) };
  };

  const forced = (): void => {
    void router.retryQueued({ force: true }).catch((error: unknown) => {
      onError(error instanceof Error ? error : new Error(String(error)));
    });
  };

  const manager: PeerManager = {
    admit(peer) {
      // Whoever holds this node's own keys is its owner on another device.
      if (peer.id === identity.publicIdentity.id) {
        return true;
      }
      if (!trusts(peer)) {
        return false;
      }
      learnPeer(peer);
      return true;
    },
    acceptSender: trusts,
    rememberSender(peer) {
      learnPeer(peer);
    },
    handleHello(peer, hello) {
      if (peer.id === identity.publicIdentity.id) {
        const isNew = siblings.add(hello.endpoint);
        siblings.learnHints(hello.peers);
        if (isNew && hello.endpoint !== undefined) {
          const address = localAddressFromEndpoint(hello.endpoint);
          if (address !== undefined) {
            siblings.pull(address).catch((error: unknown) => {
              onError(error instanceof Error ? error : new Error(String(error)));
            });
          }
        }
        const own = dependencies.selfEndpoint?.();
        return {
          ...(own === undefined ? {} : { endpoint: own }),
          peers: siblings.hints(),
          ...(hello.sync === undefined ? {} : { sync: siblings.serve(hello.sync.since ?? 0) })
        };
      }
      if (learnPeer(peer, hello.endpoint)) {
        ingest(hello.peers);
        forced();
      }
      const reply = greeting(peer.id);
      return hello.sync === undefined || vault === undefined
        ? reply
        : { ...reply, sync: vault.hold(peer, hello.sync) };
    },
    async greet(address) {
      const result = await sendLocalHello(address, greeting(), identity);
      validatePublicIdentity(result.peer);
      if (result.peer.id === identity.publicIdentity.id) {
        // Another device of ours: remember where it is and catch up with it.
        siblings.add({ transport: "tcp", address });
        siblings.learnHints(result.hello.peers);
        await siblings.pull(address);
        return result.peer;
      }
      // Pointing this node at an address is itself an act of trust.
      const endpoint: TransportEndpoint = { transport: "tcp", address };
      contacts.learn(result.peer, { endpoint, now: now() });
      installRoute(result.peer.id);
      ingest(result.hello.peers);
      forced();
      // Whatever this peer is holding for our identity comes back to us.
      await vault?.pull(address, result.peer.id).catch(() => undefined);
      return result.peer;
    },
    async gossipNow() {
      for (const address of [...pendingBootstrap]) {
        try {
          await manager.greet(address);
          pendingBootstrap.splice(pendingBootstrap.indexOf(address), 1);
        } catch {
          // Unreachable now; delay tolerance means we try again later.
        }
      }
      await siblings.pullAll();
      await vault?.replicate();
      if (!gossip) {
        return;
      }
      const targets = contacts.list()
        .filter((contact) =>
          contact.endpoint !== undefined &&
          localAddressFromEndpoint(contact.endpoint) !== undefined
        )
        .sort(() => Math.random() - 0.5)
        .slice(0, GOSSIP_FANOUT);
      for (const contact of targets) {
        try {
          const result = await sendLocalHello(
            localAddressFromEndpoint(contact.endpoint!)!,
            greeting(contact.publicIdentity.id),
            identity,
            contact.publicIdentity.id
          );
          contacts.learn(result.peer, { now: now() });
          ingest(result.hello.peers);
          await vault?.pull(localAddressFromEndpoint(contact.endpoint!)!, result.peer.id)
            .catch(() => undefined);
        } catch {
          // Peer offline; its record simply ages.
        }
      }
    },
    forget() {
      if (options.forgetAfterMs === undefined) {
        return [];
      }
      const forgotten = contacts.forgetLearned(now() - options.forgetAfterMs);
      for (const contact of forgotten) {
        router.removeRoute(contact.publicIdentity.id);
      }
      return forgotten.map((contact) => contact.publicIdentity.id);
    },
    close() {
      closed = true;
      if (timer !== undefined) {
        clearInterval(timer);
      }
    }
  };

  let running = false;
  const tick = (): void => {
    if (closed || running) {
      return;
    }
    running = true;
    manager.gossipNow()
      .then(() => {
        manager.forget();
      })
      .catch((error: unknown) => {
        onError(error instanceof Error ? error : new Error(String(error)));
      })
      .finally(() => {
        running = false;
      });
  };
  const timer = gossipIntervalMs === 0 ? undefined : setInterval(tick, gossipIntervalMs);
  timer?.unref();
  if (pendingBootstrap.length > 0) {
    tick();
  }

  return manager;
}
