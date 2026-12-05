import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { loadIdentity, sealMessage } from "./index.js";
import { acquireStateLock } from "./state-lock.js";
import { createContactStore } from "./contact-store.js";
import { createInbox } from "./inbox.js";
import { createDirectoryStore, type DirectoryStore } from "./directory.js";
import {
  createDirectoryGossip,
  type DirectoryGossip,
  type DirectoryGossipOptions
} from "./directory-gossip.js";
import { createGroupStore, type GroupStore } from "./group-store.js";
import { createMessageQueue } from "./message-queue.js";
import {
  listenForTrustedPeers,
  type TrustedPeerDiscovery
} from "./trusted-discovery.js";
import {
  type TransportErrorHandler
} from "./local-transport.js";
import { tcpTransport, type DtnTransport } from "./transport.js";
import {
  connectRelaySession,
  listenForRelaySessions,
  type RelaySessionClient,
  type RelaySessionStatus,
  type RelaySessionServer
} from "./relay-session.js";
import type { DiscoveryOptions } from "./peer-discovery.js";
import {
  createRouter,
  type RetryWorker,
  type RetryWorkerOptions,
  type Router,
  type RouteOutcome
} from "./routing.js";
import type { Contact, ContactStore } from "./contact-store.js";
import type { IdentityRecord } from "./directory.js";
import type { InboxRecord, MessageInbox } from "./inbox.js";
import type { MessageQueue, QueuedMessage } from "./message-queue.js";
import type { Identity, MessageEnvelope } from "./index.js";
import type { LocalAddress, TransportEndpoint } from "./transport-types.js";

export interface NodeOptions {
  readonly stateDirectory: string;
  readonly identityPassphrase: string;
  readonly listen?: {
    readonly host?: string;
    readonly port?: number;
  };
  readonly advertiseHost?: string;
  readonly discovery?: DiscoveryOptions | false;
  readonly relaySessions?: {
    readonly server?: {
      readonly host?: string;
      readonly port: number;
    };
    readonly client?: {
      readonly relayAddress: LocalAddress;
      readonly relayIdentityId: string;
      readonly reconnectIntervalMs?: number;
    };
  };
  readonly onRelaySessionStatus?: (status: RelaySessionStatus) => void;
  readonly retryWorker?: RetryWorkerOptions;
  /**
   * Opt-in: publish this node's signed record and gossip directory records with
   * bookmarked contacts over ordinary DTN messages.
   */
  readonly directoryGossip?: DirectoryGossipOptions;
  /** Largest plaintext accepted by `send` (default 512 KiB; hard routing limit is ~1 MiB encoded). */
  readonly maxMessageBytes?: number;
  /**
   * Fires when a queued message is finally delivered, or permanently fails
   * (message expired or retry attempts exhausted).
   */
  readonly onDelivery?: (event: DeliveryEvent) => void;
  readonly onError?: TransportErrorHandler;
  readonly transport?: DtnTransport;
}

export interface DeliveryEvent {
  readonly queueId: string;
  readonly packetId: string | undefined;
  readonly recipientId: string;
  readonly status: "delivered" | "failed";
  readonly error?: string;
}

export interface ReceivedMessage {
  readonly packetId: string;
  readonly senderId: string;
  readonly receivedAt: number;
  readonly plaintext: Uint8Array;
}

export type GroupSendResult =
  | { readonly contact: string; readonly outcome: RouteOutcome }
  | { readonly contact: string; readonly error: string };

export type MessageListener = (message: ReceivedMessage) => void | Promise<void>;

export interface DtnNode {
  readonly identity: Identity;
  readonly address: TransportEndpoint;
  readonly contacts: ContactStore;
  readonly groups: GroupStore;
  readonly directory: DirectoryStore;
  readonly inbox: MessageInbox;
  readonly queue: MessageQueue;
  readonly router: Router;
  readonly discovery?: TrustedPeerDiscovery;
  readonly relaySessionAddress?: LocalAddress;
  readonly relaySessionConnected: boolean;
  /** Sends to a bookmarked contact, addressed by label or identity ID. */
  send(recipient: string, plaintext: Uint8Array): Promise<RouteOutcome>;
  /**
   * Sends to every contact in a group, expanding nested groups. Each member is
   * sent independently (and queued for retry if unreachable); one member's
   * failure does not stop the others.
   */
  /** Current outbox state for a queued send (`RouteOutcome.queueId`), if still retained. */
  deliveryStatus(queueId: string): QueuedMessage | undefined;
  sendToGroup(group: string, plaintext: Uint8Array): Promise<readonly GroupSendResult[]>;
  /**
   * Searches the local directory after querying contacts' directories (needs
   * `directoryGossip`). Late replies are merged and visible to later searches.
   */
  searchDirectory(
    query: string,
    options?: { readonly timeoutMs?: number }
  ): Promise<readonly IdentityRecord[]>;
  /**
   * Bookmarks an identity found in the directory (by ID), saving its first
   * published endpoint, and installs a route to it.
   */
  bookmarkFromDirectory(id: string, label: string, options?: { readonly relay?: boolean; readonly useEndpoint?: boolean }): Contact;
  onMessage(
    listener: MessageListener,
    options?: { readonly replay?: boolean }
  ): () => void;
  stop(): Promise<void>;
}

interface DiscoveryConfiguration {
  readonly options: DiscoveryOptions;
  readonly advertiseHost: string;
}

function defaultErrorHandler(error: Error): void {
  console.error("DTN node error:", error);
}

function relaySessionEndpoint(peerId: string): TransportEndpoint {
  return {
    transport: "relay-session",
    address: { peerId }
  };
}

function isRelaySessionEndpointFor(
  endpoint: TransportEndpoint,
  peerId: string
): boolean {
  if (
    !("transport" in endpoint) ||
    endpoint.transport !== "relay-session" ||
    typeof endpoint.address !== "object" ||
    endpoint.address === null ||
    Array.isArray(endpoint.address)
  ) {
    return false;
  }
  return "peerId" in endpoint.address && endpoint.address.peerId === peerId;
}

async function startLockedNode(
  options: NodeOptions,
  releaseLock: () => void,
  discoveryConfig: DiscoveryConfiguration | undefined
): Promise<DtnNode> {
  const identity = loadIdentity(
    join(options.stateDirectory, "identity.json"),
    options.identityPassphrase
  );
  const contacts = createContactStore(join(options.stateDirectory, "contacts.json"));
  const queue = createMessageQueue(join(options.stateDirectory, "outbox.json"));
  const groups = createGroupStore(join(options.stateDirectory, "groups.json"));
  const directory = createDirectoryStore(join(options.stateDirectory, "directory.json"));
  const inbox = createInbox(join(options.stateDirectory, "inbox.json"), identity, contacts);
  const transport = options.transport ?? tcpTransport;
  const onError = options.onError ?? defaultErrorHandler;
  const maxMessageBytes = options.maxMessageBytes ?? 512 * 1024;
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1 || maxMessageBytes > 700 * 1024) {
    throw new Error("maxMessageBytes must be between 1 and 716800");
  }
  let relaySessionServer: RelaySessionServer | undefined;
  let relaySessionClient: RelaySessionClient | undefined;
  const sessionOnlyRoutes = new Set<string>();
  const messageListeners = new Set<{ readonly listener: MessageListener }>();
  const notifyListener = async (
    subscription: { readonly listener: MessageListener },
    message: ReceivedMessage
  ): Promise<void> => {
    await Promise.resolve();
    if (!messageListeners.has(subscription)) {
      return;
    }
    try {
      await subscription.listener({
        ...message,
        plaintext: Buffer.from(message.plaintext)
      });
    } catch (error) {
      onError(error instanceof Error ? error : new Error(String(error)));
    }
  };
  const publishMessage = (record: InboxRecord): void => {
    const plaintext = inbox.read(record.packetId);
    if (plaintext === undefined) {
      throw new Error(`Accepted inbox message disappeared: ${record.packetId}`);
    }
    const message: ReceivedMessage = {
      packetId: record.packetId,
      senderId: record.senderIdentity.id,
      receivedAt: record.receivedAt,
      plaintext
    };
    for (const subscription of messageListeners) {
      void notifyListener(subscription, message);
    }
  };
  const sendTo = async (recipient: string, plaintext: Uint8Array): Promise<RouteOutcome> => {
    const contact = contacts.get(recipient) ?? contacts.getById(recipient);
    if (contact === undefined) {
      throw new Error(`Recipient contact is not bookmarked: ${recipient}`);
    }
    if (plaintext.length > maxMessageBytes) {
      throw new Error(`Message is ${plaintext.length} bytes; the limit is ${maxMessageBytes}`);
    }
    return router.send(sealMessage(identity, contact.publicIdentity, plaintext));
  };

  let gossip: DirectoryGossip | undefined;
  const reportedDeliveries = new Set<string>();
  const acceptMessage = (packetId: string, envelope: MessageEnvelope): void => {
    const isNewMessage = !inbox.has(packetId);
    const record = inbox.accept(packetId, envelope);
    if (isNewMessage) {
      const plaintext = inbox.read(record.packetId);
      // Directory protocol traffic is consumed here and never shown to the application.
      if (gossip !== undefined && plaintext !== undefined &&
        gossip.handle(record.senderIdentity.id, plaintext)) {
        inbox.remove(record.packetId);
        return;
      }
      publishMessage(record);
    }
  };
  const router = createRouter(
    identity,
    queue,
    (route, packet) => relaySessionServer?.hasSession(route.id)
      ? relaySessionServer.sendRoutedPacket(route.id, packet)
      : transport.sendRoutedPacket(route.endpoint, packet, identity, route.id),
    (envelope, packetId) => acceptMessage(packetId, envelope),
    {
      onRouteMetricsUpdated: (routeId, metrics) => {
        const contact = contacts.getById(routeId);
        if (contact !== undefined) {
          contacts.setMetrics(contact.label, metrics);
        }
      },
      onMetricsError: onError,
      retryOnRouteAdded: true,
      onQueuedResult: (item) => {
        const terminalFailure = item.status === "failed" &&
          (item.nextAttemptAt === Number.MAX_SAFE_INTEGER || /expired/i.test(item.lastError ?? ""));
        if ((item.status !== "delivered" && !terminalFailure) || reportedDeliveries.has(item.id)) {
          return;
        }
        reportedDeliveries.add(item.id);
        options.onDelivery?.({
          queueId: item.id,
          packetId: item.routing?.packetId,
          recipientId: item.recipientId,
          status: item.status === "delivered" ? "delivered" : "failed",
          ...(item.lastError === undefined ? {} : { error: item.lastError })
        });
      }
    }
  );
  for (const contact of contacts.list()) {
    if (contact.endpoint !== undefined) {
      router.addRoute({
        id: contact.publicIdentity.id,
        kind: contact.relay === true ? "relay" : "direct",
        endpoint: contact.endpoint,
        metrics: contact.metrics
      });
    }
  }
  const server = await transport.listen(
    (envelope) => {
      // Content-derived id so a replayed frame dedupes instead of re-delivering.
      acceptMessage(
        `env-${createHash("sha256").update(envelope.signature).digest("base64url")}`,
        envelope
      );
    },
    onError,
    {
      identity,
      isPeerAuthorized: (identityId) => contacts.getById(identityId) !== undefined,
      onRoutedPacket: (packet) => router.accept(packet),
      ...(options.listen?.host === undefined ? {} : { host: options.listen.host }),
      ...(options.listen?.port === undefined ? {} : { port: options.listen.port })
    }
  );

  let discovery: TrustedPeerDiscovery | undefined;
  let retryWorker: RetryWorker | undefined;
  try {
    if (options.relaySessions?.server !== undefined) {
      relaySessionServer = await listenForRelaySessions({
        ...options.relaySessions.server,
        identity,
        isPeerAuthorized: (identityId) => contacts.getById(identityId) !== undefined,
        onPeerConnected: (identityId) => {
          const contact = contacts.getById(identityId);
          if (contact === undefined) {
            return;
          }
          if (!router.listRoutes().some((route) => route.id === identityId)) {
            router.addRoute({
              id: identityId,
              kind: contact.relay === true ? "relay" : "direct",
              endpoint: relaySessionEndpoint(identityId)
            });
            sessionOnlyRoutes.add(identityId);
          }
          void router.retryQueued({ force: true }).catch((error: unknown) => {
            onError(error instanceof Error ? error : new Error(String(error)));
          });
        },
        onPeerDisconnected: (identityId) => {
          if (!sessionOnlyRoutes.delete(identityId)) {
            return;
          }
          const route = router.listRoutes().find((item) => item.id === identityId);
          if (route !== undefined && isRelaySessionEndpointFor(route.endpoint, identityId)) {
            router.removeRoute(identityId);
          }
        },
        onError
      });
    }
    if (options.relaySessions?.client !== undefined) {
      relaySessionClient = connectRelaySession({
        ...options.relaySessions.client,
        identity,
        onRoutedPacket: (packet) => router.accept(packet),
        onStatusChange: options.onRelaySessionStatus,
        onError
      });
    }
    if (discoveryConfig !== undefined) {
      if (server.tcpAddress === undefined) {
        throw new Error("Peer discovery requires a transport that exposes a TCP address");
      }
      discovery = await listenForTrustedPeers(
        identity,
        contacts,
        router,
        onError,
        discoveryConfig.options
      );
      discovery.publish(
        {
          host: discoveryConfig.advertiseHost,
          port: server.tcpAddress.port
        },
        server.discoveryEndpoint?.(discoveryConfig.advertiseHost)
      );
    }
    if (options.directoryGossip !== undefined) {
      gossip = createDirectoryGossip(
        {
          identity,
          directory,
          contacts,
          endpoint: () => server.endpoint,
          send: sendTo,
          onError
        },
        options.directoryGossip
      );
      gossip.start();
    }
    retryWorker = router.startRetryWorker({
      ...options.retryWorker,
      onError: options.retryWorker?.onError ?? onError
    });
  } catch (error) {
    retryWorker?.stop();
    gossip?.stop();
    const cleanupErrors: unknown[] = [];
    if (discovery !== undefined) {
      try {
        await discovery.close();
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
      }
    }
    if (relaySessionClient !== undefined) {
      try {
        await relaySessionClient.close();
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
      }
    }
    if (relaySessionServer !== undefined) {
      try {
        await relaySessionServer.close();
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
      }
    }
    try {
      await server.close();
    } catch (cleanupError) {
      cleanupErrors.push(cleanupError);
    }
    if (cleanupErrors.length > 0) {
      throw new AggregateError(
        [error, ...cleanupErrors],
        "Node startup failed and cleanup was incomplete"
      );
    }
    throw error;
  }

  let stopPromise: Promise<void> | undefined;
  return {
    identity,
    address: server.endpoint,
    contacts,
    groups,
    directory,
    inbox,
    queue,
    router,
    ...(discovery === undefined ? {} : { discovery }),
    ...(relaySessionServer === undefined
      ? {}
      : { relaySessionAddress: relaySessionServer.address }),
    get relaySessionConnected() {
      return relaySessionClient?.connected === true;
    },
    send: sendTo,
    deliveryStatus: (queueId) => queue.get(queueId),
    async searchDirectory(query, searchOptions) {
      if (gossip === undefined) {
        return directory.search(query);
      }
      return gossip.search(query, searchOptions);
    },
    bookmarkFromDirectory(id, label, bookmarkOptions = {}) {
      const record = directory.lookup(id);
      if (record === undefined) {
        throw new Error(`No live directory record for identity: ${id}`);
      }
      // Gossiped endpoints are attacker-controllable; only dial them when the caller opts in.
      const endpoint = bookmarkOptions.useEndpoint === true ? record.endpoints[0] : undefined;
      const contact = contacts.add(label, record.identity, {
        ...(bookmarkOptions.relay === true ? { relay: true } : {}),
        ...(endpoint === undefined ? {} : { endpoint })
      });
      if (endpoint !== undefined) {
        router.addRoute({
          id: record.identity.id,
          kind: contact.relay === true ? "relay" : "direct",
          endpoint
        });
      }
      return contact;
    },
    async sendToGroup(group, plaintext) {
      const results: GroupSendResult[] = [];
      for (const contact of groups.resolve(group)) {
        try {
          results.push({ contact, outcome: await sendTo(contact, plaintext) });
        } catch (error) {
          results.push({
            contact,
            error: error instanceof Error ? error.message : String(error)
          });
        }
      }
      return results;
    },
    onMessage(listener, listenerOptions = {}) {
      const replay = listenerOptions.replay === true ? inbox.list() : [];
      const subscription = { listener };
      messageListeners.add(subscription);
      if (replay.length > 0) {
        void (async () => {
          for (const summary of replay) {
            if (!messageListeners.has(subscription)) {
              return;
            }
            const plaintext = inbox.read(summary.packetId);
            if (plaintext !== undefined) {
              await notifyListener(subscription, {
                packetId: summary.packetId,
                senderId: summary.senderId,
                receivedAt: summary.receivedAt,
                plaintext
              });
            }
          }
        })();
      }
      return () => {
        messageListeners.delete(subscription);
      };
    },
    stop() {
      if (stopPromise === undefined) {
        stopPromise = (async () => {
          retryWorker?.stop();
          gossip?.stop();
          const cleanupErrors: unknown[] = [];
          if (relaySessionClient !== undefined) {
            try {
              await relaySessionClient.close();
            } catch (error) {
              cleanupErrors.push(error);
            }
          }
          if (relaySessionServer !== undefined) {
            try {
              await relaySessionServer.close();
            } catch (error) {
              cleanupErrors.push(error);
            }
          }
          try {
            await discovery?.close();
          } catch (error) {
            cleanupErrors.push(error);
          }
          try {
            await server.close();
          } catch (error) {
            cleanupErrors.push(error);
          } finally {
            releaseLock();
          }
          if (cleanupErrors.length > 0) {
            throw new AggregateError(cleanupErrors, "Node shutdown was incomplete");
          }
        })();
      }
      return stopPromise;
    }
  };
}

export async function startNode(options: NodeOptions): Promise<DtnNode> {
  if (options.stateDirectory.length === 0) {
    throw new Error("Node stateDirectory must not be empty");
  }
  const discoveryConfig = (() => {
    if (options.discovery === undefined || options.discovery === false) {
      return undefined;
    }
    if (options.advertiseHost === undefined || options.advertiseHost.length === 0) {
      throw new Error("Node advertiseHost is required when peer discovery is enabled");
    }
    return {
      options: options.discovery,
      advertiseHost: options.advertiseHost
    };
  })();

  mkdirSync(options.stateDirectory, { recursive: true, mode: 0o700 });
  const releaseLock = acquireStateLock(options.stateDirectory);
  try {
    return await startLockedNode(options, releaseLock, discoveryConfig);
  } catch (error) {
    releaseLock();
    throw error;
  }
}
