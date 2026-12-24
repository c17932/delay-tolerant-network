import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { loadIdentity, sealMessage } from "./index.js";
import { acquireStateLock } from "./state-lock.js";
import { createContactStore } from "./contact-store.js";
import { createInbox } from "./inbox.js";
import { createPeerManager, type PeerManager, type PeerOptions } from "./peer-manager.js";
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
import type { ContactStore } from "./contact-store.js";
import type { InboxRecord, MessageInbox } from "./inbox.js";
import type { MessageQueue } from "./message-queue.js";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import type { LocalAddress, TransportEndpoint } from "./transport-types.js";

export interface NodeOptions {
  readonly stateDirectory: string;
  readonly identityPassphrase: string;
  readonly listen?: {
    readonly host?: string;
    readonly port?: number;
  };
  readonly advertiseHost?: string;
  readonly peers?: PeerOptions;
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
  readonly onError?: TransportErrorHandler;
  readonly transport?: DtnTransport;
}

export interface ReceivedMessage {
  readonly packetId: string;
  readonly senderId: string;
  readonly receivedAt: number;
  readonly plaintext: Uint8Array;
}

export type MessageListener = (message: ReceivedMessage) => void | Promise<void>;

export interface DtnNode {
  readonly identity: Identity;
  readonly address: TransportEndpoint;
  readonly contacts: ContactStore;
  readonly inbox: MessageInbox;
  readonly queue: MessageQueue;
  readonly router: Router;
  /** Greets the node listening at an address, learning who it is. */
  connect(address: LocalAddress): Promise<PublicIdentity>;
  readonly discovery?: TrustedPeerDiscovery;
  readonly relaySessionAddress?: LocalAddress;
  readonly relaySessionConnected: boolean;
  send(contactLabel: string, plaintext: Uint8Array): Promise<RouteOutcome>;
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
  let peers: PeerManager | undefined;
  const inbox = createInbox(join(options.stateDirectory, "inbox.json"), identity, contacts, {
    acceptUnknownSender: (sender) => peers?.acceptSender(sender) === true,
    onSenderAccepted: (sender) => peers?.rememberSender(sender)
  });
  const transport = options.transport ?? tcpTransport;
  const onError = options.onError ?? defaultErrorHandler;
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
  const acceptMessage = (packetId: string, envelope: MessageEnvelope): void => {
    const isNewMessage = !inbox.has(packetId);
    const record = inbox.accept(packetId, envelope);
    if (isNewMessage) {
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
      onMetricsError: onError
    }
  );
  for (const contact of contacts.list()) {
    if (contact.endpoint !== undefined) {
      router.addRoute({
        id: contact.publicIdentity.id,
        endpoint: contact.endpoint,
        metrics: contact.metrics
      });
    }
  }
  const server = await transport.listen(
    (envelope) => {
      acceptMessage(randomUUID(), envelope);
    },
    onError,
    {
      identity,
      isPeerAuthorized: (_identityId, peer) => peers?.admit(peer) === true,
      onHello: (peer, hello) => peers?.handleHello(peer, hello) ?? { peers: [] },
      onRoutedPacket: (packet) => router.accept(packet),
      ...(options.listen?.host === undefined ? {} : { host: options.listen.host }),
      ...(options.listen?.port === undefined ? {} : { port: options.listen.port })
    }
  );

  peers = createPeerManager(
    {
      identity,
      contacts,
      router,
      selfEndpoint: () =>
        options.advertiseHost === undefined || server.tcpAddress === undefined
          ? undefined
          : {
              transport: "tcp",
              address: { host: options.advertiseHost, port: server.tcpAddress.port }
            },
      onError
    },
    options.peers
  );
  const peerManager = peers;

  let discovery: TrustedPeerDiscovery | undefined;
  let retryWorker: RetryWorker | undefined;
  try {
    if (options.relaySessions?.server !== undefined) {
      relaySessionServer = await listenForRelaySessions({
        ...options.relaySessions.server,
        identity,
        isPeerAuthorized: (_identityId, peer) => peers?.admit(peer) === true,
        onPeerConnected: (identityId) => {
          const contact = contacts.getById(identityId);
          if (contact === undefined) {
            return;
          }
          if (!router.listRoutes().some((route) => route.id === identityId)) {
            router.addRoute({
              id: identityId,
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
        discoveryConfig.options,
        (peer) => peerManager.admit(peer)
      );
      discovery.publish(
        {
          host: discoveryConfig.advertiseHost,
          port: server.tcpAddress.port
        },
        server.discoveryEndpoint?.(discoveryConfig.advertiseHost)
      );
    }
    retryWorker = router.startRetryWorker({
      ...options.retryWorker,
      onError: options.retryWorker?.onError ?? onError
    });
  } catch (error) {
    peerManager.close();
    retryWorker?.stop();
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
    inbox,
    queue,
    router,
    connect: (address) => peerManager.greet(address),
    ...(discovery === undefined ? {} : { discovery }),
    ...(relaySessionServer === undefined
      ? {}
      : { relaySessionAddress: relaySessionServer.address }),
    get relaySessionConnected() {
      return relaySessionClient?.connected === true;
    },
    async send(contactLabel, plaintext) {
      const contact = contacts.get(contactLabel) ?? contacts.getById(contactLabel);
      if (contact === undefined) {
        throw new Error(`Recipient contact is not bookmarked: ${contactLabel}`);
      }
      return router.send(sealMessage(identity, contact.publicIdentity, plaintext));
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
          peerManager.close();
          retryWorker?.stop();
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
