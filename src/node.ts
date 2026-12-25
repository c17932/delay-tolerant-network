import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { loadIdentity, sealMessage } from "./index.js";
import { acquireStateLock } from "./state-lock.js";
import { createContactStore } from "./contact-store.js";
import { createInbox } from "./inbox.js";
import { createPeerManager, type PeerManager, type PeerOptions } from "./peer-manager.js";
import { createMessageQueue } from "./message-queue.js";
import { createSiblingSync, type SiblingSync } from "./siblings.js";
import type { CreditNote } from "./credit.js";
import { createLedger, type Ledger, type TrafficEntry } from "./ledger.js";
import { blobId, createVault, type EconomyReport, type Vault, type VaultOptions } from "./vault.js";
import {
  decodeServiceMessage,
  encodeServiceMessage,
  forwardToPort,
  isSystemService,
  validateServiceName,
  type ServiceTarget
} from "./services.js";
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
  /** Long-term replication of this identity's data onto other nodes; false turns it off. */
  readonly vault?: NodeVaultOptions | false;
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

export type NodeVaultOptions = Pick<
  VaultOptions,
  "replicas" | "creditLineByteSeconds" | "minimumHoldSeconds" | "maxBytesPerPeer" | "capacityBytes" | "peersPerRound"
>;

export interface ReceivedMessage {
  readonly packetId: string;
  readonly senderId: string;
  readonly receivedAt: number;
  /** The service the sender addressed, if any. */
  readonly service?: string;
  /** The message body, without service framing. */
  readonly plaintext: Uint8Array;
}

export interface SendOptions {
  /** Address the message to an application service on the recipient. */
  readonly service?: string;
}

export interface SubscribeOptions {
  /** Also deliver messages already in the inbox. */
  readonly replay?: boolean;
  /** Only deliver messages addressed to this service. */
  readonly service?: string;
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
  send(
    contactLabel: string,
    plaintext: Uint8Array,
    options?: SendOptions
  ): Promise<RouteOutcome>;
  onMessage(listener: MessageListener, options?: SubscribeOptions): () => void;
  /**
   * Hands every message addressed to a service to a local TCP port.
   * Returns a function that stops forwarding.
   */
  forward(service: string, target: ServiceTarget, options?: { readonly replay?: boolean }): () => void;
  /** Other devices running this identity. */
  readonly siblings: SiblingSync;
  /** Pulls messages this identity received on its other devices; returns how many were new. */
  sync(): Promise<number>;
  /** Every message sent and received by this identity, oldest first. */
  history(): readonly TrafficEntry[];
  /** Deletes a message everywhere: this device, sibling devices and replicas. */
  delete(packetId: string): boolean;
  /** Places missing copies of this identity's data on other nodes and delivers deletions. */
  replicate(): Promise<void>;
  /** Storage accounts: what is held for whom, measured bit rates and placement scores. */
  economy(): EconomyReport;
  /**
   * Signs a note handing some of the bit-moment credit you hold at node `at` to
   * `to`, for them to redeem there. This is how a dedicated storage node sells
   * the credit it harvests.
   */
  issueCredit(terms: { to: string; at: string; byteSeconds: number; ttlMs?: number }): CreditNote;
  /** Redeems a note received from someone else; true when its node accepted it. */
  redeemCredit(note: CreditNote): Promise<boolean>;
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
  interface Subscription {
    readonly listener: MessageListener;
    readonly service?: string;
  }
  const messageListeners = new Set<Subscription>();
  const notifyListener = async (
    subscription: Subscription,
    message: ReceivedMessage
  ): Promise<void> => {
    await Promise.resolve();
    if (!messageListeners.has(subscription)) {
      return;
    }
    if (subscription.service !== undefined && subscription.service !== message.service) {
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
    if (ledger.apply(record.senderIdentity.id, plaintext)) {
      return;
    }
    const message = receivedMessage(
      record.packetId,
      record.senderIdentity.id,
      record.receivedAt,
      plaintext
    );
    for (const subscription of messageListeners) {
      void notifyListener(subscription, message);
    }
  };
  const receivedMessage = (
    packetId: string,
    senderId: string,
    receivedAt: number,
    plaintext: Uint8Array
  ): ReceivedMessage => {
    const { service, body } = decodeServiceMessage(plaintext);
    return {
      packetId,
      senderId,
      receivedAt,
      ...(service === undefined ? {} : { service }),
      plaintext: body
    };
  };
  const subscribe = (
    listener: MessageListener,
    listenerOptions: SubscribeOptions
  ): (() => void) => {
    const replay = listenerOptions.replay === true ? inbox.list() : [];
    const subscription: Subscription = {
      listener,
      ...(listenerOptions.service === undefined ? {} : { service: listenerOptions.service })
    };
    messageListeners.add(subscription);
    if (replay.length > 0) {
      void (async () => {
        for (const summary of replay) {
          if (!messageListeners.has(subscription)) {
            return;
          }
          const plaintext = inbox.read(summary.packetId);
          if (plaintext !== undefined && !isSystemService(decodeServiceMessage(plaintext).service)) {
            await notifyListener(
              subscription,
              receivedMessage(summary.packetId, summary.senderId, summary.receivedAt, plaintext)
            );
          }
        }
      })();
    }
    return () => {
      messageListeners.delete(subscription);
    };
  };
  const acceptMessage = (
    packetId: string,
    envelope: MessageEnvelope,
    acceptOptions?: { readonly trustIntroduction?: boolean }
  ): boolean => {
    const isNewMessage = !inbox.has(packetId) && inbox.find(envelope) === undefined;
    const record = inbox.accept(packetId, envelope, acceptOptions);
    if (isNewMessage) {
      publishMessage(record);
    }
    return isNewMessage;
  };
  const ledger: Ledger = createLedger({
    identity,
    filePath: join(options.stateDirectory, "ledger.json"),
    contacts,
    inbox,
    append: (envelope) => {
      const digest = blobId(envelope);
      acceptMessage(`log-${digest}`, envelope, { trustIntroduction: true });
    },
    onContactApplied: (contact) => {
      if (
        contact.endpoint !== undefined &&
        !router.listRoutes().some((route) => route.id === contact.publicIdentity.id)
      ) {
        router.addRoute({
          id: contact.publicIdentity.id,
          endpoint: contact.endpoint,
          metrics: contact.metrics
        });
      }
    },
    onError
  });
  const acceptSynced = (envelope: MessageEnvelope): boolean => {
    if (inbox.isRemoved(envelope)) {
      return false;
    }
    return acceptMessage(`sync-${blobId(envelope)}`, envelope, { trustIntroduction: true });
  };
  const router = createRouter(
    identity,
    queue,
    (route, packet) => relaySessionServer?.hasSession(route.id)
      ? relaySessionServer.sendRoutedPacket(route.id, packet)
      : transport.sendRoutedPacket(route.endpoint, packet, identity, route.id),
    (envelope, packetId) => {
      acceptMessage(packetId, envelope);
    },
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
  let siblingsEndpoint: () => TransportEndpoint | undefined = () => undefined;
  const siblings = createSiblingSync({
    identity,
    filePath: join(options.stateDirectory, "siblings.json"),
    inbox,
    selfEndpoint: () => siblingsEndpoint(),
    accept: acceptSynced,
    onError
  });
  let vault: Vault | undefined;
  if (options.vault !== false) {
    vault = createVault({
      identity,
      filePath: join(options.stateDirectory, "vault.json"),
      inbox,
      contacts,
      selfEndpoint: () => siblingsEndpoint(),
      accept: acceptSynced,
      onError,
      ...options.vault
    });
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

  const selfEndpoint = (): TransportEndpoint | undefined =>
    options.advertiseHost === undefined || server.tcpAddress === undefined
      ? undefined
      : {
          transport: "tcp",
          address: { host: options.advertiseHost, port: server.tcpAddress.port }
        };
  siblingsEndpoint = selfEndpoint;
  peers = createPeerManager(
    {
      identity,
      contacts,
      router,
      siblings,
      ...(vault === undefined ? {} : { vault }),
      selfEndpoint,
      onError
    },
    options.peers
  );
  const peerManager = peers;

  const deleteMessage = (packetId: string): boolean => {
    const stored = inbox.entries().find((entry) => entry.packetId === packetId);
    const plaintext = stored === undefined ? undefined : inbox.read(packetId);
    const service = plaintext === undefined ? undefined : decodeServiceMessage(plaintext).service;
    // Ledger entries are permanent, except the record of a sent message.
    if (
      stored === undefined || plaintext === undefined ||
      isSystemService(service) && service !== "dtn.sent"
    ) {
      return false;
    }
    ledger.record({
      op: "delete",
      at: Date.now(),
      sender: stored.envelope.senderId,
      signature: stored.envelope.signature
    });
    inbox.remove(packetId);
    vault?.release(stored.envelope);
    void vault?.replicate().catch((error: unknown) => {
      onError(error instanceof Error ? error : new Error(String(error)));
    });
    return true;
  };
  const isHidden = (packetId: string): boolean => {
    const plaintext = inbox.read(packetId);
    return plaintext === undefined || isSystemService(decodeServiceMessage(plaintext).service);
  };
  const visibleInbox: MessageInbox = {
    ...inbox,
    list: () => inbox.list().filter((summary) => !isHidden(summary.packetId)),
    remove: deleteMessage
  };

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
    inbox: visibleInbox,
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
    siblings,
    sync: () => siblings.pullAll(),
    async send(contactLabel, plaintext, sendOptions = {}) {
      const contact = contacts.get(contactLabel) ?? contacts.getById(contactLabel);
      if (contact === undefined) {
        throw new Error(`Recipient contact is not bookmarked: ${contactLabel}`);
      }
      if (sendOptions.service !== undefined) {
        validateServiceName(sendOptions.service);
      }
      const payload = encodeServiceMessage(plaintext, sendOptions.service);
      const outcome = await router.send(sealMessage(identity, contact.publicIdentity, payload));
      ledger.record({
        op: "sent",
        at: Date.now(),
        to: contact.publicIdentity.id,
        ...(sendOptions.service === undefined ? {} : { service: sendOptions.service }),
        body: Buffer.from(plaintext).toString("base64")
      });
      return outcome;
    },
    history: () => ledger.history(),
    delete: deleteMessage,
    replicate: () => vault?.replicate() ?? Promise.resolve(),
    issueCredit(terms) {
      if (vault === undefined) {
        throw new Error("The vault is disabled on this node");
      }
      return vault.issueCredit(terms);
    },
    async redeemCredit(note) {
      if (vault === undefined) {
        throw new Error("The vault is disabled on this node");
      }
      return vault.redeem(note);
    },
    economy: () => vault?.economy() ?? {
      replicasWanted: 0,
      blobs: 0,
      fullyReplicated: 0,
      storedOutBytes: 0,
      heldBytes: 0,
      capacityBytes: 0,
      creditLineByteSeconds: 0,
      peers: []
    },
    forward(service, target, forwardOptions = {}) {
      validateServiceName(service);
      return subscribe(
        (message) => forwardToPort(target, message.plaintext),
        { service, ...(forwardOptions.replay === true ? { replay: true } : {}) }
      );
    },
    onMessage: (listener, listenerOptions = {}) => subscribe(listener, listenerOptions),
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
