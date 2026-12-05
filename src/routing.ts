import {
  createHash,
  createPublicKey,
  randomUUID,
  sign,
  verify,
  type KeyObject
} from "node:crypto";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import type {
  DeliveryReceipt,
  MessageQueue,
  QueueRoutingMetadata,
  QueuedMessage
} from "./message-queue.js";
import type {
  RoutedAcknowledgement
} from "./local-transport.js";
import { isTransportEndpoint, type TransportEndpoint } from "./transport-types.js";

const HARD_MAX_HOPS = 8;
const HARD_MAX_ROUTE_ATTEMPTS = 8;
const DEFAULT_MESSAGE_AGE_MS = 3 * 24 * 60 * 60 * 1000;
const HARD_MAX_MESSAGE_AGE_MS = 30 * 24 * 60 * 60 * 1000;
const HARD_MAX_PACKET_BYTES = 1024 * 1024;
const MAX_ROUTE_LATENCY_MS = 60_000;
const MAX_ROUTE_CARBON_GRAMS_PER_MB = 1_000;
const ROUTE_METRIC_DECAY = 0.8;

export interface RouteMetrics {
  readonly latencyMs: number;
  readonly successRate: number;
  readonly load: number;
  readonly carbonGramsPerMb: number;
}

export interface RouterRoute {
  readonly id: string;
  readonly endpoint: TransportEndpoint;
  readonly kind: "relay" | "direct";
  readonly metrics?: Partial<RouteMetrics>;
}

export interface RoutedPacket {
  readonly version: 1;
  readonly packetId: string;
  readonly originId: string;
  readonly recipientId: string;
  readonly envelope: MessageEnvelope;
  readonly hops: number;
  readonly visited: readonly string[];
  readonly createdAt: number;
  readonly expiresAt: number;
}

export interface RouterOptions {
  readonly maxHops?: number;
  readonly maxRouteAttempts?: number;
  readonly maxMessageAgeMs?: number;
  readonly now?: () => number;
  readonly onRouteMetricsUpdated?: (routeId: string, metrics: RouteMetrics) => void;
  readonly onMetricsError?: (error: Error) => void;
  /**
   * Retries queued packets immediately when a route is added or its endpoint
   * changes, instead of waiting out the retry backoff.
   */
  readonly retryOnRouteAdded?: boolean;
  /** Called for every queued message processed by a retry run (delivered or failed). */
  readonly onQueuedResult?: (item: QueuedMessage) => void;
}

export interface RetryWorkerOptions {
  readonly intervalMs?: number;
  readonly maxAttempts?: number;
  readonly onError?: (error: Error) => void;
}

export interface RetryWorker {
  stop(): void;
}

export type RoutedPacketHandler = (
  route: RouterRoute,
  packet: RoutedPacket
) => void | RoutedAcknowledgement | Promise<void | RoutedAcknowledgement>;

export type RouteOutcome =
  | { readonly status: "delivered"; readonly packetId: string; readonly receipt?: DeliveryReceipt }
  | { readonly status: "forwarded"; readonly packetId: string; readonly via: string; readonly receipt?: DeliveryReceipt }
  | { readonly status: "queued"; readonly packetId: string; readonly queueId: string; readonly reason: string }
  | { readonly status: "duplicate"; readonly packetId: string }
  | { readonly status: "expired"; readonly packetId: string }
  | { readonly status: "hop-limit"; readonly packetId: string };

export interface Router {
  readonly identityId: string;
  addRoute(route: RouterRoute): void;
  removeRoute(id: string): boolean;
  listRoutes(): readonly RouterRoute[];
  send(envelope: MessageEnvelope): Promise<RouteOutcome>;
  forward(packet: RoutedPacket): Promise<RouteOutcome>;
  accept(packet: RoutedPacket): Promise<RoutedAcknowledgement>;
  retryQueued(options?: {
    readonly now?: number;
    readonly maxAttempts?: number;
    readonly force?: boolean;
  }): Promise<readonly QueuedMessage[]>;
  startRetryWorker(options?: RetryWorkerOptions): RetryWorker;
}

interface MutableRoute {
  route: RouterRoute;
  latencyMs: number;
  successRate: number;
  load: number;
  carbonGramsPerMb: number;
}

interface UnsignedDeliveryReceipt extends Omit<DeliveryReceipt, "signature"> {}

function receiptPayload(receipt: UnsignedDeliveryReceipt): Buffer {
  return Buffer.from(JSON.stringify(receipt));
}

function encode(bytes: Buffer): string {
  return bytes.toString("base64url");
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

export function validateDeliveryReceipt(
  receipt: DeliveryReceipt,
  expectedPacketId?: string
): void {
  if (
    receipt.version !== 1 ||
    typeof receipt.packetId !== "string" ||
    typeof receipt.originId !== "string" ||
    typeof receipt.recipientId !== "string" ||
    !Number.isInteger(receipt.deliveredAt) ||
    typeof receipt.signature !== "string" ||
    typeof receipt.identity !== "object" ||
    receipt.identity === null ||
    receipt.identity.id !== receipt.recipientId ||
    expectedPacketId !== undefined && receipt.packetId !== expectedPacketId
  ) {
    throw new Error("Delivery receipt is invalid");
  }
  const signingKeyBytes = decode(receipt.identity.signingKey);
  const keyId = createHash("sha256").update(signingKeyBytes).digest("hex");
  if (keyId !== receipt.recipientId) {
    throw new Error("Delivery receipt identity does not match recipient");
  }

  const signingKey: KeyObject = createPublicKey({
    key: signingKeyBytes,
    format: "der",
    type: "spki"
  });
  const { signature, ...unsigned } = receipt;
  if (!verify(null, receiptPayload(unsigned), signingKey, decode(signature))) {
    throw new Error("Delivery receipt signature is invalid");
  }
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

function validateRoute(route: RouterRoute): void {
  if (
    typeof route.id !== "string" ||
    route.id.length === 0 ||
    (route.kind !== "relay" && route.kind !== "direct") ||
    !isTransportEndpoint(route.endpoint)
  ) {
    throw new Error("Router route is invalid");
  }
  const metrics = route.metrics;
  if (metrics && (
    metrics.latencyMs !== undefined &&
      (!Number.isFinite(metrics.latencyMs) || metrics.latencyMs < 0 || metrics.latencyMs > MAX_ROUTE_LATENCY_MS) ||
    metrics.successRate !== undefined && (!Number.isFinite(metrics.successRate) || metrics.successRate < 0 || metrics.successRate > 1) ||
    metrics.load !== undefined && (!Number.isFinite(metrics.load) || metrics.load < 0 || metrics.load > 1) ||
    metrics.carbonGramsPerMb !== undefined &&
      (!Number.isFinite(metrics.carbonGramsPerMb) ||
        metrics.carbonGramsPerMb < 0 ||
        metrics.carbonGramsPerMb > MAX_ROUTE_CARBON_GRAMS_PER_MB)
  )) {
    throw new Error("Router route metrics are invalid");
  }
}

function packetBytes(packet: RoutedPacket): number {
  return Buffer.byteLength(JSON.stringify(packet));
}

function metadata(packet: RoutedPacket): QueueRoutingMetadata {
  return {
    packetId: packet.packetId,
    originId: packet.originId,
    hops: packet.hops,
    visited: packet.visited,
    expiresAt: packet.expiresAt
  };
}

function createDeliveryReceipt(identity: Identity, packet: RoutedPacket, deliveredAt: number): DeliveryReceipt {
  const unsigned: UnsignedDeliveryReceipt = {
    version: 1,
    packetId: packet.packetId,
    originId: packet.originId,
    recipientId: packet.recipientId,
    deliveredAt,
    identity: identity.publicIdentity
  };
  return {
    ...unsigned,
    signature: encode(sign(null, receiptPayload(unsigned), identity.signingPrivateKey))
  };
}

export function createRouter(
  identity: Identity,
  queue: MessageQueue,
  sendToRoute: RoutedPacketHandler,
  deliver: (envelope: MessageEnvelope, packetId: string) => void | Promise<void>,
  options: RouterOptions = {}
): Router {
  const identityId = identity.publicIdentity.id;
  if (!/^[a-f0-9]{64}$/.test(identityId)) {
    throw new Error("Router identity ID is invalid");
  }
  const maxHops = options.maxHops ?? HARD_MAX_HOPS;
  const maxRouteAttempts = options.maxRouteAttempts ?? HARD_MAX_ROUTE_ATTEMPTS;
  const maxMessageAgeMs = options.maxMessageAgeMs ?? DEFAULT_MESSAGE_AGE_MS;
  if (!Number.isInteger(maxHops) || maxHops < 1 || maxHops > HARD_MAX_HOPS) {
    throw new Error(`Router maxHops must be between 1 and ${HARD_MAX_HOPS}`);
  }
  if (
    !Number.isInteger(maxRouteAttempts) ||
    maxRouteAttempts < 1 ||
    maxRouteAttempts > HARD_MAX_ROUTE_ATTEMPTS
  ) {
    throw new Error(`Router maxRouteAttempts must be between 1 and ${HARD_MAX_ROUTE_ATTEMPTS}`);
  }
  if (!Number.isInteger(maxMessageAgeMs) || maxMessageAgeMs < 1 || maxMessageAgeMs > HARD_MAX_MESSAGE_AGE_MS) {
    throw new Error(`Router maxMessageAgeMs must be between 1 and ${HARD_MAX_MESSAGE_AGE_MS}`);
  }

  const now = options.now ?? Date.now;
  const routes = new Map<string, MutableRoute>();

  const score = (route: MutableRoute): number => {
    const latency = route.latencyMs / MAX_ROUTE_LATENCY_MS;
    const carbon = route.carbonGramsPerMb / MAX_ROUTE_CARBON_GRAMS_PER_MB;
    return (1 - route.successRate) * 0.5 +
      latency * 0.2 +
      route.load * 0.2 +
      carbon * 0.1;
  };

  const reportMetrics = (route: MutableRoute): void => {
    if (options.onRouteMetricsUpdated === undefined) {
      return;
    }
    try {
      options.onRouteMetricsUpdated(route.route.id, {
        latencyMs: route.latencyMs,
        successRate: route.successRate,
        load: route.load,
        carbonGramsPerMb: route.carbonGramsPerMb
      });
    } catch (error) {
      const reportedError = error instanceof Error ? error : new Error(String(error));
      if (options.onMetricsError === undefined) {
        console.error("Unable to persist route metrics:", reportedError);
        return;
      }
      try {
        options.onMetricsError(reportedError);
      } catch (handlerError) {
        console.error("Route metrics error handler failed:", handlerError);
      }
    }
  };

  const attemptRoutes = async (packet: RoutedPacket, time: number): Promise<RouteOutcome> => {
    if (packet.expiresAt <= time) {
      return { status: "expired", packetId: packet.packetId };
    }
    if (packet.hops >= maxHops) {
      return { status: "hop-limit", packetId: packet.packetId };
    }
    if (packetBytes(packet) > HARD_MAX_PACKET_BYTES) {
      throw new Error("Routed packet exceeds the size limit");
    }

    const nextPacket: RoutedPacket = {
      ...packet,
      hops: packet.hops + 1,
      visited: [...packet.visited, identityId]
    };
    const available = [...routes.values()].filter((entry) =>
      !packet.visited.includes(entry.route.id) &&
      (entry.route.kind === "relay" || entry.route.id === packet.recipientId)
    );
    const relayCandidates = available
      .filter((entry) => entry.route.kind === "relay")
      .sort((a, b) => score(a) - score(b));
    const directCandidates = available
      .filter((entry) => entry.route.kind === "direct")
      .sort((a, b) => score(a) - score(b));
    const relaySlots = directCandidates.length > 0 && maxRouteAttempts > 1
      ? maxRouteAttempts - 1
      : maxRouteAttempts;
    const candidates = [
      ...relayCandidates.slice(0, relaySlots),
      ...directCandidates.slice(0, maxRouteAttempts - Math.min(relayCandidates.length, relaySlots))
    ];
    let lastError = "No eligible relay or direct route";

    for (const candidate of candidates) {
      const startedAt = now();
      try {
        const acknowledgement = await sendToRoute(candidate.route, nextPacket);
        if (
          acknowledgement !== undefined &&
          (
            !acknowledgement.accepted ||
            acknowledgement.packetId !== packet.packetId ||
            acknowledgement.authenticatedPeerId !== undefined &&
            acknowledgement.authenticatedPeerId !== candidate.route.id
          )
        ) {
          throw new Error("Relay returned an invalid custody acknowledgement");
        }
        let receipt: DeliveryReceipt | undefined;
        if (acknowledgement?.receipt !== undefined) {
          validateDeliveryReceipt(acknowledgement.receipt, packet.packetId);
          if (
            acknowledgement.receipt.originId !== packet.originId ||
            acknowledgement.receipt.recipientId !== packet.recipientId
          ) {
            throw new Error("Delivery receipt does not match the routed message");
          }
          receipt = acknowledgement.receipt;
        }
        const elapsed = Math.max(0, now() - startedAt);
        candidate.latencyMs = Math.min(
          MAX_ROUTE_LATENCY_MS,
          candidate.latencyMs * ROUTE_METRIC_DECAY + elapsed * (1 - ROUTE_METRIC_DECAY)
        );
        candidate.successRate = Math.min(
          1,
          candidate.successRate * ROUTE_METRIC_DECAY + (1 - ROUTE_METRIC_DECAY)
        );
        reportMetrics(candidate);
        return {
          status: "forwarded",
          packetId: packet.packetId,
          via: candidate.route.id,
          ...(receipt === undefined ? {} : { receipt })
        };
      } catch (error) {
        candidate.successRate = Math.max(0, candidate.successRate * ROUTE_METRIC_DECAY);
        reportMetrics(candidate);
        lastError = error instanceof Error ? error.message : String(error);
      }
    }

    return {
      status: "queued",
      packetId: packet.packetId,
      queueId: "",
      reason: lastError
    };
  };

  const process = async (packet: RoutedPacket): Promise<RouteOutcome> => {
    if (!isEnvelope(packet.envelope) || packet.recipientId !== packet.envelope.recipientId) {
      throw new Error("Routed packet contains an invalid message envelope");
    }
    if (
      packet.version !== 1 ||
      typeof packet.packetId !== "string" ||
      packet.packetId.length === 0 ||
      packet.originId !== packet.envelope.senderId ||
      !Number.isInteger(packet.hops) ||
      packet.hops < 0 ||
      packet.hops > maxHops ||
      !Array.isArray(packet.visited) ||
      packet.visited.length !== packet.hops ||
      packet.visited.length > maxHops ||
      packet.visited.some((id) => typeof id !== "string") ||
      new Set(packet.visited).size !== packet.visited.length ||
      !Number.isInteger(packet.createdAt) ||
      !Number.isInteger(packet.expiresAt) ||
      packet.expiresAt <= packet.createdAt ||
      packet.expiresAt - packet.createdAt > maxMessageAgeMs
    ) {
      throw new Error("Routed packet metadata is invalid or exceeds configured bounds");
    }

    const time = now();
    if (packet.expiresAt <= time) {
      return { status: "expired", packetId: packet.packetId };
    }
    if (packet.visited.includes(identityId)) {
      throw new Error("Routed packet contains a routing loop");
    }
    let item = queue.list().find((queued) => queued.routing?.packetId === packet.packetId);
    const storedReceipt = item?.routing?.receipt;
    if (item?.status === "delivered" && storedReceipt !== undefined) {
      return {
        status: "delivered",
        packetId: packet.packetId,
        receipt: storedReceipt
      };
    }
    if (item === undefined) {
      item = queue.enqueue(packet.envelope, {
        recipientId: packet.recipientId,
        now: time,
        nextAttemptAt: time,
        routing: metadata(packet)
      });
    }
    if (packet.recipientId === identityId) {
      try {
        await deliver(packet.envelope, packet.packetId);
        const receipt = createDeliveryReceipt(identity, packet, time);
        queue.markDelivered(item.id, receipt);
        return { status: "delivered", packetId: packet.packetId, receipt };
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        queue.markFailed(item.id, reason, time, time + 30_000);
        return { status: "queued", packetId: packet.packetId, queueId: item.id, reason };
      }
    }

    const outcome = await attemptRoutes(packet, time);
    if (outcome.status === "forwarded") {
      if (outcome.receipt !== undefined) {
        queue.markDelivered(item.id, outcome.receipt);
        return {
          status: "delivered",
          packetId: packet.packetId,
          receipt: outcome.receipt
        };
      }
      queue.markAwaitingReceipt(item.id, time, time + 30_000);
      return outcome;
    }
    const reason = outcome.status === "queued"
      ? outcome.reason
      : `Message route ${outcome.status}`;
    queue.markFailed(item.id, reason, time, time + 30_000);
    return {
      status: "queued",
      packetId: packet.packetId,
      queueId: item.id,
      reason
    };
  };

  const runQueuedRetries = async (
    retryOptions: {
      readonly now?: number;
      readonly maxAttempts?: number;
      readonly force?: boolean;
    } = {}
  ): Promise<readonly QueuedMessage[]> => {
    const retryAt = retryOptions.now ?? now();
    const maxAttempts = retryOptions.maxAttempts ?? 100;
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) {
      throw new Error("Queued route maxAttempts must be between 1 and 100");
    }
    const processed = await queue.retryDue(async (item) => {
      if (item.routing === undefined) {
        throw new Error("Queued message has no bounded routing metadata");
      }
      const packet: RoutedPacket = {
        version: 1,
        packetId: item.routing.packetId,
        originId: item.routing.originId,
        recipientId: item.recipientId,
        envelope: item.envelope,
        hops: item.routing.hops,
        visited: item.routing.visited,
        createdAt: item.createdAt,
        expiresAt: item.routing.expiresAt
      };
      if (packet.expiresAt <= retryAt) {
        throw new Error("Queued route has expired");
      }
      if (packet.recipientId === identityId) {
        await deliver(packet.envelope, packet.packetId);
        return createDeliveryReceipt(identity, packet, retryAt);
      }
      const result = await attemptRoutes(packet, retryAt);
      if (result.status !== "forwarded" || result.receipt === undefined) {
        throw new Error(`No end-to-end receipt available (${result.status})`);
      }
      validateDeliveryReceipt(result.receipt, packet.packetId);
      return result.receipt;
    }, {
      now: retryAt,
      maxAttempts,
      requireDeliveryReceipt: true,
      force: retryOptions.force
    });
    for (const item of processed) {
      try {
        options.onQueuedResult?.(item);
      } catch {
        // Observer failures must not disturb delivery.
      }
    }
    return processed;
  };
  let retryChain: Promise<void> = Promise.resolve();
  const retryQueued = (
    retryOptions?: {
      readonly now?: number;
      readonly maxAttempts?: number;
      readonly force?: boolean;
    }
  ): Promise<readonly QueuedMessage[]> => {
    const result = retryChain.then(() => runQueuedRetries(retryOptions));
    retryChain = result.then(() => undefined, () => undefined);
    return result;
  };

  const startRetryWorker = (workerOptions: RetryWorkerOptions = {}): RetryWorker => {
    const intervalMs = workerOptions.intervalMs ?? 30_000;
    const maxAttempts = workerOptions.maxAttempts ?? 100;
    if (!Number.isInteger(intervalMs) || intervalMs < 100 || intervalMs > 3_600_000) {
      throw new Error("Retry worker intervalMs must be between 100 and 3600000");
    }
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) {
      throw new Error("Retry worker maxAttempts must be between 1 and 100");
    }
    const onError = workerOptions.onError ?? ((error: Error) => {
      console.error("DTN retry worker failed:", error);
    });
    let active = false;
    let stopped = false;
    const tick = (): void => {
      if (active || stopped) {
        return;
      }
      active = true;
      void retryQueued({ maxAttempts })
        .catch((error: unknown) => {
          onError(error instanceof Error ? error : new Error(String(error)));
        })
        .finally(() => {
          active = false;
        });
    };
    const timer = setInterval(tick, intervalMs);
    tick();
    return {
      stop() {
        stopped = true;
        clearInterval(timer);
      }
    };
  };

  return {
    identityId,
    addRoute(route) {
      validateRoute(route);
      const metrics = route.metrics ?? {};
      const current = routes.get(route.id);
      const routeChanged = current === undefined ||
        JSON.stringify(current.route.endpoint) !== JSON.stringify(route.endpoint) ||
        current.route.kind !== route.kind;
      routes.set(route.id, {
        route,
        latencyMs: metrics.latencyMs ?? current?.latencyMs ?? 1000,
        successRate: metrics.successRate ?? current?.successRate ?? 0.8,
        load: metrics.load ?? current?.load ?? 0.5,
        carbonGramsPerMb: metrics.carbonGramsPerMb ?? current?.carbonGramsPerMb ?? 100
      });
      if (options.retryOnRouteAdded === true && routeChanged) {
        setImmediate(() => {
          retryQueued({ force: true }).catch((error: unknown) => {
            options.onMetricsError?.(error instanceof Error ? error : new Error(String(error)));
          });
        });
      }
    },
    removeRoute(id) {
      return routes.delete(id);
    },
    listRoutes() {
      return [...routes.values()].map(({ route, latencyMs, successRate, load, carbonGramsPerMb }) => ({
        ...route,
        metrics: { latencyMs, successRate, load, carbonGramsPerMb }
      }));
    },
    async send(envelope) {
      if (!isEnvelope(envelope)) {
        throw new Error("Cannot route an invalid message envelope");
      }
      const createdAt = now();
      const packet: RoutedPacket = {
        version: 1,
        packetId: randomUUID(),
        originId: envelope.senderId,
        recipientId: envelope.recipientId,
        envelope,
        hops: 0,
        visited: [],
        createdAt,
        expiresAt: createdAt + maxMessageAgeMs
      };
      return process(packet);
    },
    forward: process,
    async accept(packet) {
      const outcome = await process(packet);
      if (outcome.status === "expired" || outcome.status === "hop-limit") {
        throw new Error(`Routed packet was not accepted (${outcome.status})`);
      }
      return {
        accepted: true,
        packetId: packet.packetId,
        ...(
          "receipt" in outcome && outcome.receipt !== undefined
            ? { receipt: outcome.receipt }
            : {}
        )
      };
    },
    retryQueued,
    startRetryWorker
  };
}
