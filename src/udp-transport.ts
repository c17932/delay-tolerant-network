import {
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  verify
} from "node:crypto";
import {
  createSocket,
  type RemoteInfo,
  type Socket
} from "node:dgram";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";
import type { DeliveryReceipt } from "./message-queue.js";
import type {
  EnvelopeHandler,
  RoutedAcknowledgement,
  TransportErrorHandler,
  TransportListenOptions
} from "./local-transport.js";
import {
  isLocalAddress,
  type LocalAddress,
  type TaggedTransportEndpoint,
  type TransportEndpoint
} from "./transport-types.js";
import type { DtnTransport, TransportServer } from "./transport.js";
import type { RoutedPacket } from "./routing.js";

export const UDP_MAX_DATAGRAM_BYTES = 60 * 1024;
const ACK_TIMEOUT_MS = 400;
const MAX_SEND_ATTEMPTS = 3;
const REQUEST_CACHE_TTL_MS = 5 * 60_000;
const MAX_CACHED_REQUESTS = 4096;
const MAX_PEER_BUCKETS = 4096;
const MAX_GLOBAL_IN_FLIGHT = 1024;

interface UdpRequest {
  readonly protocol: "dtn-udp-v1";
  readonly kind: "envelope" | "routed";
  readonly requestId: string;
  readonly identity: PublicIdentity;
  readonly nonce: string;
  readonly payload: MessageEnvelope | RoutedPacket;
  readonly signature: string;
}

interface UdpAcknowledgement {
  readonly kind: "ack";
  readonly protocol: "dtn-link-ack-v1";
  readonly accepted: true;
  readonly packetId: string;
  readonly identity: PublicIdentity;
  readonly nonce: string;
  readonly receipt?: DeliveryReceipt;
  readonly signature: string;
}

interface AckResult {
  readonly fingerprint: string;
  readonly expiresAt: number;
  readonly receipt?: DeliveryReceipt;
}

interface PendingRequest {
  readonly fingerprint: string;
  readonly result: Promise<AckResult>;
}

interface PeerAdmissionBucket {
  readonly timestamps: number[];
  inFlight: number;
}

type UdpEndpoint = TaggedTransportEndpoint & {
  readonly transport: "udp4" | "udp6";
  readonly address: LocalAddress;
};

function encode(value: Buffer): string {
  return value.toString("base64url");
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPublicIdentity(value: unknown): value is PublicIdentity {
  return isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.signingKey === "string" &&
    typeof value.encryptionKey === "string" &&
    typeof value.encryptionKeyProof === "string";
}

function requestAuthenticationPayload(
  kind: UdpRequest["kind"],
  payload: UdpRequest["payload"],
  requestId: string,
  identityId: string,
  nonce: string
): Buffer {
  return Buffer.from(JSON.stringify({
    protocol: "dtn-link-auth-v1",
    kind,
    requestId,
    identityId,
    nonce,
    payload
  }));
}

function acknowledgementPayload(
  acknowledgement: Omit<UdpAcknowledgement, "kind" | "signature">
): Buffer {
  const { protocol, accepted, packetId, identity, nonce, receipt } = acknowledgement;
  return Buffer.from(JSON.stringify({
    protocol,
    accepted,
    packetId,
    identity,
    nonce,
    ...(receipt === undefined ? {} : { receipt })
  }));
}

function makeRequest(
  kind: UdpRequest["kind"],
  payload: UdpRequest["payload"],
  requestId: string,
  identity: Identity,
  nonce = encode(randomBytes(32))
): UdpRequest {
  const signature = encode(sign(
    null,
    requestAuthenticationPayload(
      kind,
      payload,
      requestId,
      identity.publicIdentity.id,
      nonce
    ),
    identity.signingPrivateKey
  ));
  return {
    protocol: "dtn-udp-v1",
    kind,
    requestId,
    identity: identity.publicIdentity,
    nonce,
    payload,
    signature
  };
}

function parseRequest(data: Buffer): UdpRequest {
  const value: unknown = JSON.parse(data.toString("utf8"));
  if (
    !isRecord(value) ||
    value.protocol !== "dtn-udp-v1" ||
    value.kind !== "envelope" && value.kind !== "routed" ||
    typeof value.requestId !== "string" ||
    value.requestId.length === 0 ||
    value.requestId.length > 128 ||
    !isPublicIdentity(value.identity) ||
    typeof value.nonce !== "string" ||
    typeof value.signature !== "string" ||
    !isRecord(value.payload)
  ) {
    throw new Error("Received an invalid UDP transport request");
  }
  return value as unknown as UdpRequest;
}

function requestFingerprint(request: UdpRequest): string {
  return createHash("sha256")
    .update(JSON.stringify({ kind: request.kind, payload: request.payload }))
    .digest("hex");
}

function validateRequest(request: UdpRequest): void {
  validatePublicIdentity(request.identity);
  const nonce = decode(request.nonce);
  if (nonce.length < 16 || nonce.length > 64) {
    throw new Error("UDP transport authentication nonce is invalid");
  }
  if (
    request.kind === "routed" &&
    (!("packetId" in request.payload) ||
      typeof request.payload.packetId !== "string" ||
      request.payload.packetId !== request.requestId)
  ) {
    throw new Error("UDP routed request ID does not match its packet");
  }
  if (
    request.kind === "envelope" &&
    (!("senderId" in request.payload) ||
      request.payload.senderId !== request.identity.id)
  ) {
    throw new Error("UDP envelope sender does not match the authenticated peer");
  }
  const signingKey = createPublicKey({
    key: decode(request.identity.signingKey),
    format: "der",
    type: "spki"
  });
  if (!verify(
    null,
    requestAuthenticationPayload(
      request.kind,
      request.payload,
      request.requestId,
      request.identity.id,
      request.nonce
    ),
    signingKey,
    decode(request.signature)
  )) {
    throw new Error("UDP transport request signature is invalid");
  }
}

function createAcknowledgement(
  identity: Identity,
  requestId: string,
  nonce: string,
  receipt?: DeliveryReceipt
): UdpAcknowledgement {
  const unsigned: Omit<UdpAcknowledgement, "kind" | "signature"> = {
    protocol: "dtn-link-ack-v1",
    accepted: true,
    packetId: requestId,
    identity: identity.publicIdentity,
    nonce,
    ...(receipt === undefined ? {} : { receipt })
  };
  return {
    kind: "ack",
    ...unsigned,
    signature: encode(sign(
      null,
      acknowledgementPayload(unsigned),
      identity.signingPrivateKey
    ))
  };
}

function parseAcknowledgement(
  data: Buffer,
  request: UdpRequest,
  expectedPeerId: string
): RoutedAcknowledgement {
  const value: unknown = JSON.parse(data.toString("utf8"));
  if (
    !isRecord(value) ||
    value.kind !== "ack" ||
    value.protocol !== "dtn-link-ack-v1" ||
    value.accepted !== true ||
    value.packetId !== request.requestId ||
    !isPublicIdentity(value.identity) ||
    value.identity.id !== expectedPeerId ||
    value.nonce !== request.nonce ||
    typeof value.signature !== "string" ||
    "receipt" in value && value.receipt !== undefined && !isRecord(value.receipt)
  ) {
    throw new Error("Received an invalid UDP transport acknowledgement");
  }
  const identity = value.identity;
  validatePublicIdentity(identity);
  const unsigned: Omit<UdpAcknowledgement, "kind" | "signature"> = {
    protocol: "dtn-link-ack-v1",
    accepted: true,
    packetId: request.requestId,
    identity,
    nonce: request.nonce,
    ...(
      "receipt" in value && value.receipt !== undefined
        ? { receipt: value.receipt as DeliveryReceipt }
        : {}
    )
  };
  const signingKey = createPublicKey({
    key: decode(identity.signingKey),
    format: "der",
    type: "spki"
  });
  if (!verify(
    null,
    acknowledgementPayload(unsigned),
    signingKey,
    decode(value.signature)
  )) {
    throw new Error("UDP transport acknowledgement signature is invalid");
  }
  return {
    accepted: true,
    packetId: request.requestId,
    authenticatedPeerId: identity.id,
    identity,
    nonce: request.nonce,
    signature: value.signature,
    ...(
      "receipt" in value && value.receipt !== undefined
        ? { receipt: value.receipt as DeliveryReceipt }
        : {}
    )
  };
}

function sendRequest(
  endpoint: UdpEndpoint,
  request: UdpRequest,
  expectedPeerId: string
): Promise<RoutedAcknowledgement> {
  const address = endpoint.address;
  if (!isLocalAddress(address)) {
    throw new Error("UDP endpoint address must contain a host and port");
  }
  const payload = Buffer.from(JSON.stringify(request));
  if (payload.length > UDP_MAX_DATAGRAM_BYTES) {
    throw new Error(`UDP request exceeds the ${UDP_MAX_DATAGRAM_BYTES}-byte datagram limit`);
  }

  return new Promise<RoutedAcknowledgement>((resolvePromise, rejectPromise) => {
    const socket = createSocket(endpoint.transport);
    let completed = false;
    let attempts = 0;
    let timer: NodeJS.Timeout | undefined;
    const finish = (error?: Error, acknowledgement?: RoutedAcknowledgement): void => {
      if (completed) {
        return;
      }
      completed = true;
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      socket.removeAllListeners("message");
      try {
        socket.close();
      } catch (closeError) {
        const reportedCloseError = closeError instanceof Error
          ? closeError
          : new Error(String(closeError));
        rejectPromise(error === undefined
          ? reportedCloseError
          : new AggregateError(
              [error, reportedCloseError],
              "UDP request failed and its socket did not close cleanly"
            ));
        return;
      }
      if (error !== undefined) {
        rejectPromise(error);
      } else if (acknowledgement !== undefined) {
        resolvePromise(acknowledgement);
      } else {
        rejectPromise(new Error("UDP request completed without an acknowledgement"));
      }
    };
    socket.on("error", (error) => finish(error));
    socket.on("message", (data) => {
      try {
        finish(undefined, parseAcknowledgement(data, request, expectedPeerId));
      } catch {
        // Ignore unauthenticated or malformed datagrams and wait for a valid reply.
      }
    });

    const sendAttempt = (): void => {
      attempts += 1;
      socket.send(payload, address.port, address.host, (error) => {
        if (error !== null) {
          finish(error);
        }
      });
      timer = setTimeout(() => {
        if (attempts < MAX_SEND_ATTEMPTS) {
          sendAttempt();
        } else {
          finish(new Error("Timed out waiting for a UDP transport acknowledgement"));
        }
      }, ACK_TIMEOUT_MS);
    };
    sendAttempt();
  });
}

function isUdpEndpoint(
  endpoint: TransportEndpoint
): endpoint is UdpEndpoint {
  return "transport" in endpoint &&
    (endpoint.transport === "udp4" || endpoint.transport === "udp6") &&
    isLocalAddress(endpoint.address);
}

export const udpTransport: DtnTransport = {
  async listen(onEnvelope, onError, options): Promise<TransportServer> {
    validatePublicIdentity(options.identity.publicIdentity);
    if (
      options.authorizedPeerIds !== undefined &&
      (
        options.authorizedPeerIds.length > 1024 ||
        options.authorizedPeerIds.some((id) => !/^[a-f0-9]{64}$/.test(id))
      )
    ) {
      throw new Error("UDP transport authorizedPeerIds list is invalid");
    }
    if (options.authorizedPeerIds === undefined && options.isPeerAuthorized === undefined) {
      throw new Error("UDP transport requires an explicit peer allow-list or authorization callback");
    }
    const maxPacketsPerMinute = options.maxRoutedPacketsPerMinutePerPeer ?? 60;
    const maxConcurrent = options.maxConcurrentRoutedPacketsPerPeer ?? 4;
    if (
      !Number.isInteger(maxPacketsPerMinute) ||
      maxPacketsPerMinute < 1 ||
      maxPacketsPerMinute > 10_000 ||
      !Number.isInteger(maxConcurrent) ||
      maxConcurrent < 1 ||
      maxConcurrent > 100
    ) {
      throw new Error("UDP transport admission limits are invalid");
    }

    const host = options.host ?? "127.0.0.1";
    const port = options.port ?? 0;
    if (
      host.length === 0 ||
      !Number.isInteger(port) ||
      port < 0 ||
      port > 65535
    ) {
      throw new Error("UDP listen address is invalid");
    }
    const family = host.includes(":") ? "udp6" : "udp4";
    const socket: Socket = createSocket(family);
    try {
      await new Promise<void>((resolvePromise, rejectPromise) => {
        const onBindError = (error: Error): void => {
          socket.off("listening", onListening);
          rejectPromise(error);
        };
        const onListening = (): void => {
          socket.off("error", onBindError);
          resolvePromise();
        };
        socket.once("error", onBindError);
        socket.once("listening", onListening);
        socket.bind(port, host);
      });
    } catch (error) {
      try {
        socket.close();
      } catch (closeError) {
        throw new AggregateError(
          [error, closeError],
          "UDP listener failed to bind and its socket did not close cleanly"
        );
      }
      throw error;
    }

    const socketAddress = socket.address();
    const transportName = socketAddress.family === "IPv6" ? "udp6" : "udp4";
    const boundAddress: LocalAddress = {
      host: socketAddress.address,
      port: socketAddress.port
    };
    const peerBuckets = new Map<string, PeerAdmissionBucket>();
    const cache = new Map<string, AckResult>();
    const pending = new Map<string, PendingRequest>();
    const allowedPeerIds = new Set(options.authorizedPeerIds ?? []);
    let globalInFlight = 0;

    const pruneCache = (now: number): void => {
      for (const [key, result] of cache) {
        if (result.expiresAt <= now) {
          cache.delete(key);
        }
      }
      while (cache.size >= MAX_CACHED_REQUESTS) {
        const oldest = cache.keys().next().value as string | undefined;
        if (oldest === undefined) {
          return;
        }
        cache.delete(oldest);
      }
    };

    const processRequest = async (request: UdpRequest): Promise<AckResult> => {
      validateRequest(request);
      const peerId = request.identity.id;
      const authorized = options.isPeerAuthorized?.(peerId, request.identity) ?? allowedPeerIds.has(peerId);
      if (!authorized) {
        throw new Error("UDP peer identity is not authorized");
      }
      const key = `${peerId}:${request.requestId}`;
      const fingerprint = requestFingerprint(request);
      pruneCache(Date.now());

      const cached = cache.get(key);
      if (cached !== undefined) {
        if (cached.fingerprint !== fingerprint) {
          throw new Error("UDP request ID was reused for a different payload");
        }
        if (request.kind === "envelope") {
          return cached;
        }
        cache.delete(key);
      }
      const inFlight = pending.get(key);
      if (inFlight !== undefined) {
        if (inFlight.fingerprint !== fingerprint) {
          throw new Error("UDP request ID was reused for a different payload");
        }
        return inFlight.result;
      }

      const now = Date.now();
      if (!peerBuckets.has(peerId) && peerBuckets.size >= MAX_PEER_BUCKETS) {
        for (const [id, existingBucket] of peerBuckets) {
          while (
            existingBucket.timestamps.length > 0 &&
            existingBucket.timestamps[0]! <= now - 60_000
          ) {
            existingBucket.timestamps.shift();
          }
          if (existingBucket.inFlight === 0 && existingBucket.timestamps.length === 0) {
            peerBuckets.delete(id);
          }
          if (peerBuckets.size < MAX_PEER_BUCKETS) {
            break;
          }
        }
      }
      if (!peerBuckets.has(peerId) && peerBuckets.size >= MAX_PEER_BUCKETS) {
        throw new Error("UDP peer admission table is full");
      }
      if (globalInFlight >= MAX_GLOBAL_IN_FLIGHT) {
        throw new Error("UDP transport is at its concurrent request limit");
      }
      const bucket = peerBuckets.get(peerId) ?? { timestamps: [], inFlight: 0 };
      while (bucket.timestamps.length > 0 && bucket.timestamps[0]! <= now - 60_000) {
        bucket.timestamps.shift();
      }
      if (bucket.timestamps.length >= maxPacketsPerMinute) {
        throw new Error("UDP peer exceeded the packet rate limit");
      }
      if (bucket.inFlight >= maxConcurrent) {
        throw new Error("UDP peer exceeded the concurrent packet limit");
      }
      bucket.timestamps.push(now);
      bucket.inFlight += 1;
      globalInFlight += 1;
      peerBuckets.set(peerId, bucket);

      const result = (async (): Promise<AckResult> => {
        try {
          let receipt: DeliveryReceipt | undefined;
          if (request.kind === "routed") {
            if (options.onRoutedPacket === undefined) {
              throw new Error("UDP transport has no routed-packet handler");
            }
            const acknowledgement = await options.onRoutedPacket(
              request.payload as RoutedPacket
            );
            if (
              acknowledgement.accepted !== true ||
              acknowledgement.packetId !== request.requestId
            ) {
              throw new Error("UDP routed packet was not durably acknowledged");
            }
            receipt = acknowledgement.receipt;
          } else {
            await onEnvelope(request.payload as MessageEnvelope);
          }
          return {
            fingerprint,
            expiresAt: Date.now() + REQUEST_CACHE_TTL_MS,
            ...(receipt === undefined ? {} : { receipt })
          };
        } finally {
          bucket.inFlight -= 1;
          globalInFlight -= 1;
        }
      })();
      pending.set(key, { fingerprint, result });
      try {
        const accepted = await result;
        cache.set(key, accepted);
        return accepted;
      } finally {
        pending.delete(key);
      }
    };

    socket.on("message", (data, remote: RemoteInfo) => {
      if (data.length > UDP_MAX_DATAGRAM_BYTES) {
        onError(new Error("Received an oversized UDP transport datagram"));
        return;
      }
      let request: UdpRequest;
      try {
        request = parseRequest(data);
      } catch (error) {
        onError(error instanceof Error ? error : new Error(String(error)));
        return;
      }
      void processRequest(request)
        .then((result) => {
          const acknowledgement = createAcknowledgement(
            options.identity,
            request.requestId,
            request.nonce,
            result.receipt
          );
          const response = Buffer.from(JSON.stringify(acknowledgement));
          if (response.length > UDP_MAX_DATAGRAM_BYTES) {
            throw new Error("UDP acknowledgement exceeds the datagram size limit");
          }
          socket.send(response, remote.port, remote.address, (error) => {
            if (error !== null) {
              onError(error);
            }
          });
        })
        .catch((error: unknown) => {
          onError(error instanceof Error ? error : new Error(String(error)));
        });
    });
    socket.on("error", onError);

    return {
      endpoint: { transport: transportName, address: boundAddress },
      close: () => new Promise<void>((resolvePromise) => {
        socket.close(() => resolvePromise());
      })
    };
  },
  sendRoutedPacket(endpoint, packet, sender, expectedPeerId) {
    if (!isUdpEndpoint(endpoint)) {
      throw new Error("UDP transport requires a tagged udp4 or udp6 endpoint");
    }
    const request = makeRequest("routed", packet, packet.packetId, sender);
    return sendRequest(endpoint, request, expectedPeerId);
  }
};
