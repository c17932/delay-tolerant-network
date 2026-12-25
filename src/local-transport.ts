import {
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  type KeyObject
} from "node:crypto";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import type { Identity, MessageEnvelope, PublicIdentity } from "./index.js";
import type { CreditNote } from "./credit.js";
import type { DeliveryReceipt } from "./message-queue.js";
import type { RoutedPacket } from "./routing.js";
import { isTransportEndpoint, type LocalAddress, type TransportEndpoint } from "./transport-types.js";

export type { LocalAddress } from "./transport-types.js";

const MAX_FRAME_BYTES = 1024 * 1024;
const FRAME_HEADER_BYTES = 4;

export interface TransportListenOptions {
  readonly host?: string;
  readonly port?: number;
  readonly identity: Identity;
  readonly authorizedPeerIds?: readonly string[];
  readonly isPeerAuthorized?: (identityId: string, identity: PublicIdentity) => boolean;
  readonly onHello?: (
    peer: PublicIdentity,
    hello: HelloPayload
  ) => HelloPayload | Promise<HelloPayload>;
  readonly maxRoutedPacketsPerMinutePerPeer?: number;
  readonly maxConcurrentRoutedPacketsPerPeer?: number;
  readonly onRoutedPacket?: (
    packet: RoutedPacket
  ) => RoutedAcknowledgement | Promise<RoutedAcknowledgement>;
}

export interface PeerHint {
  readonly identity: PublicIdentity;
  readonly endpoint: TransportEndpoint;
}

/** A self-introduction: where the sender can be reached plus peers it knows about. */
export interface HelloPayload {
  readonly endpoint?: TransportEndpoint;
  readonly peers: readonly PeerHint[];
  readonly sync?: SyncPayload;
}

/**
 * Device sync between nodes holding the same identity. A request carries
 * `since`; the reply carries `envelopes` plus the `until` cursor to resume from.
 * Keys must stay in this order because hellos are signed as serialized.
 */
export interface SyncPayload {
  readonly since?: number;
  readonly envelopes?: readonly MessageEnvelope[];
  readonly until?: number;
  readonly more?: boolean;
  /** Vault requests: messages sealed to the requester for the responder to hold. */
  readonly put?: readonly MessageEnvelope[];
  /** Vault requests: blob IDs the requester has deleted. */
  readonly drop?: readonly string[];
  /** Vault replies: blob IDs the responder now holds for the requester. */
  readonly stored?: readonly string[];
  /** Vault requests: credit notes to redeem at the responder. */
  readonly notes?: readonly CreditNote[];
  /** Vault replies: nonces of the notes that were redeemed. */
  readonly redeemed?: readonly string[];
}

export const MAX_HELLO_PEERS = 32;
export const MAX_SYNC_DROPS = 64;
export const MAX_SYNC_NOTES = 8;
export const MAX_SYNC_ENVELOPES = 16;

export type LocalServerOptions = TransportListenOptions;

export interface RoutedAcknowledgement {
  readonly accepted: true;
  readonly packetId: string;
  readonly authenticatedPeerId?: string;
  readonly receipt?: DeliveryReceipt;
  readonly hello?: HelloPayload;
  readonly identity?: PublicIdentity;
  readonly nonce?: string;
  readonly signature?: string;
}

export interface LocalMessageServer extends LocalAddress {
  close(): Promise<void>;
}

export type EnvelopeHandler = (envelope: MessageEnvelope) => void | Promise<void>;
export type TransportErrorHandler = (error: Error) => void;

interface RoutedAuthentication {
  readonly identity: PublicIdentity;
  readonly nonce: string;
  readonly signature: string;
}

interface AcknowledgementPayload {
  readonly protocol: "dtn-link-ack-v1";
  readonly accepted: true;
  readonly packetId: string;
  readonly identity: PublicIdentity;
  readonly nonce: string;
  readonly receipt?: DeliveryReceipt;
  readonly hello?: HelloPayload;
}

interface PeerAdmissionBucket {
  readonly timestamps: number[];
  inFlight: number;
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function encode(value: Buffer): string {
  return value.toString("base64url");
}

function validatePublicIdentity(identity: PublicIdentity): KeyObject {
  const signingKeyBytes = decode(identity.signingKey);
  if (createHash("sha256").update(signingKeyBytes).digest("hex") !== identity.id) {
    throw new Error("Peer identity ID does not match its signing key");
  }
  const signingKey = createPublicKey({
    key: signingKeyBytes,
    format: "der",
    type: "spki"
  });
  const proofPayload = Buffer.from(
    `dtn-identity-v1\n${identity.id}\n${identity.encryptionKey}`
  );
  if (!verify(null, proofPayload, signingKey, decode(identity.encryptionKeyProof))) {
    throw new Error("Peer identity encryption-key proof is invalid");
  }
  return signingKey;
}

function authenticationPayload(
  kind: "envelope" | "routed" | "hello",
  payload: MessageEnvelope | RoutedPacket | HelloPayload,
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

function acknowledgementPayload(acknowledgement: AcknowledgementPayload): Buffer {
  return Buffer.from(JSON.stringify(acknowledgement));
}

function framePayload(payload: Buffer): Buffer {
  if (payload.length > MAX_FRAME_BYTES) {
    throw new Error(`Message exceeds the ${MAX_FRAME_BYTES}-byte transport limit`);
  }

  const frame = Buffer.allocUnsafe(FRAME_HEADER_BYTES + payload.length);
  frame.writeUInt32BE(payload.length, 0);
  payload.copy(frame, FRAME_HEADER_BYTES);
  return frame;
}

function frameEnvelope(
  envelope: MessageEnvelope,
  requestId: string,
  authentication: RoutedAuthentication
): Buffer {
  return framePayload(Buffer.from(JSON.stringify({
    kind: "envelope",
    requestId,
    envelope,
    authentication
  })));
}

function frameRoutedPacket(
  packet: RoutedPacket,
  requestId: string,
  authentication: RoutedAuthentication
): Buffer {
  return framePayload(Buffer.from(JSON.stringify({
    kind: "routed",
    packet,
    requestId,
    authentication
  })));
}

function frameAuthenticatedEnvelope(
  envelope: MessageEnvelope,
  requestId: string,
  authentication: RoutedAuthentication
): Buffer {
  return framePayload(Buffer.from(JSON.stringify({
    kind: "envelope",
    envelope,
    requestId,
    authentication
  })));
}

function parseHello(value: unknown): HelloPayload {
  if (typeof value !== "object" || value === null || !("peers" in value) || !Array.isArray(value.peers)) {
    throw new Error("Received an invalid hello");
  }
  const endpoint = "endpoint" in value && isTransportEndpoint(value.endpoint)
    ? value.endpoint
    : undefined;
  const peers: PeerHint[] = [];
  for (const hint of value.peers.slice(0, MAX_HELLO_PEERS) as unknown[]) {
    if (
      typeof hint === "object" &&
      hint !== null &&
      "identity" in hint &&
      typeof hint.identity === "object" &&
      hint.identity !== null &&
      "endpoint" in hint &&
      isTransportEndpoint(hint.endpoint)
    ) {
      peers.push({ identity: hint.identity as PublicIdentity, endpoint: hint.endpoint });
    }
  }
  const sync = "sync" in value ? parseSync(value.sync) : undefined;
  return {
    ...(endpoint === undefined ? {} : { endpoint }),
    peers,
    ...(sync === undefined ? {} : { sync })
  };
}

function parseSync(value: unknown): SyncPayload | undefined {
  if (typeof value !== "object" || value === null) {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const isCursor = (item: unknown): item is number =>
    typeof item === "number" && Number.isFinite(item) && item >= 0;
  const envelopes = Array.isArray(record.envelopes)
    ? (record.envelopes.slice(0, MAX_SYNC_ENVELOPES) as unknown[])
      .filter((item): item is MessageEnvelope => typeof item === "object" && item !== null)
    : undefined;
  const objects = (item: unknown): MessageEnvelope[] | undefined =>
    Array.isArray(item)
      ? (item.slice(0, MAX_SYNC_ENVELOPES) as unknown[])
        .filter((entry): entry is MessageEnvelope => typeof entry === "object" && entry !== null)
      : undefined;
  const strings = (item: unknown): string[] | undefined =>
    Array.isArray(item)
      ? (item.slice(0, MAX_SYNC_DROPS) as unknown[])
        .filter((entry): entry is string => typeof entry === "string" && entry.length <= 128)
      : undefined;
  const put = objects(record.put);
  const drop = strings(record.drop);
  const stored = strings(record.stored);
  const notes = Array.isArray(record.notes)
    ? (record.notes.slice(0, MAX_SYNC_NOTES) as unknown[])
      .filter((entry): entry is CreditNote => typeof entry === "object" && entry !== null)
    : undefined;
  const redeemed = strings(record.redeemed);
  return {
    ...(isCursor(record.since) ? { since: record.since } : {}),
    ...(envelopes === undefined ? {} : { envelopes }),
    ...(isCursor(record.until) ? { until: record.until } : {}),
    ...(typeof record.more === "boolean" ? { more: record.more } : {}),
    ...(put === undefined ? {} : { put }),
    ...(drop === undefined ? {} : { drop }),
    ...(stored === undefined ? {} : { stored }),
    ...(notes === undefined ? {} : { notes }),
    ...(redeemed === undefined ? {} : { redeemed })
  };
}

function parseFrame(
  payload: Buffer
): { readonly kind: "hello"; readonly hello: HelloPayload; readonly requestId: string; readonly authentication: RoutedAuthentication } |
  { readonly kind: "envelope"; readonly envelope: MessageEnvelope; readonly requestId: string; readonly authentication: RoutedAuthentication } |
  {
    readonly kind: "routed";
    readonly packet: RoutedPacket;
    readonly requestId: string;
    readonly authentication: RoutedAuthentication;
  } {
  const value: unknown = JSON.parse(payload.toString("utf8"));
  if (
    typeof value === "object" &&
    value !== null &&
    "kind" in value &&
    (value.kind === "routed" || value.kind === "envelope" || value.kind === "hello") &&
    "requestId" in value &&
    typeof value.requestId === "string" &&
    value.requestId.length > 0 &&
    value.requestId.length <= 128 &&
    (value.kind === "hello" && "hello" in value && typeof value.hello === "object" && value.hello !== null ||
      value.kind === "routed" && "packet" in value && typeof value.packet === "object" && value.packet !== null ||
      value.kind === "envelope" && "envelope" in value && typeof value.envelope === "object" && value.envelope !== null) &&
    "authentication" in value &&
    typeof value.authentication === "object" &&
    value.authentication !== null &&
    "identity" in value.authentication &&
    typeof value.authentication.identity === "object" &&
    value.authentication.identity !== null &&
    "nonce" in value.authentication &&
    typeof value.authentication.nonce === "string" &&
    "signature" in value.authentication &&
    typeof value.authentication.signature === "string"
  ) {
    if (value.kind === "hello" && "hello" in value) {
      return {
        kind: "hello",
        hello: parseHello(value.hello),
        requestId: value.requestId,
        authentication: value.authentication as RoutedAuthentication
      };
    }
    if (value.kind === "envelope" && "envelope" in value) {
      return {
        kind: "envelope",
        envelope: value.envelope as MessageEnvelope,
        requestId: value.requestId,
        authentication: value.authentication as RoutedAuthentication
      };
    }
    if (value.kind === "routed" && "packet" in value) {
      return {
        kind: "routed",
        packet: value.packet as RoutedPacket,
        requestId: value.requestId,
        authentication: value.authentication as RoutedAuthentication
      };
    }
  }
  throw new Error("Received an invalid authenticated transport frame");
}

function receiveFrames(
  socket: Socket,
  onEnvelope: EnvelopeHandler,
  options: LocalServerOptions,
  onError: TransportErrorHandler,
  peerBuckets: Map<string, PeerAdmissionBucket>
): void {
  let pending = Buffer.alloc(0);
  let requestHandled = false;
  const authorizedPeerIds = new Set(options.authorizedPeerIds ?? []);
  const maxPacketsPerMinute = options.maxRoutedPacketsPerMinutePerPeer ?? 60;
  const maxConcurrentPerPeer = options.maxConcurrentRoutedPacketsPerPeer ?? 4;

  const authorizeRequest = (
    kind: "envelope" | "routed" | "hello",
    payload: MessageEnvelope | RoutedPacket | HelloPayload,
    requestId: string,
    authentication: RoutedAuthentication
  ): { readonly peerId: string; readonly bucket: PeerAdmissionBucket } => {
    const signingKey = validatePublicIdentity(authentication.identity);
    const peerId = authentication.identity.id;
    const authorized = options.isPeerAuthorized?.(peerId, authentication.identity) ?? authorizedPeerIds.has(peerId);
    if (!authorized) {
      throw new Error("Peer identity is not authorized for routed delivery");
    }
    const nonceBytes = decode(authentication.nonce);
    if (nonceBytes.length < 16 || nonceBytes.length > 64) {
      throw new Error("Routed authentication nonce is invalid");
    }
    if (
      !verify(
        null,
        authenticationPayload(kind, payload, requestId, peerId, authentication.nonce),
        signingKey,
        decode(authentication.signature)
      )
    ) {
      throw new Error("Routed request signature is invalid");
    }

    const time = Date.now();
    const bucket = peerBuckets.get(peerId) ?? { timestamps: [], inFlight: 0 };
    while (bucket.timestamps.length > 0 && bucket.timestamps[0]! <= time - 60_000) {
      bucket.timestamps.shift();
    }
    if (bucket.timestamps.length >= maxPacketsPerMinute) {
      throw new Error("Peer exceeded the routed packet rate limit");
    }
    if (bucket.inFlight >= maxConcurrentPerPeer) {
      throw new Error("Peer exceeded the concurrent routed packet limit");
    }
    bucket.timestamps.push(time);
    bucket.inFlight += 1;
    peerBuckets.set(peerId, bucket);
    return { peerId, bucket };
  };

  const handleMessage = async (
    message: ReturnType<typeof parseFrame>
  ): Promise<RoutedAcknowledgement> => {
    const requestId = message.requestId;
    const payload = message.kind === "routed"
      ? message.packet
      : message.kind === "hello" ? message.hello : message.envelope;
    const { peerId, bucket } = authorizeRequest(
      message.kind,
      payload,
      requestId,
      message.authentication
    );
    try {
      let receipt: DeliveryReceipt | undefined;
      let hello: HelloPayload | undefined;
      if (message.kind === "hello") {
        if (!options.onHello) {
          throw new Error("Transport has no hello handler");
        }
        hello = parseHello(await options.onHello(message.authentication.identity, message.hello));
      } else if (message.kind === "routed") {
        if (!options.onRoutedPacket) {
          throw new Error("Routed transport has no packet handler");
        }
        const received = await options.onRoutedPacket(message.packet);
        if (
          received === undefined ||
          received.accepted !== true ||
          received.packetId !== message.packet.packetId
        ) {
          throw new Error("Routed packet was not durably acknowledged");
        }
        receipt = received.receipt;
      } else {
        if (message.envelope.senderId !== peerId) {
          throw new Error("Envelope sender does not match the authenticated peer");
        }
        await onEnvelope(message.envelope);
      }
      const acknowledgement: AcknowledgementPayload = {
        protocol: "dtn-link-ack-v1",
        accepted: true,
        packetId: requestId,
        identity: options.identity.publicIdentity,
        nonce: message.authentication.nonce,
        ...(receipt === undefined ? {} : { receipt }),
        ...(hello === undefined ? {} : { hello })
      };
      return {
        accepted: true,
        packetId: requestId,
        authenticatedPeerId: peerId,
        ...(receipt === undefined ? {} : { receipt }),
        ...(hello === undefined ? {} : { hello }),
        identity: acknowledgement.identity,
        nonce: acknowledgement.nonce,
        signature: encode(sign(null, acknowledgementPayload(acknowledgement), options.identity.signingPrivateKey))
      };
    } finally {
      bucket.inFlight -= 1;
    }
  };

  socket.on("data", (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= FRAME_HEADER_BYTES) {
      const length = pending.readUInt32BE(0);
      if (length === 0 || length > MAX_FRAME_BYTES) {
        const error = new Error("Received an invalid message frame length");
        onError(error);
        socket.destroy();
        return;
      }
      if (pending.length < FRAME_HEADER_BYTES + length) {
        break;
      }

      const payload = pending.subarray(FRAME_HEADER_BYTES, FRAME_HEADER_BYTES + length);
      pending = pending.subarray(FRAME_HEADER_BYTES + length);
      if (requestHandled) {
        onError(new Error("A transport connection may carry only one request"));
        socket.destroy();
        return;
      }
      requestHandled = true;
      try {
        const message = parseFrame(payload);
        void handleMessage(message)
          .then((acknowledgement) => {
            socket.end(framePayload(Buffer.from(JSON.stringify({
              kind: "ack",
              ...acknowledgement
            }))));
          })
          .catch((error: unknown) => {
            onError(error instanceof Error ? error : new Error(String(error)));
            socket.destroy();
          });
      } catch (error) {
        onError(error instanceof Error ? error : new Error(String(error)));
        socket.destroy();
        return;
      }
    }

    if (pending.length > MAX_FRAME_BYTES + FRAME_HEADER_BYTES) {
      const error = new Error("Received an oversized message frame");
      onError(error);
      socket.destroy();
    }
  });

  socket.on("end", () => {
    if (!requestHandled || pending.length > 0) {
      onError(new Error(
        pending.length > 0
          ? "Connection ended with an incomplete message frame"
          : "Connection ended before sending a request frame"
      ));
      socket.destroy();
    }
  });
  socket.on("error", onError);
}

export async function listenLocal(
  onEnvelope: EnvelopeHandler,
  onError: TransportErrorHandler,
  options: LocalServerOptions
): Promise<LocalMessageServer> {
  validatePublicIdentity(options.identity.publicIdentity);
  if (
    options.authorizedPeerIds !== undefined &&
    (
      options.authorizedPeerIds.length > 1024 ||
      options.authorizedPeerIds.some((id) => !/^[a-f0-9]{64}$/.test(id))
    )
  ) {
    throw new Error("Transport authorizedPeerIds list is invalid");
  }
  if (options.authorizedPeerIds === undefined && options.isPeerAuthorized === undefined) {
    throw new Error("Transport requires an explicit peer allow-list or authorization callback");
  }
  const maxRoutedPacketsPerMinute = options.maxRoutedPacketsPerMinutePerPeer ?? 60;
  const maxConcurrentRoutedPackets = options.maxConcurrentRoutedPacketsPerPeer ?? 4;
  if (
    !Number.isInteger(maxRoutedPacketsPerMinute) ||
    maxRoutedPacketsPerMinute < 1 ||
    maxRoutedPacketsPerMinute > 10_000 ||
    !Number.isInteger(maxConcurrentRoutedPackets) ||
    maxConcurrentRoutedPackets < 1 ||
    maxConcurrentRoutedPackets > 100
  ) {
    throw new Error("Routed transport admission limits are invalid");
  }
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  const peerBuckets = new Map<string, PeerAdmissionBucket>();
  const server: Server = createServer({ allowHalfOpen: true }, (socket) =>
    receiveFrames(socket, onEnvelope, options, onError, peerBuckets)
  );

  await new Promise<void>((resolve, reject) => {
    const handleError = (error: Error) => reject(error);
    server.once("error", handleError);
    server.listen(port, host, () => {
      server.off("error", handleError);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === "string") {
    await closeServer(server);
    throw new Error("Local server did not expose a TCP address");
  }
  server.on("error", onError);

  return {
    host: address.address,
    port: address.port,
    close: () => closeServer(server)
  };
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

export function sendLocalMessage(
  address: LocalAddress,
  envelope: MessageEnvelope,
  identity: Identity,
  expectedPeerId: string
): Promise<void> {
  validatePublicIdentity(identity.publicIdentity);
  if (envelope.senderId !== identity.publicIdentity.id) {
    throw new Error("Message envelope sender does not match the transport identity");
  }
  const requestId = encode(randomBytes(16));
  const nonce = encode(randomBytes(32));
  const authentication: RoutedAuthentication = {
    identity: identity.publicIdentity,
    nonce,
    signature: encode(sign(
      null,
      authenticationPayload("envelope", envelope, requestId, identity.publicIdentity.id, nonce),
      identity.signingPrivateKey
    ))
  };
  const frame = frameAuthenticatedEnvelope(envelope, requestId, authentication);
  return sendFrame(address, frame, requestId, expectedPeerId, nonce).then(() => undefined);
}

export function sendLocalRoutedPacket(
  address: LocalAddress,
  packet: RoutedPacket,
  identity: Identity,
  expectedPeerId: string
): Promise<RoutedAcknowledgement> {
  validatePublicIdentity(identity.publicIdentity);
  const nonce = encode(randomBytes(32));
  const authentication: RoutedAuthentication = {
    identity: identity.publicIdentity,
    nonce,
    signature: encode(sign(
      null,
      authenticationPayload("routed", packet, packet.packetId, identity.publicIdentity.id, nonce),
      identity.signingPrivateKey
    ))
  };
  const frame = frameRoutedPacket(packet, packet.packetId, authentication);
  return sendFrame(address, frame, packet.packetId, expectedPeerId, nonce).then((acknowledgement) => {
    if (acknowledgement === undefined) {
      throw new Error("Remote peer returned an empty routed-message acknowledgement");
    }
    return acknowledgement;
  });
}

/** Introduces this node to whatever node answers at the address; the peer's identity is learned, not pinned. */
export async function sendLocalHello(
  address: LocalAddress,
  hello: HelloPayload,
  identity: Identity,
  expectedPeerId?: string
): Promise<{ readonly peer: PublicIdentity; readonly hello: HelloPayload }> {
  validatePublicIdentity(identity.publicIdentity);
  const requestId = encode(randomBytes(16));
  const nonce = encode(randomBytes(32));
  const authentication: RoutedAuthentication = {
    identity: identity.publicIdentity,
    nonce,
    signature: encode(sign(
      null,
      authenticationPayload("hello", hello, requestId, identity.publicIdentity.id, nonce),
      identity.signingPrivateKey
    ))
  };
  const frame = framePayload(Buffer.from(JSON.stringify({
    kind: "hello",
    requestId,
    hello,
    authentication
  })));
  const acknowledgement = await sendFrame(address, frame, requestId, expectedPeerId, nonce);
  if (acknowledgement?.identity === undefined || acknowledgement.hello === undefined) {
    throw new Error("Remote peer returned an invalid hello acknowledgement");
  }
  return { peer: acknowledgement.identity, hello: acknowledgement.hello };
}

function sendFrame(
  address: LocalAddress,
  frame: Buffer,
  expectedPacketId?: string,
  expectedPeerId?: string,
  expectedNonce?: string
): Promise<void | RoutedAcknowledgement> {
  return new Promise<void | RoutedAcknowledgement>((resolve, reject) => {
    const socket = createConnection(address);
    socket.once("error", reject);
    socket.setTimeout(5000, () => {
      socket.destroy(new Error("Timed out waiting for a transport acknowledgement"));
    });
    let response = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      response = Buffer.concat([response, chunk]);
      if (response.length < FRAME_HEADER_BYTES) {
        return;
      }
      const length = response.readUInt32BE(0);
      if (length === 0 || length > MAX_FRAME_BYTES) {
        socket.destroy();
        reject(new Error("Received an invalid transport acknowledgement frame"));
        return;
      }
      if (response.length < FRAME_HEADER_BYTES + length) {
        return;
      }
      try {
        const ack: unknown = JSON.parse(response.subarray(FRAME_HEADER_BYTES, FRAME_HEADER_BYTES + length).toString("utf8"));
        if (
          typeof ack !== "object" ||
          ack === null ||
          !("kind" in ack) ||
          ack.kind !== "ack" ||
          !("accepted" in ack) ||
          ack.accepted !== true
        ) {
          throw new Error("Remote peer did not acknowledge the message");
        }
        if (expectedPacketId !== undefined) {
          if (expectedNonce === undefined) {
            throw new Error("Routed acknowledgement validation requires a nonce");
          }
          if (
            !("packetId" in ack) ||
            ack.packetId !== expectedPacketId ||
            !("identity" in ack) ||
            typeof ack.identity !== "object" ||
            ack.identity === null ||
            !("nonce" in ack) ||
            ack.nonce !== expectedNonce ||
            !("signature" in ack) ||
            typeof ack.signature !== "string" ||
            "receipt" in ack &&
              ack.receipt !== undefined &&
              (typeof ack.receipt !== "object" || ack.receipt === null)
          ) {
            throw new Error("Received an invalid routed-message acknowledgement");
          }
          const peerIdentity = ack.identity as PublicIdentity;
          if (expectedPeerId !== undefined && peerIdentity.id !== expectedPeerId) {
            throw new Error("Routed acknowledgement came from an unexpected peer");
          }
          const peerSigningKey = validatePublicIdentity(peerIdentity);
          const unsignedAcknowledgement: AcknowledgementPayload = {
            protocol: "dtn-link-ack-v1",
            accepted: true,
            packetId: expectedPacketId,
            identity: peerIdentity,
            nonce: expectedNonce,
            ...(
              "receipt" in ack && ack.receipt !== undefined
                ? { receipt: ack.receipt as DeliveryReceipt }
                : {}
            ),
            ...(
              "hello" in ack && ack.hello !== undefined
                ? { hello: ack.hello as HelloPayload }
                : {}
            )
          };
          if (!verify(
            null,
            acknowledgementPayload(unsignedAcknowledgement),
            peerSigningKey,
            decode(ack.signature)
          )) {
            throw new Error("Routed acknowledgement signature is invalid");
          }
          resolve({
            accepted: true,
            packetId: expectedPacketId,
            authenticatedPeerId: peerIdentity.id,
            identity: peerIdentity,
            ...(
              "receipt" in ack && ack.receipt !== undefined
                ? { receipt: ack.receipt as DeliveryReceipt }
                : {}
            ),
            ...(
              unsignedAcknowledgement.hello === undefined
                ? {}
                : { hello: parseHello(unsignedAcknowledgement.hello) }
            )
          });
        } else {
          resolve();
        }
        socket.setTimeout(0);
        socket.destroy();
      } catch (error) {
        socket.destroy();
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
    socket.on("end", () => {
      if (
        response.length < FRAME_HEADER_BYTES ||
        response.length < FRAME_HEADER_BYTES + response.readUInt32BE(0)
      ) {
        reject(new Error("Connection ended before acknowledging the message"));
      }
    });
    socket.once("connect", () => {
      socket.end(frame);
    });
  });
}
