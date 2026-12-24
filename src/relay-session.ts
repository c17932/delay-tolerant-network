import {
  createConnection,
  createServer,
  type Server,
  type Socket
} from "node:net";
import {
  createPublicKey,
  randomBytes,
  randomUUID,
  sign,
  verify
} from "node:crypto";
import type { Identity, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";
import type { DeliveryReceipt } from "./message-queue.js";
import type { RoutedAcknowledgement } from "./local-transport.js";
import type { RoutedPacket } from "./routing.js";
import type { LocalAddress } from "./transport-types.js";

const SESSION_PROTOCOL = "dtn-relay-session-v1";
const FRAME_HEADER_BYTES = 4;
const MAX_FRAME_BYTES = 2 * 1024 * 1024;
const HANDSHAKE_TIMEOUT_MS = 5000;
const PACKET_ACK_TIMEOUT_MS = 30_000;
const MAX_SESSIONS = 1024;
const MAX_PENDING_PACKETS_PER_SESSION = 16;

export interface RelaySessionServerOptions {
  readonly identity: Identity;
  readonly host?: string;
  readonly port: number;
  readonly isPeerAuthorized: (identityId: string, identity: PublicIdentity) => boolean;
  readonly onPeerConnected: (identityId: string) => void;
  readonly onPeerDisconnected: (identityId: string) => void;
  readonly onError: (error: Error) => void;
}

export interface RelaySessionServer {
  readonly address: LocalAddress;
  hasSession(identityId: string): boolean;
  sendRoutedPacket(
    identityId: string,
    packet: RoutedPacket
  ): Promise<RoutedAcknowledgement>;
  close(): Promise<void>;
}

export interface RelaySessionClientOptions {
  readonly identity: Identity;
  readonly relayAddress: LocalAddress;
  readonly relayIdentityId: string;
  readonly reconnectIntervalMs?: number;
  readonly onStatusChange?: (status: RelaySessionStatus) => void;
  readonly onRoutedPacket: (
    packet: RoutedPacket
  ) => RoutedAcknowledgement | Promise<RoutedAcknowledgement>;
  readonly onError: (error: Error) => void;
}

export type RelaySessionStatus = "connecting" | "connected" | "reconnecting";

export interface RelaySessionClient {
  readonly connected: boolean;
  close(): Promise<void>;
}

interface PendingPacket {
  readonly packet: RoutedPacket;
  readonly nonce: string;
  readonly resolve: (acknowledgement: RoutedAcknowledgement) => void;
  readonly reject: (error: Error) => void;
  readonly timer: NodeJS.Timeout;
}

interface ActiveSession {
  readonly identity: PublicIdentity;
  readonly socket: Socket;
  readonly pending: Map<string, PendingPacket>;
}

interface ClientHandshake {
  readonly identity: PublicIdentity;
  readonly clientNonce: string;
  readonly serverNonce: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function encode(bytes: Buffer): string {
  return bytes.toString("base64url");
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function identityKey(identity: PublicIdentity) {
  validatePublicIdentity(identity);
  return createPublicKey({
    key: decode(identity.signingKey),
    format: "der",
    type: "spki"
  });
}

function verifySignature(
  identity: PublicIdentity,
  payload: unknown,
  signature: string
): boolean {
  return verify(
    null,
    Buffer.from(JSON.stringify(payload)),
    identityKey(identity),
    decode(signature)
  );
}

function signPayload(identity: Identity, payload: unknown): string {
  return encode(sign(
    null,
    Buffer.from(JSON.stringify(payload)),
    identity.signingPrivateKey
  ));
}

function frame(value: unknown): Buffer {
  const payload = Buffer.from(JSON.stringify(value));
  if (payload.length === 0 || payload.length > MAX_FRAME_BYTES) {
    throw new Error(`Relay session frame exceeds the ${MAX_FRAME_BYTES}-byte limit`);
  }
  const result = Buffer.allocUnsafe(FRAME_HEADER_BYTES + payload.length);
  result.writeUInt32BE(payload.length, 0);
  payload.copy(result, FRAME_HEADER_BYTES);
  return result;
}

async function writeFrame(socket: Socket, value: unknown): Promise<void> {
  const output = frame(value);
  await new Promise<void>((resolvePromise, rejectPromise) => {
    socket.write(output, (error) => {
      if (error !== undefined && error !== null) {
        rejectPromise(error);
      } else {
        resolvePromise();
      }
    });
  });
}

function readFrames(
  socket: Socket,
  onFrame: (value: unknown) => void | Promise<void>,
  onError: (error: Error) => void
): void {
  let pending = Buffer.alloc(0);
  let dispatch = Promise.resolve();
  socket.on("data", (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= FRAME_HEADER_BYTES) {
      const length = pending.readUInt32BE(0);
      if (length === 0 || length > MAX_FRAME_BYTES) {
        onError(new Error("Received an invalid relay session frame length"));
        socket.destroy();
        return;
      }
      if (pending.length < FRAME_HEADER_BYTES + length) {
        break;
      }
      const payload = pending.subarray(FRAME_HEADER_BYTES, FRAME_HEADER_BYTES + length);
      pending = pending.subarray(FRAME_HEADER_BYTES + length);
      let value: unknown;
      try {
        value = JSON.parse(payload.toString("utf8"));
      } catch (error) {
        onError(error instanceof Error ? error : new Error(String(error)));
        socket.destroy();
        return;
      }
      dispatch = dispatch
        .then(() => onFrame(value))
        .catch((error: unknown) => {
          onError(error instanceof Error ? error : new Error(String(error)));
          socket.destroy();
        });
    }
    if (pending.length > MAX_FRAME_BYTES + FRAME_HEADER_BYTES) {
      onError(new Error("Received an oversized relay session frame"));
      socket.destroy();
    }
  });
}

function helloPayload(identityId: string, clientNonce: string): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "hello",
    identityId,
    clientNonce
  };
}

function challengePayload(
  relayId: string,
  peerId: string,
  clientNonce: string,
  serverNonce: string
): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "challenge",
    relayId,
    peerId,
    clientNonce,
    serverNonce
  };
}

function proofPayload(
  peerId: string,
  relayId: string,
  clientNonce: string,
  serverNonce: string
): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "proof",
    peerId,
    relayId,
    clientNonce,
    serverNonce
  };
}

function welcomePayload(
  relayId: string,
  peerId: string,
  clientNonce: string,
  serverNonce: string
): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "welcome",
    relayId,
    peerId,
    clientNonce,
    serverNonce
  };
}

function routedPayload(
  relayId: string,
  peerId: string,
  requestId: string,
  nonce: string,
  packet: RoutedPacket
): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "routed",
    relayId,
    peerId,
    requestId,
    nonce,
    packet
  };
}

function acknowledgementPayload(
  peerId: string,
  relayId: string,
  requestId: string,
  packetId: string,
  nonce: string,
  receipt?: DeliveryReceipt
): object {
  return {
    protocol: SESSION_PROTOCOL,
    kind: "ack",
    peerId,
    relayId,
    requestId,
    packetId,
    nonce,
    ...(receipt === undefined ? {} : { receipt })
  };
}

function validNonce(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  const bytes = decode(value);
  return bytes.length >= 16 && bytes.length <= 64;
}

function isReceipt(value: unknown): value is DeliveryReceipt {
  return isRecord(value) &&
    value.version === 1 &&
    typeof value.packetId === "string" &&
    typeof value.originId === "string" &&
    typeof value.recipientId === "string" &&
    typeof value.deliveredAt === "number" &&
    isRecord(value.identity) &&
    typeof value.signature === "string";
}

export async function listenForRelaySessions(
  options: RelaySessionServerOptions
): Promise<RelaySessionServer> {
  validatePublicIdentity(options.identity.publicIdentity);
  if (
    !Number.isInteger(options.port) ||
    options.port < 0 ||
    options.port > 65535 ||
    options.host !== undefined && options.host.length === 0
  ) {
    throw new Error("Relay session listen address is invalid");
  }
  const sessions = new Map<string, ActiveSession>();
  const sockets = new Set<Socket>();
  const server: Server = createServer((socket) => {
    if (sockets.size >= MAX_SESSIONS) {
      socket.destroy();
      return;
    }
    sockets.add(socket);
    socket.setKeepAlive(true, 30_000);
    socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => {
      socket.destroy(new Error("Relay session handshake timed out"));
    });
    let handshake: ClientHandshake | undefined;
    let activeSession: ActiveSession | undefined;

    const report = (error: Error): void => {
      options.onError(error);
    };
    const detach = (): void => {
      sockets.delete(socket);
      if (activeSession !== undefined) {
        const current = sessions.get(activeSession.identity.id);
        if (current === activeSession) {
          sessions.delete(activeSession.identity.id);
          for (const pending of activeSession.pending.values()) {
            clearTimeout(pending.timer);
            pending.reject(new Error("Relay session closed before packet acknowledgement"));
          }
          activeSession.pending.clear();
          options.onPeerDisconnected(activeSession.identity.id);
        }
      }
    };

    socket.on("error", report);
    socket.on("close", detach);
    readFrames(socket, async (value) => {
      if (!isRecord(value) || value.protocol !== SESSION_PROTOCOL) {
        throw new Error("Received an invalid relay session message");
      }

      if (activeSession === undefined && handshake === undefined) {
        if (
          value.kind !== "hello" ||
          !isRecord(value.identity) ||
          typeof value.identity.id !== "string" ||
          typeof value.identity.signingKey !== "string" ||
          typeof value.identity.encryptionKey !== "string" ||
          typeof value.identity.encryptionKeyProof !== "string" ||
          !validNonce(value.clientNonce) ||
          typeof value.signature !== "string"
        ) {
          throw new Error("Received an invalid relay session hello");
        }
        const peerIdentity = value.identity as unknown as PublicIdentity;
        validatePublicIdentity(peerIdentity);
        if (!options.isPeerAuthorized(peerIdentity.id, peerIdentity)) {
          throw new Error("Relay session peer is not authorized");
        }
        if (!verifySignature(
          peerIdentity,
          helloPayload(peerIdentity.id, value.clientNonce),
          value.signature
        )) {
          throw new Error("Relay session hello signature is invalid");
        }
        const serverNonce = encode(randomBytes(32));
        handshake = {
          identity: peerIdentity,
          clientNonce: value.clientNonce,
          serverNonce
        };
        const challenge = challengePayload(
          options.identity.publicIdentity.id,
          peerIdentity.id,
          value.clientNonce,
          serverNonce
        );
        await writeFrame(socket, {
          ...challenge,
          identity: options.identity.publicIdentity,
          signature: signPayload(options.identity, challenge)
        });
        return;
      }

      if (activeSession === undefined) {
        if (
          handshake === undefined ||
          value.kind !== "proof" ||
          value.peerId !== handshake.identity.id ||
          value.relayId !== options.identity.publicIdentity.id ||
          value.clientNonce !== handshake.clientNonce ||
          value.serverNonce !== handshake.serverNonce ||
          typeof value.signature !== "string" ||
          !verifySignature(
            handshake.identity,
            proofPayload(
              handshake.identity.id,
              options.identity.publicIdentity.id,
              handshake.clientNonce,
              handshake.serverNonce
            ),
            value.signature
          )
        ) {
          throw new Error("Relay session proof is invalid");
        }
        if (!sessions.has(handshake.identity.id) && sessions.size >= MAX_SESSIONS) {
          throw new Error("Relay session capacity is full");
        }

        const welcome = welcomePayload(
          options.identity.publicIdentity.id,
          handshake.identity.id,
          handshake.clientNonce,
          handshake.serverNonce
        );
        await writeFrame(socket, {
          ...welcome,
          identity: options.identity.publicIdentity,
          signature: signPayload(options.identity, welcome)
        });
        socket.setTimeout(0);

        const session: ActiveSession = {
          identity: handshake.identity,
          socket,
          pending: new Map()
        };
        const previous = sessions.get(session.identity.id);
        sessions.set(session.identity.id, session);
        activeSession = session;
        handshake = undefined;
        if (previous !== undefined) {
          previous.socket.destroy();
        }
        options.onPeerConnected(session.identity.id);
        return;
      }

      if (
        value.kind !== "ack" ||
        typeof value.requestId !== "string" ||
        value.requestId.length === 0 ||
        value.requestId.length > 128 ||
        typeof value.packetId !== "string" ||
        typeof value.nonce !== "string" ||
        value.peerId !== activeSession.identity.id ||
        value.relayId !== options.identity.publicIdentity.id ||
        typeof value.signature !== "string" ||
        "receipt" in value && value.receipt !== undefined && !isReceipt(value.receipt)
      ) {
        throw new Error("Received an invalid relay session acknowledgement");
      }
      const pending = activeSession.pending.get(value.requestId);
      if (pending === undefined) {
        return;
      }
      if (
        value.packetId !== pending.packet.packetId ||
        value.nonce !== pending.nonce ||
        !verifySignature(
          activeSession.identity,
          acknowledgementPayload(
            activeSession.identity.id,
            options.identity.publicIdentity.id,
            value.requestId,
            value.packetId,
            value.nonce,
            value.receipt as DeliveryReceipt | undefined
          ),
          value.signature
        )
      ) {
        throw new Error("Relay session acknowledgement signature is invalid");
      }
      activeSession.pending.delete(value.requestId);
      clearTimeout(pending.timer);
      pending.resolve({
        accepted: true,
        packetId: value.packetId,
        authenticatedPeerId: activeSession.identity.id,
        identity: activeSession.identity,
        nonce: value.nonce,
        signature: value.signature,
        ...(value.receipt === undefined
          ? {}
          : { receipt: value.receipt as DeliveryReceipt })
      });
    }, report);
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    const onListenError = (error: Error): void => {
      server.off("listening", onListening);
      rejectPromise(error);
    };
    const onListening = (): void => {
      server.off("error", onListenError);
      resolvePromise();
    };
    server.once("error", onListenError);
    server.once("listening", onListening);
    server.listen(options.port, options.host ?? "0.0.0.0");
  });

  const address = server.address();
  if (address === null || typeof address === "string") {
    await new Promise<void>((resolvePromise, rejectPromise) => {
      server.close((error) => error ? rejectPromise(error) : resolvePromise());
    });
    throw new Error("Relay session server did not expose a TCP address");
  }

  return {
    address: { host: address.address, port: address.port },
    hasSession(identityId) {
      return sessions.has(identityId);
    },
    sendRoutedPacket(identityId, packet) {
      const session = sessions.get(identityId);
      if (session === undefined) {
        throw new Error(`No active relay session for peer ${identityId}`);
      }
      if (session.pending.size >= MAX_PENDING_PACKETS_PER_SESSION) {
        throw new Error("Relay session has too many pending packets");
      }

      const requestId = randomUUID();
      const nonce = encode(randomBytes(32));
      const payload = routedPayload(
        options.identity.publicIdentity.id,
        identityId,
        requestId,
        nonce,
        packet
      );
      const signature = signPayload(options.identity, payload);
      return new Promise<RoutedAcknowledgement>((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
          session.pending.delete(requestId);
          rejectPromise(new Error("Timed out waiting for relay session packet acknowledgement"));
        }, PACKET_ACK_TIMEOUT_MS);
        session.pending.set(requestId, {
          packet,
          nonce,
          resolve: resolvePromise,
          reject: rejectPromise,
          timer
        });
        void writeFrame(session.socket, { ...payload, signature }).catch((error: unknown) => {
          const pending = session.pending.get(requestId);
          if (pending === undefined) {
            return;
          }
          session.pending.delete(requestId);
          clearTimeout(timer);
          rejectPromise(error instanceof Error ? error : new Error(String(error)));
        });
      });
    },
    close() {
      for (const socket of sockets) {
        socket.destroy();
      }
      return new Promise<void>((resolvePromise, rejectPromise) => {
        server.close((error) => error ? rejectPromise(error) : resolvePromise());
      });
    }
  };
}

export function connectRelaySession(
  options: RelaySessionClientOptions
): RelaySessionClient {
  validatePublicIdentity(options.identity.publicIdentity);
  if (
    !/^[a-f0-9]{64}$/.test(options.relayIdentityId) ||
    options.relayAddress.host.length === 0 ||
    !Number.isInteger(options.relayAddress.port) ||
    options.relayAddress.port < 1 ||
    options.relayAddress.port > 65535
  ) {
    throw new Error("Relay session client endpoint or relay identity is invalid");
  }
  const reconnectIntervalMs = options.reconnectIntervalMs ?? 1000;
  if (
    !Number.isInteger(reconnectIntervalMs) ||
    reconnectIntervalMs < 100 ||
    reconnectIntervalMs > 60_000
  ) {
    throw new Error("Relay session reconnect interval must be between 100 and 60000 ms");
  }

  let socket: Socket | undefined;
  let reconnectTimer: NodeJS.Timeout | undefined;
  let isConnected = false;
  let stopped = false;

  const notifyStatus = (status: RelaySessionStatus): void => {
    if (stopped || options.onStatusChange === undefined) {
      return;
    }
    try {
      options.onStatusChange(status);
    } catch (error) {
      options.onError(error instanceof Error ? error : new Error(String(error)));
    }
  };

  const scheduleReconnect = (): void => {
    if (stopped || reconnectTimer !== undefined) {
      return;
    }
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      connect();
    }, reconnectIntervalMs);
  };

  const connect = (): void => {
    if (stopped) {
      return;
    }
    notifyStatus("connecting");
    const clientSocket = createConnection(options.relayAddress);
    socket = clientSocket;
    clientSocket.setKeepAlive(true, 30_000);
    clientSocket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => {
      clientSocket.destroy(new Error("Relay session handshake timed out"));
    });
    let handshakeStage: "challenge" | "welcome" = "challenge";
    let handshake: {
      readonly clientNonce: string;
      readonly serverNonce?: string;
      readonly relayIdentity?: PublicIdentity;
    } | undefined;

    clientSocket.on("error", options.onError);
    clientSocket.on("close", () => {
      if (socket === clientSocket) {
        socket = undefined;
        isConnected = false;
        notifyStatus("reconnecting");
      }
      scheduleReconnect();
    });
    clientSocket.on("connect", () => {
      const clientNonce = encode(randomBytes(32));
      handshake = { clientNonce };
      const payload = helloPayload(options.identity.publicIdentity.id, clientNonce);
      void writeFrame(clientSocket, {
        ...payload,
        identity: options.identity.publicIdentity,
        signature: signPayload(options.identity, payload)
      }).catch((error: unknown) => {
        clientSocket.destroy(error instanceof Error ? error : new Error(String(error)));
      });
    });

    readFrames(clientSocket, async (value) => {
      if (!isRecord(value) || value.protocol !== SESSION_PROTOCOL) {
        throw new Error("Received an invalid relay session message");
      }

      if (!isConnected && handshakeStage === "challenge") {
        if (
          handshake === undefined ||
          value.kind !== "challenge" ||
          value.relayId !== options.relayIdentityId ||
          value.peerId !== options.identity.publicIdentity.id ||
          value.clientNonce !== handshake.clientNonce ||
          !validNonce(value.serverNonce) ||
          !isRecord(value.identity) ||
          typeof value.identity.id !== "string" ||
          typeof value.identity.signingKey !== "string" ||
          typeof value.identity.encryptionKey !== "string" ||
          typeof value.identity.encryptionKeyProof !== "string" ||
          value.identity.id !== options.relayIdentityId ||
          typeof value.signature !== "string"
        ) {
          throw new Error("Received an invalid relay session challenge");
        }
        const relayIdentity = value.identity as unknown as PublicIdentity;
        if (!verifySignature(
          relayIdentity,
          challengePayload(
            options.relayIdentityId,
            options.identity.publicIdentity.id,
            handshake.clientNonce,
            value.serverNonce
          ),
          value.signature
        )) {
          throw new Error("Relay session challenge signature is invalid");
        }
        const proof = proofPayload(
          options.identity.publicIdentity.id,
          options.relayIdentityId,
          handshake.clientNonce,
          value.serverNonce
        );
        handshake = {
          clientNonce: handshake.clientNonce,
          serverNonce: value.serverNonce,
          relayIdentity
        };
        handshakeStage = "welcome";
        await writeFrame(clientSocket, {
          ...proof,
          signature: signPayload(options.identity, proof)
        });
        return;
      }

      if (!isConnected && handshakeStage === "welcome") {
        if (
          handshake === undefined ||
          handshake.serverNonce === undefined ||
          handshake.relayIdentity === undefined ||
          value.kind !== "welcome" ||
          value.relayId !== options.relayIdentityId ||
          value.peerId !== options.identity.publicIdentity.id ||
          value.clientNonce !== handshake.clientNonce ||
          value.serverNonce !== handshake.serverNonce ||
          !isRecord(value.identity) ||
          value.identity.id !== options.relayIdentityId ||
          typeof value.signature !== "string" ||
          !verifySignature(
            handshake.relayIdentity,
            welcomePayload(
              options.relayIdentityId,
              options.identity.publicIdentity.id,
              handshake.clientNonce,
              handshake.serverNonce
            ),
            value.signature
          )
        ) {
          throw new Error("Received an invalid relay session welcome");
        }
        isConnected = true;
        clientSocket.setTimeout(0);
        notifyStatus("connected");
        return;
      }

      if (
        value.kind !== "routed" ||
        value.relayId !== options.relayIdentityId ||
        value.peerId !== options.identity.publicIdentity.id ||
        typeof value.requestId !== "string" ||
        !validNonce(value.nonce) ||
        typeof value.signature !== "string" ||
        !isRecord(value.packet) ||
        handshake?.relayIdentity === undefined
      ) {
        throw new Error("Received an invalid routed packet over the relay session");
      }
      const packet = value.packet as unknown as RoutedPacket;
      if (!verifySignature(
        handshake.relayIdentity,
        routedPayload(
          options.relayIdentityId,
          options.identity.publicIdentity.id,
          value.requestId,
          value.nonce,
          packet
        ),
        value.signature
      )) {
        throw new Error("Relay session packet signature is invalid");
      }

      const acknowledgement = await options.onRoutedPacket(packet);
      if (
        acknowledgement.accepted !== true ||
        acknowledgement.packetId !== packet.packetId
      ) {
        throw new Error("Relay session packet was not durably acknowledged");
      }
      const ackPayload = acknowledgementPayload(
        options.identity.publicIdentity.id,
        options.relayIdentityId,
        value.requestId,
        packet.packetId,
        value.nonce,
        acknowledgement.receipt
      );
      await writeFrame(clientSocket, {
        ...ackPayload,
        signature: signPayload(options.identity, ackPayload)
      });
    }, (error) => {
      options.onError(error);
      clientSocket.destroy();
    });
  };

  connect();

  return {
    get connected() {
      return isConnected;
    },
    close() {
      stopped = true;
      if (reconnectTimer !== undefined) {
        clearTimeout(reconnectTimer);
        reconnectTimer = undefined;
      }
      const currentSocket = socket;
      if (currentSocket === undefined) {
        return Promise.resolve();
      }
      return new Promise<void>((resolvePromise) => {
        currentSocket.once("close", () => resolvePromise());
        currentSocket.destroy();
      });
    }
  };
}
