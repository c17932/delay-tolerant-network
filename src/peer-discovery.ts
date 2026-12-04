import { createHash, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import type { Identity, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";
import {
  isTransportEndpoint,
  isUdpTcpEndpoint,
  type TransportEndpoint
} from "./transport-types.js";

export interface PeerEndpoint {
  readonly host: string;
  readonly port: number;
}

export interface PeerAdvertisement {
  readonly version: 1;
  readonly identity: PublicIdentity;
  readonly endpoint: PeerEndpoint;
  readonly transportEndpoint?: TransportEndpoint;
  readonly expiresAt: number;
  readonly nonce: string;
  readonly signature: string;
}

export interface DiscoveryOptions {
  readonly multicastAddress?: string;
  readonly multicastPort?: number;
  readonly interfaceAddress?: string;
  readonly multicastTTL?: number;
  readonly publishIntervalMs?: number;
  readonly advertisementTTLMs?: number;
  readonly isPeerTrusted?: (identityId: string) => boolean;
}

export interface PeerDiscovery {
  readonly multicastAddress: string;
  readonly multicastPort: number;
  publish(
    endpoint: PeerEndpoint,
    transportEndpoint?: TransportEndpoint
  ): PeerAdvertisement;
  close(): Promise<void>;
}

export type PeerHandler = (advertisement: PeerAdvertisement) => void | Promise<void>;
export type DiscoveryErrorHandler = (error: Error) => void;

const DEFAULT_MULTICAST_ADDRESS = "239.255.42.17";
const DEFAULT_MULTICAST_PORT = 48761;
const DEFAULT_INTERVAL_MS = 10_000;
const DEFAULT_ADVERTISEMENT_TTL_MS = 35_000;

interface UnsignedAdvertisement extends Omit<PeerAdvertisement, "signature"> {}

function advertisementPayload(advertisement: UnsignedAdvertisement): Buffer {
  return Buffer.from(JSON.stringify(advertisement));
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function encode(value: Buffer): string {
  return value.toString("base64url");
}

export function createPeerAdvertisement(
  identity: Identity,
  endpoint: PeerEndpoint,
  now = Date.now(),
  ttlMs = DEFAULT_ADVERTISEMENT_TTL_MS,
  transportEndpoint?: TransportEndpoint
): PeerAdvertisement {
  validatePublicIdentity(identity.publicIdentity);
  if (
    typeof endpoint.host !== "string" ||
    endpoint.host.length === 0 ||
    !Number.isInteger(endpoint.port) ||
    endpoint.port < 1 ||
    endpoint.port > 65535
  ) {
    throw new Error("Peer discovery endpoint is invalid");
  }
  if (
    transportEndpoint !== undefined &&
    (
      !isTransportEndpoint(transportEndpoint) ||
      "transport" in transportEndpoint &&
      transportEndpoint.transport === "udp-tcp" &&
      !isUdpTcpEndpoint(transportEndpoint)
    )
  ) {
    throw new Error("Peer discovery transport endpoint is invalid");
  }
  if (!Number.isInteger(ttlMs) || ttlMs < 1) {
    throw new Error("Peer advertisement TTL is invalid");
  }

  const unsigned: UnsignedAdvertisement = {
    version: 1,
    identity: identity.publicIdentity,
    endpoint: { host: endpoint.host, port: endpoint.port },
    expiresAt: now + ttlMs,
    nonce: encode(randomBytes(24)),
    ...(transportEndpoint === undefined ? {} : { transportEndpoint })
  };
  return {
    ...unsigned,
    signature: encode(sign(null, advertisementPayload(unsigned), identity.signingPrivateKey))
  };
}

export function validatePeerAdvertisement(
  advertisement: PeerAdvertisement,
  now = Date.now()
): void {
  if (advertisement.version !== 1) {
    throw new Error("Unsupported peer advertisement version");
  }
  validatePublicIdentity(advertisement.identity);
  if (
    typeof advertisement.endpoint !== "object" ||
    advertisement.endpoint === null ||
    typeof advertisement.endpoint.host !== "string" ||
    advertisement.endpoint.host.length === 0 ||
    !Number.isInteger(advertisement.endpoint.port) ||
    advertisement.endpoint.port < 1 ||
    advertisement.endpoint.port > 65535
  ) {
    throw new Error("Peer advertisement has an invalid endpoint");
  }
  if (
    "transportEndpoint" in advertisement &&
    advertisement.transportEndpoint !== undefined &&
    (
      !isTransportEndpoint(advertisement.transportEndpoint) ||
      "transport" in advertisement.transportEndpoint &&
      advertisement.transportEndpoint.transport === "udp-tcp" &&
      !isUdpTcpEndpoint(advertisement.transportEndpoint)
    )
  ) {
    throw new Error("Peer advertisement has an invalid transport endpoint");
  }
  if (!Number.isInteger(advertisement.expiresAt) || advertisement.expiresAt <= now) {
    throw new Error("Peer advertisement has expired");
  }
  if (typeof advertisement.nonce !== "string" || advertisement.nonce.length === 0) {
    throw new Error("Peer advertisement has an invalid nonce");
  }
  if (typeof advertisement.signature !== "string") {
    throw new Error("Peer advertisement has an invalid signature");
  }

  const { signature, ...unsigned } = advertisement;
  const signingKey = createPublicKey({
    key: decode(advertisement.identity.signingKey),
    format: "der",
    type: "spki"
  });
  if (!verify(null, advertisementPayload(unsigned), signingKey, decode(signature))) {
    throw new Error("Peer advertisement signature is invalid");
  }
}

function parseAdvertisement(payload: Buffer): PeerAdvertisement {
  const value: unknown = JSON.parse(payload.toString("utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    !("identity" in value) ||
    !("endpoint" in value) ||
    !("expiresAt" in value) ||
    !("nonce" in value) ||
    !("signature" in value)
  ) {
    throw new Error("Received an invalid peer advertisement");
  }
  return value as PeerAdvertisement;
}

export async function listenForPeers(
  identity: Identity,
  onPeer: PeerHandler,
  onError: DiscoveryErrorHandler,
  options: DiscoveryOptions = {}
): Promise<PeerDiscovery> {
  validatePublicIdentity(identity.publicIdentity);

  const multicastAddress = options.multicastAddress ?? DEFAULT_MULTICAST_ADDRESS;
  const multicastPort = options.multicastPort ?? DEFAULT_MULTICAST_PORT;
  const interfaceAddress = options.interfaceAddress;
  const multicastTTL = options.multicastTTL ?? 1;
  const publishIntervalMs = options.publishIntervalMs ?? DEFAULT_INTERVAL_MS;
  const advertisementTTLMs = options.advertisementTTLMs ?? DEFAULT_ADVERTISEMENT_TTL_MS;
  const socket: Socket = createSocket({ type: "udp4", reuseAddr: true });

  await new Promise<void>((resolve, reject) => {
    socket.once("error", reject);
    socket.bind(multicastPort, interfaceAddress, () => {
      socket.off("error", reject);
      socket.on("error", onError);
      socket.setMulticastLoopback(true);
      socket.setMulticastTTL(multicastTTL);
      socket.addMembership(multicastAddress, interfaceAddress);
      resolve();
    });
  });

  socket.on("message", (payload) => {
    try {
      const advertisement = parseAdvertisement(payload);
      if (
        options.isPeerTrusted !== undefined &&
        !options.isPeerTrusted(advertisement.identity.id)
      ) {
        return;
      }
      validatePeerAdvertisement(advertisement);
      void Promise.resolve(onPeer(advertisement)).catch((error: unknown) => {
        onError(error instanceof Error ? error : new Error(String(error)));
      });
    } catch (error) {
      onError(error instanceof Error ? error : new Error(String(error)));
    }
  });

  const publish = (
    endpoint: PeerEndpoint,
    transportEndpoint?: TransportEndpoint
  ): PeerAdvertisement => {
    const advertisement = createPeerAdvertisement(
      identity,
      endpoint,
      Date.now(),
      advertisementTTLMs,
      transportEndpoint
    );
    const payload = Buffer.from(JSON.stringify(advertisement));
    socket.send(payload, multicastPort, multicastAddress);
    return advertisement;
  };

  let interval: ReturnType<typeof setInterval> | undefined;
  let currentEndpoint: PeerEndpoint | undefined;
  let currentTransportEndpoint: TransportEndpoint | undefined;
  if (publishIntervalMs > 0) {
    interval = setInterval(() => {
      if (currentEndpoint) {
        publish(currentEndpoint, currentTransportEndpoint);
      }
    }, publishIntervalMs);
  }

  return {
    multicastAddress,
    multicastPort,
    publish(endpoint, transportEndpoint) {
      currentEndpoint = endpoint;
      currentTransportEndpoint = transportEndpoint;
      return publish(endpoint, transportEndpoint);
    },
    close: () => new Promise<void>((resolve, reject) => {
      if (interval) {
        clearInterval(interval);
      }
      socket.once("close", resolve);
      socket.once("error", reject);
      socket.close();
    })
  };
}
