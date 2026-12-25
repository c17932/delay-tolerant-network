import {
  createHash,
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  createPrivateKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
  type KeyObject
} from "node:crypto";
import { readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";

const KEY_FORMAT = "der";
const KEY_TYPE = "spki";
const HKDF_INFO = Buffer.from("delay-tolerant-network/message/v1");

export interface PublicIdentity {
  readonly id: string;
  readonly signingKey: string;
  readonly encryptionKey: string;
  readonly encryptionKeyProof: string;
}

export interface Identity {
  readonly publicIdentity: PublicIdentity;
  readonly signingPrivateKey: KeyObject;
  readonly encryptionPrivateKey: KeyObject;
}

interface StoredIdentity {
  readonly version: 1;
  readonly publicIdentity: PublicIdentity;
  readonly signingPrivateKey: string;
  readonly encryptionPrivateKey: string;
}

export interface MessageEnvelope {
  readonly version: 1;
  readonly senderId: string;
  readonly recipientId: string;
  readonly ephemeralKey: string;
  readonly nonce: string;
  readonly ciphertext: string;
  readonly signature: string;
  /** Self-authenticating introduction; not covered by the signature. */
  readonly senderIdentity?: PublicIdentity;
}

export {
  listenLocal,
  sendLocalHello,
  sendLocalMessage,
  sendLocalRoutedPacket,
  type EnvelopeHandler,
  type HelloPayload,
  type SyncPayload,
  type LocalAddress,
  type PeerHint,
  type LocalMessageServer,
  type LocalServerOptions,
  type RoutedAcknowledgement,
  type TransportListenOptions,
  type TransportErrorHandler
} from "./local-transport.js";

export {
  createContactStore,
  loadContacts,
  saveContacts,
  type Contact,
  type ContactOptions,
  type ContactStore
} from "./contact-store.js";

export {
  createInbox,
  type InboxMessageSummary,
  type InboxOptions,
  type InboxRecord,
  type MessageInbox
} from "./inbox.js";

export {
  startNode,
  type DtnNode,
  type MessageListener,
  type NodeOptions,
  type ReceivedMessage,
  type SendOptions,
  type NodeVaultOptions,
  type SubscribeOptions
} from "./node.js";

export {
  decodeServiceMessage,
  encodeServiceMessage,
  forwardToPort,
  isSystemService,
  validateServiceName,
  type ServiceMessage,
  type ServiceTarget
} from "./services.js";

export {
  createLedger,
  type Ledger,
  type LedgerEntry,
  type LedgerOptions,
  type TrafficEntry
} from "./ledger.js";

export {
  issueCreditNote,
  verifyCreditNote,
  type CreditNote,
  type CreditNoteTerms
} from "./credit.js";

export {
  blobId,
  createVault,
  type EconomyReport,
  type PeerAccount,
  type Vault,
  type VaultOptions
} from "./vault.js";

export {
  createSiblingSync,
  type SiblingSync,
  type SiblingSyncOptions
} from "./siblings.js";

export {
  tcpTransport,
  type DtnTransport,
  type TransportServer
} from "./transport.js";

export {
  udpTransport,
  UDP_MAX_DATAGRAM_BYTES
} from "./udp-transport.js";

export { udpTcpFallbackTransport } from "./udp-tcp-transport.js";

export {
  isLocalAddress,
  isTransportEndpoint,
  isUdpTcpEndpoint,
  localAddressFromEndpoint,
  type JsonValue,
  type TaggedTransportEndpoint,
  type TcpTransportEndpoint,
  type TransportEndpoint,
  type UdpTcpEndpoint
} from "./transport-types.js";

export {
  connectRelaySession,
  listenForRelaySessions,
  type RelaySessionClient,
  type RelaySessionClientOptions,
  type RelaySessionStatus,
  type RelaySessionServer,
  type RelaySessionServerOptions
} from "./relay-session.js";

export {
  createMessageQueue,
  loadQueue,
  saveQueue,
  type EnqueueOptions,
  type MessageQueue,
  type QueueDelivery,
  type QueueDeliveryOptions,
  type QueueRoutingMetadata,
  type DeliveryReceipt,
  type MessageQueueOptions,
  type QueueStatus,
  type QueuedMessage
} from "./message-queue.js";

export {
  createPeerAdvertisement,
  listenForPeers,
  validatePeerAdvertisement,
  type DiscoveryOptions,
  type PeerAdvertisement,
  type PeerDiscovery,
  type PeerEndpoint,
  type PeerHandler,
  type DiscoveryErrorHandler
} from "./peer-discovery.js";

export {
  createRouter,
  validateDeliveryReceipt,
  type RouteMetrics,
  type RouteOutcome,
  type Router,
  type RouterOptions,
  type RouterRoute,
  type RetryWorker,
  type RetryWorkerOptions,
  type RoutedPacket,
  type RoutedPacketHandler
} from "./routing.js";

export {
  createTrustedRouteManager,
  listenForTrustedPeers,
  type TrustedPeerDiscovery,
  type TrustedRouteManager,
  type TrustedRouteManagerOptions
} from "./trusted-discovery.js";

interface UnsignedEnvelope extends Omit<MessageEnvelope, "signature"> {}

function encode(bytes: Buffer): string {
  return bytes.toString("base64url");
}

function decode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function identityId(signingKey: string): string {
  return createHash("sha256").update(decode(signingKey)).digest("hex");
}

function identityBindingPayload(id: string, encryptionKey: string): Buffer {
  return Buffer.from(`dtn-identity-v1\n${id}\n${encryptionKey}`);
}

function envelopePayload(envelope: UnsignedEnvelope): Buffer {
  return Buffer.from(JSON.stringify(envelope));
}

export function validatePublicIdentity(identity: PublicIdentity): void {
  if (identity.id !== identityId(identity.signingKey)) {
    throw new Error("Identity ID does not match its signing key");
  }

  const signingKey = createPublicKeyFrom(identity.signingKey);
  const bindingIsValid = verify(
    null,
    identityBindingPayload(identity.id, identity.encryptionKey),
    signingKey,
    decode(identity.encryptionKeyProof)
  );
  if (!bindingIsValid) {
    throw new Error("Identity encryption key proof is invalid");
  }
}

function createPublicKeyFrom(encodedKey: string): KeyObject {
  return createPublicKey({
    key: decode(encodedKey),
    format: KEY_FORMAT,
    type: KEY_TYPE
  });
}

export function createIdentity(): Identity {
  const signing = generateKeyPairSync("ed25519");
  const encryption = generateKeyPairSync("x25519");
  const signingKey = encode(signing.publicKey.export({ format: KEY_FORMAT, type: KEY_TYPE }));
  const encryptionKey = encode(encryption.publicKey.export({ format: KEY_FORMAT, type: KEY_TYPE }));
  const id = identityId(signingKey);
  const encryptionKeyProof = encode(
    sign(null, identityBindingPayload(id, encryptionKey), signing.privateKey)
  );

  return {
    publicIdentity: { id, signingKey, encryptionKey, encryptionKeyProof },
    signingPrivateKey: signing.privateKey,
    encryptionPrivateKey: encryption.privateKey
  };
}

export function saveIdentity(identity: Identity, filePath: string, passphrase: string): void {
  if (passphrase.length === 0) {
    throw new Error("Identity passphrase must not be empty");
  }
  assertIdentity(identity);

  const stored: StoredIdentity = {
    version: 1,
    publicIdentity: identity.publicIdentity,
    signingPrivateKey: identity.signingPrivateKey.export({
      format: "pem",
      type: "pkcs8",
      cipher: "aes-256-cbc",
      passphrase
    }).toString("utf8"),
    encryptionPrivateKey: identity.encryptionPrivateKey.export({
      format: "pem",
      type: "pkcs8",
      cipher: "aes-256-cbc",
      passphrase
    }).toString("utf8")
  };

  writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
}

export function loadIdentity(filePath: string, passphrase: string): Identity {
  if (passphrase.length === 0) {
    throw new Error("Identity passphrase must not be empty");
  }

  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("publicIdentity" in value) ||
    typeof value.publicIdentity !== "object" ||
    value.publicIdentity === null ||
    !("signingPrivateKey" in value) ||
    typeof value.signingPrivateKey !== "string" ||
    !("encryptionPrivateKey" in value) ||
    typeof value.encryptionPrivateKey !== "string"
  ) {
    throw new Error("Stored identity has an invalid format");
  }

  const stored = value as StoredIdentity;
  validatePublicIdentity(stored.publicIdentity);

  const signingPrivateKey = createPrivateKey({
    key: stored.signingPrivateKey,
    format: "pem",
    passphrase
  });
  const encryptionPrivateKey = createPrivateKey({
    key: stored.encryptionPrivateKey,
    format: "pem",
    passphrase
  });
  const identity: Identity = {
    publicIdentity: stored.publicIdentity,
    signingPrivateKey,
    encryptionPrivateKey
  };
  assertIdentity(identity);
  return identity;
}

/** The two private keys that fully define an identity, as unencrypted base64url PKCS#8. */
export interface IdentityKeys {
  readonly signingPrivateKey: string;
  readonly encryptionPrivateKey: string;
}

export function exportIdentityKeys(identity: Identity): IdentityKeys {
  assertIdentity(identity);
  return {
    signingPrivateKey: encode(
      identity.signingPrivateKey.export({ format: "der", type: "pkcs8" })
    ),
    encryptionPrivateKey: encode(
      identity.encryptionPrivateKey.export({ format: "der", type: "pkcs8" })
    )
  };
}

/** Rebuilds the same identity on any device from its Ed25519 and X25519 private keys. */
export function restoreIdentity(keys: IdentityKeys): Identity {
  if (
    typeof keys !== "object" ||
    keys === null ||
    typeof keys.signingPrivateKey !== "string" ||
    typeof keys.encryptionPrivateKey !== "string"
  ) {
    throw new Error("Identity keys have an invalid format");
  }
  const signingPrivateKey = createPrivateKey({
    key: decode(keys.signingPrivateKey),
    format: "der",
    type: "pkcs8"
  });
  const encryptionPrivateKey = createPrivateKey({
    key: decode(keys.encryptionPrivateKey),
    format: "der",
    type: "pkcs8"
  });
  if (
    signingPrivateKey.asymmetricKeyType !== "ed25519" ||
    encryptionPrivateKey.asymmetricKeyType !== "x25519"
  ) {
    throw new Error("Identity keys must be an Ed25519 signing key and an X25519 encryption key");
  }
  const signingKey = encode(
    createPublicKey(signingPrivateKey).export({ format: KEY_FORMAT, type: KEY_TYPE })
  );
  const encryptionKey = encode(
    createPublicKey(encryptionPrivateKey).export({ format: KEY_FORMAT, type: KEY_TYPE })
  );
  const id = identityId(signingKey);
  const encryptionKeyProof = encode(
    sign(null, identityBindingPayload(id, encryptionKey), signingPrivateKey)
  );
  const identity: Identity = {
    publicIdentity: { id, signingKey, encryptionKey, encryptionKeyProof },
    signingPrivateKey,
    encryptionPrivateKey
  };
  assertIdentity(identity);
  return identity;
}

function assertIdentity(identity: Identity): void {
  validatePublicIdentity(identity.publicIdentity);

  const signingPublicKey = encode(
    createPublicKey(identity.signingPrivateKey).export({ format: KEY_FORMAT, type: KEY_TYPE })
  );
  const encryptionPublicKey = encode(
    createPublicKey(identity.encryptionPrivateKey).export({ format: KEY_FORMAT, type: KEY_TYPE })
  );
  if (
    signingPublicKey !== identity.publicIdentity.signingKey ||
    encryptionPublicKey !== identity.publicIdentity.encryptionKey
  ) {
    throw new Error("Identity private keys do not match their public identity");
  }
}

export function sealMessage(
  sender: Identity,
  recipient: PublicIdentity,
  plaintext: Uint8Array
): MessageEnvelope {
  validatePublicIdentity(sender.publicIdentity);
  validatePublicIdentity(recipient);

  const ephemeral = generateKeyPairSync("x25519");
  const ephemeralKey = encode(ephemeral.publicKey.export({ format: KEY_FORMAT, type: KEY_TYPE }));
  const nonce = randomBytes(12);
  const sharedSecret = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: createPublicKeyFrom(recipient.encryptionKey)
  });
  const key = Buffer.from(hkdfSync("sha256", sharedSecret, nonce, HKDF_INFO, 32));
  const unsigned: UnsignedEnvelope = {
    version: 1,
    senderId: sender.publicIdentity.id,
    recipientId: recipient.id,
    ephemeralKey,
    nonce: encode(nonce),
    ciphertext: ""
  };
  const aad = envelopePayload(unsigned);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const signed: UnsignedEnvelope = { ...unsigned, ciphertext: encode(ciphertext) };

  return {
    ...signed,
    signature: encode(sign(null, envelopePayload(signed), sender.signingPrivateKey)),
    senderIdentity: sender.publicIdentity
  };
}

export function openMessage(
  recipient: Identity,
  sender: PublicIdentity,
  envelope: MessageEnvelope
): Buffer {
  validatePublicIdentity(recipient.publicIdentity);
  validatePublicIdentity(sender);
  if (envelope.version !== 1) {
    throw new Error("Unsupported message version");
  }
  if (envelope.senderId !== sender.id) {
    throw new Error("Message sender does not match the supplied identity");
  }
  if (envelope.recipientId !== recipient.publicIdentity.id) {
    throw new Error("Message is addressed to a different identity");
  }

  const { signature, senderIdentity: _introduction, ...unsigned } = envelope;
  if (
    !verify(
      null,
      envelopePayload(unsigned),
      createPublicKeyFrom(sender.signingKey),
      decode(signature)
    )
  ) {
    throw new Error("Message signature is invalid");
  }

  const nonce = decode(envelope.nonce);
  const ciphertext = decode(envelope.ciphertext);
  if (nonce.length !== 12 || ciphertext.length < 16) {
    throw new Error("Malformed message envelope");
  }

  const sharedSecret = diffieHellman({
    privateKey: recipient.encryptionPrivateKey,
    publicKey: createPublicKeyFrom(envelope.ephemeralKey)
  });
  const key = Buffer.from(hkdfSync("sha256", sharedSecret, nonce, HKDF_INFO, 32));
  const tag = ciphertext.subarray(ciphertext.length - 16);
  const encrypted = ciphertext.subarray(0, ciphertext.length - 16);
  const unsignedWithoutCiphertext: UnsignedEnvelope = { ...unsigned, ciphertext: "" };
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(envelopePayload(unsignedWithoutCiphertext));
  decipher.setAuthTag(tag);

  return Buffer.concat([decipher.update(encrypted), decipher.final()]);
}

export {
  createPeerManager,
  type PeerManager,
  type PeerOptions,
  type PeerTrust
} from "./peer-manager.js";
