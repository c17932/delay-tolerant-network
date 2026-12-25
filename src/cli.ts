import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { acquireStateLock } from "./state-lock.js";
import {
  createContactStore,
  createIdentity,
  createInbox,
  createMessageQueue,
  decodeServiceMessage,
  isSystemService,
  exportIdentityKeys,
  loadIdentity,
  restoreIdentity,
  saveIdentity,
  startNode,
  localAddressFromEndpoint,
  isTransportEndpoint,
  tcpTransport,
  udpTransport,
  udpTcpFallbackTransport,
  validatePublicIdentity,
  type IdentityKeys,
  type NodeOptions,
  type PublicIdentity,
  type RelaySessionStatus
} from "./index.js";
import { writeFileAtomically } from "./atomic-write.js";
import { createLedger } from "./ledger.js";
import { createVault } from "./vault.js";

const USAGE = `Usage:
  npm run cli -- init <state-directory>
  npm run cli -- identity export <state-directory> <public-identity.json>
  npm run cli -- identity keys <state-directory> <private-keys.json>
  npm run cli -- identity import <state-directory> <identity-or-keys.json>
  npm run cli -- contact add <state-directory> <label> <public-identity.json>
  npm run cli -- contact list <state-directory>
  npm run cli -- contact keep <state-directory> <label-or-id> [new-label]
  npm run cli -- contact route <state-directory> <label> <host> <port>
  npm run cli -- contact endpoint <state-directory> <label> <endpoint.json>
  npm run cli -- contact unroute <state-directory> <label>
  npm run cli -- relay add <state-directory> <relay-label> <session-host> <session-port>
  npm run cli -- status <state-directory>
  npm run cli -- outbox list <state-directory>
  npm run cli -- outbox prune <state-directory>
  npm run cli -- run <state-directory>
  npm run cli -- connect <state-directory> <host> <port>
  npm run cli -- send <state-directory> <contact-label> [--service <name>] <message>
  npm run cli -- inbox list <state-directory>
  npm run cli -- inbox read <state-directory> <packet-id>
  npm run cli -- history <state-directory>
  npm run cli -- economy <state-directory>

Set DTN_PASSPHRASE for commands that load or create the local identity.
Set DTN_HOST and DTN_PORT to configure the listener. Set DTN_ADVERTISE_HOST
to enable signed LAN discovery; optionally set DTN_INTERFACE_ADDRESS.
Set DTN_TRANSPORT to tcp (default), udp, or udp-tcp. DTN_ROUTE_WAIT_MS controls
how long send waits for a trusted route. DTN_RELAY_SESSION_PORT enables an
inbound relay session listener; DTN_RELAY_HOST, DTN_RELAY_PORT, and DTN_RELAY_ID
configure an outbound relay session. Use "relay add" to save the outbound
session address for future runs.
Point a node at any other node with DTN_BOOTSTRAP=host:port[,host:port...] or
"connect". DTN_TRUST is open (default; admit any peer that proves an identity) or
known (bookmarked peers only). DTN_REMEMBER=false stops remembering admitted
peers; DTN_FORGET_AFTER_MS drops remembered peers unheard for that long.
Take your identity to another device with "identity keys" (writes the private
keys; guard that file) or by copying identity.json, then "identity import" there
with DTN_PASSPHRASE (and DTN_IMPORT_PASSPHRASE if identity.json used another).
Devices sharing an identity sync inboxes: "connect" one to the other, or set
DTN_BOOTSTRAP and DTN_ADVERTISE_HOST. Set DTN_FORWARD=service=port[,service=host:port...]
to hand messages addressed to a service to a local TCP port while "run" is active.`;

function parsePeerOptions(environment: NodeJS.ProcessEnv): NodeOptions["peers"] {
  const trust = environment.DTN_TRUST;
  if (trust !== undefined && trust !== "open" && trust !== "known") {
    throw new Error("DTN_TRUST must be open or known");
  }
  const remember = environment.DTN_REMEMBER;
  if (remember !== undefined && remember !== "true" && remember !== "false") {
    throw new Error("DTN_REMEMBER must be true or false");
  }
  const forgetAfterMs = environment.DTN_FORGET_AFTER_MS === undefined
    ? undefined
    : Number(environment.DTN_FORGET_AFTER_MS);
  if (forgetAfterMs !== undefined && (!Number.isFinite(forgetAfterMs) || forgetAfterMs <= 0)) {
    throw new Error("DTN_FORGET_AFTER_MS must be a positive number");
  }
  const bootstrap = (environment.DTN_BOOTSTRAP ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => {
      const separator = entry.lastIndexOf(":");
      const port = Number(entry.slice(separator + 1));
      if (separator < 1 || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error("DTN_BOOTSTRAP entries must be host:port");
      }
      return { host: entry.slice(0, separator), port };
    });
  return {
    ...(trust === undefined ? {} : { trust }),
    ...(remember === undefined ? {} : { remember: remember === "true" }),
    ...(forgetAfterMs === undefined ? {} : { forgetAfterMs }),
    ...(bootstrap.length === 0 ? {} : { bootstrap })
  };
}

type Print = (text: string) => void;

function parseForwards(
  environment: NodeJS.ProcessEnv
): readonly (readonly [string, { host?: string; port: number }])[] {
  return (environment.DTN_FORWARD ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => {
      const split = entry.indexOf("=");
      const service = entry.slice(0, split);
      const destination = entry.slice(split + 1);
      const separator = destination.lastIndexOf(":");
      const port = Number(separator < 0 ? destination : destination.slice(separator + 1));
      if (split < 1 || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error("DTN_FORWARD entries must be service=port or service=host:port");
      }
      return [
        service,
        separator < 1 ? { port } : { host: destination.slice(0, separator), port }
      ] as const;
    });
}

interface RelaySessionConfiguration {
  readonly host: string;
  readonly port: number;
  readonly relayIdentityId: string;
}

interface StoredRelaySessionConfiguration extends RelaySessionConfiguration {
  readonly version: 1;
}

function requirePassphrase(environment: NodeJS.ProcessEnv): string {
  const passphrase = environment.DTN_PASSPHRASE;
  if (passphrase === undefined || passphrase.length === 0) {
    throw new Error("Set DTN_PASSPHRASE to the local identity passphrase");
  }
  return passphrase;
}

function loadRelaySessionConfiguration(
  stateDirectory: string
): RelaySessionConfiguration | undefined {
  const filePath = join(stateDirectory, "relay-session.json");
  if (!existsSync(filePath)) {
    return undefined;
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("host" in value) ||
    typeof value.host !== "string" ||
    value.host.length === 0 ||
    !("port" in value) ||
    typeof value.port !== "number" ||
    !Number.isInteger(value.port) ||
    value.port < 1 ||
    value.port > 65535 ||
    !("relayIdentityId" in value) ||
    typeof value.relayIdentityId !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.relayIdentityId)
  ) {
    throw new Error("Relay session configuration has an invalid format");
  }
  const contact = createContactStore(join(stateDirectory, "contacts.json"))
    .getById(value.relayIdentityId);
  if (
    contact === undefined ||
    contact.endpoint === undefined ||
    localAddressFromEndpoint(contact.endpoint) === undefined
  ) {
    throw new Error("Configured relay must be bookmarked with a route");
  }
  return {
    host: value.host,
    port: value.port,
    relayIdentityId: value.relayIdentityId
  };
}

function getNodeOptions(
  stateDirectory: string,
  environment: NodeJS.ProcessEnv,
  defaultPort: number,
  storedRelayConfiguration?: RelaySessionConfiguration
): NodeOptions {
  const advertiseHost = environment.DTN_ADVERTISE_HOST;
  const interfaceAddress = environment.DTN_INTERFACE_ADDRESS;
  const portValue = environment.DTN_PORT;
  const port = portValue === undefined ? defaultPort : Number(portValue);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("DTN_PORT must be an integer between 0 and 65535");
  }
  const transportName = environment.DTN_TRANSPORT ?? "tcp";
  const transport = transportName === "tcp"
    ? tcpTransport
    : transportName === "udp"
      ? udpTransport
      : transportName === "udp-tcp"
        ? udpTcpFallbackTransport
        : undefined;
  if (transport === undefined) {
    throw new Error("DTN_TRANSPORT must be tcp, udp, or udp-tcp");
  }
  const relaySessionPortValue = environment.DTN_RELAY_SESSION_PORT;
  const relaySessionPort = relaySessionPortValue === undefined
    ? undefined
    : Number(relaySessionPortValue);
  if (
    relaySessionPort !== undefined &&
    (!Number.isInteger(relaySessionPort) || relaySessionPort < 0 || relaySessionPort > 65535)
  ) {
    throw new Error("DTN_RELAY_SESSION_PORT must be an integer between 0 and 65535");
  }
  const relayHost = environment.DTN_RELAY_HOST;
  const relayPortValue = environment.DTN_RELAY_PORT;
  const relayIdentityId = environment.DTN_RELAY_ID;
  const hasRelayClientConfiguration =
    relayHost !== undefined ||
    relayPortValue !== undefined ||
    relayIdentityId !== undefined;
  let relayClient: NonNullable<NodeOptions["relaySessions"]>["client"];
  if (hasRelayClientConfiguration) {
    const relayPort = relayPortValue === undefined ? Number.NaN : Number(relayPortValue);
    if (
      relayHost === undefined ||
      relayHost.length === 0 ||
      relayIdentityId === undefined ||
      !Number.isInteger(relayPort) ||
      relayPort < 1 ||
      relayPort > 65535
    ) {
      throw new Error("Set DTN_RELAY_HOST, DTN_RELAY_PORT, and DTN_RELAY_ID together");
    }
    relayClient = {
      relayAddress: { host: relayHost, port: relayPort },
      relayIdentityId
    };
  } else if (storedRelayConfiguration !== undefined) {
    relayClient = {
      relayAddress: {
        host: storedRelayConfiguration.host,
        port: storedRelayConfiguration.port
      },
      relayIdentityId: storedRelayConfiguration.relayIdentityId
    };
  }
  const relaySessions = {
    ...(relaySessionPort === undefined
      ? {}
      : {
          server: {
            host: environment.DTN_RELAY_SESSION_HOST ?? environment.DTN_HOST ?? "127.0.0.1",
            port: relaySessionPort
          }
        }),
    ...(relayClient === undefined ? {} : { client: relayClient })
  };
  if (
    environment.DTN_RELAY_SESSION_HOST !== undefined &&
    relaySessionPort === undefined
  ) {
    throw new Error("DTN_RELAY_SESSION_HOST requires DTN_RELAY_SESSION_PORT");
  }
  return {
    stateDirectory,
    identityPassphrase: requirePassphrase(environment),
    transport,
    listen: {
      host: environment.DTN_HOST ?? "127.0.0.1",
      port
    },
    peers: parsePeerOptions(environment),
    ...(Object.keys(relaySessions).length === 0 ? {} : { relaySessions }),
    ...(advertiseHost === undefined
      ? {}
      : {
          advertiseHost,
          discovery: interfaceAddress === undefined ? {} : { interfaceAddress }
        })
  };
}

function getRouteWaitMs(environment: NodeJS.ProcessEnv): number {
  const configured = environment.DTN_ROUTE_WAIT_MS;
  const waitMs = configured === undefined
    ? environment.DTN_ADVERTISE_HOST === undefined ? 0 : 10_000
    : Number(configured);
  if (!Number.isInteger(waitMs) || waitMs < 0 || waitMs > 60_000) {
    throw new Error("DTN_ROUTE_WAIT_MS must be an integer between 0 and 60000");
  }
  return waitMs;
}

async function waitForRoute(
  node: Awaited<ReturnType<typeof startNode>>,
  recipientId: string,
  waitMs: number
): Promise<void> {
  const deadline = Date.now() + waitMs;
  while (true) {
    if (node.router.listRoutes().length > 0) {
      return;
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      return;
    }
    await new Promise<void>((resolvePromise) =>
      setTimeout(resolvePromise, Math.min(100, remaining))
    );
  }
}

function parsePublicIdentity(filePath: string): PublicIdentity {
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  const candidate =
    typeof value === "object" && value !== null && "publicIdentity" in value
      ? value.publicIdentity
      : value;
  if (
    typeof candidate !== "object" ||
    candidate === null ||
    !("id" in candidate) ||
    typeof candidate.id !== "string" ||
    !("signingKey" in candidate) ||
    typeof candidate.signingKey !== "string" ||
    !("encryptionKey" in candidate) ||
    typeof candidate.encryptionKey !== "string" ||
    !("encryptionKeyProof" in candidate) ||
    typeof candidate.encryptionKeyProof !== "string"
  ) {
    throw new Error("Public identity file has an invalid format");
  }
  const identity: PublicIdentity = {
    id: candidate.id,
    signingKey: candidate.signingKey,
    encryptionKey: candidate.encryptionKey,
    encryptionKeyProof: candidate.encryptionKeyProof
  };
  validatePublicIdentity(identity);
  return identity;
}

async function waitForShutdown(stop: () => Promise<void>): Promise<void> {
  await new Promise<void>((resolvePromise, rejectPromise) => {
    let stopping = false;
    const shutdown = (): void => {
      if (stopping) {
        return;
      }
      stopping = true;
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      void stop().then(resolvePromise, rejectPromise);
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
}

export async function runCli(
  args: readonly string[],
  environment: NodeJS.ProcessEnv = process.env,
  print: Print = console.log
): Promise<void> {
  const [command, ...rest] = args;
  if (command === undefined || command === "help" || command === "--help") {
    print(USAGE);
    return;
  }

  if (command === "init") {
    if (rest.length !== 1) {
      throw new Error(USAGE);
    }
    const [stateDirectory] = rest;
    if (stateDirectory === undefined) {
      throw new Error(USAGE);
    }
    mkdirSync(stateDirectory, { recursive: true, mode: 0o700 });
    const releaseLock = acquireStateLock(stateDirectory);
    try {
      const identityPath = join(stateDirectory, "identity.json");
      if (existsSync(identityPath)) {
        throw new Error(`Identity already exists: ${identityPath}`);
      }
      const identity = createIdentity();
      saveIdentity(identity, identityPath, requirePassphrase(environment));
      print(identity.publicIdentity.id);
    } finally {
      releaseLock();
    }
    return;
  }

  if (command === "identity" && rest[0] === "keys") {
    const [, stateDirectory, outputPath] = rest;
    if (rest.length !== 3 || stateDirectory === undefined || outputPath === undefined) {
      throw new Error(USAGE);
    }
    const identity = loadIdentity(
      join(stateDirectory, "identity.json"),
      requirePassphrase(environment)
    );
    writeFileSync(
      outputPath,
      `${JSON.stringify({ version: 1, ...exportIdentityKeys(identity) }, null, 2)}\n`,
      { encoding: "utf8", flag: "wx", mode: 0o600 }
    );
    print(outputPath);
    return;
  }

  if (command === "identity" && rest[0] === "import") {
    const [, stateDirectory, sourcePath] = rest;
    if (rest.length !== 3 || stateDirectory === undefined || sourcePath === undefined) {
      throw new Error(USAGE);
    }
    mkdirSync(stateDirectory, { recursive: true, mode: 0o700 });
    const releaseLock = acquireStateLock(stateDirectory);
    try {
      const identityPath = join(stateDirectory, "identity.json");
      if (existsSync(identityPath)) {
        throw new Error(`Identity already exists: ${identityPath}`);
      }
      const source: unknown = JSON.parse(readFileSync(sourcePath, "utf8"));
      const isStoredIdentity =
        typeof source === "object" && source !== null && "publicIdentity" in source;
      const identity = isStoredIdentity
        ? loadIdentity(
            sourcePath,
            environment.DTN_IMPORT_PASSPHRASE ?? requirePassphrase(environment)
          )
        : restoreIdentity(source as IdentityKeys);
      saveIdentity(identity, identityPath, requirePassphrase(environment));
      print(identity.publicIdentity.id);
    } finally {
      releaseLock();
    }
    return;
  }

  if (command === "identity" && rest[0] === "export") {
    if (rest.length !== 3 || rest[1] === undefined || rest[2] === undefined) {
      throw new Error(USAGE);
    }
    const [stateDirectory, outputPath] = rest.slice(1);
    if (stateDirectory === undefined || outputPath === undefined) {
      throw new Error(USAGE);
    }
    const identity = loadIdentity(
      join(stateDirectory, "identity.json"),
      requirePassphrase(environment)
    );
    writeFileSync(outputPath, `${JSON.stringify(identity.publicIdentity, null, 2)}\n`, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o644
    });
    print(outputPath);
    return;
  }

  if (command === "contact") {
    const [action, stateDirectory, ...values] = rest;
    if (stateDirectory === undefined) {
      throw new Error(USAGE);
    }
    const releaseLock = acquireStateLock(stateDirectory);
    try {
      const contacts = createContactStore(join(stateDirectory, "contacts.json"));
      if (action === "add") {
        if (
          values.length < 2 ||
          values.length > 2 ||
          values[0] === undefined ||
          values[1] === undefined
        ) {
          throw new Error(USAGE);
        }
        const [label, identityFile] = values;
        if (label === undefined || identityFile === undefined) {
          throw new Error(USAGE);
        }
        const contact = contacts.add(label, parsePublicIdentity(identityFile));
        print(JSON.stringify({
          label: contact.label,
          id: contact.publicIdentity.id
        }));
        return;
      }
      if (action === "list" && values.length === 0) {
        print(JSON.stringify(contacts.list().map((contact) => ({
          label: contact.label,
          id: contact.publicIdentity.id,
          ...(contact.endpoint === undefined ? {} : { endpoint: contact.endpoint }),
          ...(contact.metrics === undefined ? {} : { metrics: contact.metrics })
        })), null, 2));
        return;
      }
      if (action === "keep") {
        const [target, newLabel] = values;
        if (target === undefined || values.length > 2) {
          throw new Error(USAGE);
        }
        const kept = contacts.keep(target, newLabel);
        if (kept === undefined) {
          throw new Error(`Contact not found: ${target}`);
        }
        print(JSON.stringify({ label: kept.label, id: kept.publicIdentity.id }));
        return;
      }
      if (action === "route") {
        if (
          values.length !== 3 ||
          values[0] === undefined ||
          values[1] === undefined ||
          values[2] === undefined
        ) {
          throw new Error(USAGE);
        }
        const [label, host, portText] = values;
        if (label === undefined || host === undefined || portText === undefined) {
          throw new Error(USAGE);
        }
        const port = Number(portText);
        if (host.length === 0 || !Number.isInteger(port) || port < 1 || port > 65535) {
          throw new Error("Route endpoint must be a hostname and a port from 1 to 65535");
        }
        if (contacts.get(label) === undefined) {
          throw new Error(`Contact is not bookmarked: ${label}`);
        }
        contacts.setEndpoint(label, { host, port });
        print(JSON.stringify({ label, endpoint: { host, port } }));
        return;
      }
      if (action === "endpoint") {
        if (
          values.length !== 2 ||
          values[0] === undefined ||
          values[1] === undefined
        ) {
          throw new Error(USAGE);
        }
        const [label, endpointFile] = values;
        if (label === undefined || endpointFile === undefined) {
          throw new Error(USAGE);
        }
        const endpoint: unknown = JSON.parse(readFileSync(endpointFile, "utf8"));
        if (!isTransportEndpoint(endpoint)) {
          throw new Error("Transport endpoint file has an invalid format");
        }
        if (contacts.get(label) === undefined) {
          throw new Error(`Contact is not bookmarked: ${label}`);
        }
        contacts.setEndpoint(label, endpoint);
        print(JSON.stringify({ label, endpoint }));
        return;
      }
      if (action === "unroute" && values.length === 1 && values[0] !== undefined) {
        const [label] = values;
        if (label === undefined || contacts.get(label) === undefined) {
          throw new Error(`Contact is not bookmarked: ${label ?? ""}`);
        }
        contacts.setEndpoint(label);
        print(JSON.stringify({ label, endpoint: null }));
        return;
      }
      throw new Error(USAGE);
    } finally {
      releaseLock();
    }
  }

  if (command === "relay" && rest[0] === "add") {
    if (
      rest.length !== 5 ||
      rest[1] === undefined ||
      rest[2] === undefined ||
      rest[3] === undefined ||
      rest[4] === undefined
    ) {
      throw new Error(USAGE);
    }
    const [, stateDirectory, relayLabel, host, portText] = rest;
    if (
      stateDirectory === undefined ||
      relayLabel === undefined ||
      host === undefined ||
      host.length === 0 ||
      portText === undefined
    ) {
      throw new Error(USAGE);
    }
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Relay session port must be an integer between 1 and 65535");
    }
    const releaseLock = acquireStateLock(stateDirectory);
    try {
      const contact = createContactStore(join(stateDirectory, "contacts.json"))
        .get(relayLabel);
      if (contact === undefined) {
        throw new Error(`Relay contact is not bookmarked: ${relayLabel}`);
      }
      if (
            contact.endpoint === undefined ||
        localAddressFromEndpoint(contact.endpoint) === undefined
      ) {
        throw new Error("Relay contact must have an ordinary TCP route");
      }
      const configuration: StoredRelaySessionConfiguration = {
        version: 1,
        host,
        port,
        relayIdentityId: contact.publicIdentity.id
      };
      writeFileAtomically(
        join(stateDirectory, "relay-session.json"),
        `${JSON.stringify(configuration, null, 2)}\n`
      );
      print(JSON.stringify({
        relayIdentityId: configuration.relayIdentityId,
        relayAddress: { host, port },
        status: "configured"
      }));
    } finally {
      releaseLock();
    }
    return;
  }

  if (command === "status") {
    if (rest.length !== 1 || rest[0] === undefined) {
      throw new Error(USAGE);
    }
    const stateDirectory = rest[0];
    const identity = loadIdentity(
      join(stateDirectory, "identity.json"),
      requirePassphrase(environment)
    );
    const contacts = createContactStore(join(stateDirectory, "contacts.json"));
    const inbox = createInbox(join(stateDirectory, "inbox.json"), identity, contacts);
    const queue = createMessageQueue(join(stateDirectory, "outbox.json"));
    const relaySession = loadRelaySessionConfiguration(stateDirectory);
    const messages = queue.list();
    print(JSON.stringify({
      identityId: identity.publicIdentity.id,
      relaySession: relaySession === undefined
        ? null
        : { ...relaySession, status: "configured" },
      contacts: contacts.list().map((contact) => ({
        label: contact.label,
        id: contact.publicIdentity.id,
        ...(contact.endpoint === undefined ? {} : { endpoint: contact.endpoint }),
        ...(contact.metrics === undefined ? {} : { metrics: contact.metrics })
      })),
      outbox: {
        total: messages.length,
        pending: queue.list("pending").length,
        awaitingReceipt: queue.list("awaiting-receipt").length,
        failed: queue.list("failed").length,
        delivered: queue.list("delivered").length,
        sent: queue.list("sent").length
      },
      inboxCount: inbox.list().length
    }, null, 2));
    return;
  }

  if (command === "outbox" && rest[0] === "list") {
    if (rest.length !== 2 || rest[1] === undefined) {
      throw new Error(USAGE);
    }
    const queue = createMessageQueue(join(rest[1], "outbox.json"));
    print(JSON.stringify(queue.list().map((message) => ({
      id: message.id,
      recipientId: message.recipientId,
      status: message.status,
      attempts: message.attempts,
      nextAttemptAt: message.nextAttemptAt,
      createdAt: message.createdAt,
      ...(message.lastError === undefined ? {} : { lastError: message.lastError }),
      ...(message.routing === undefined
        ? {}
        : {
            packetId: message.routing.packetId,
            expiresAt: message.routing.expiresAt,
            receipt: message.routing.receipt
          })
    })), null, 2));
    return;
  }

  if (command === "outbox" && rest[0] === "prune") {
    if (rest.length !== 2 || rest[1] === undefined) {
      throw new Error(USAGE);
    }
    const stateDirectory = rest[1];
    const releaseLock = acquireStateLock(stateDirectory);
    try {
      const queue = createMessageQueue(join(stateDirectory, "outbox.json"));
      print(JSON.stringify({ removed: queue.prune() }));
    } finally {
      releaseLock();
    }
    return;
  }

  if (command === "run") {
    if (rest.length !== 1 || rest[0] === undefined) {
      throw new Error(USAGE);
    }
    const hasRelayClientEnvironment =
      environment.DTN_RELAY_HOST !== undefined ||
      environment.DTN_RELAY_PORT !== undefined ||
      environment.DTN_RELAY_ID !== undefined;
    const relaySession = hasRelayClientEnvironment
      ? undefined
      : loadRelaySessionConfiguration(rest[0]);
    const nodeOptions = getNodeOptions(rest[0], environment, 4000, relaySession);
    let startupOutputSent = false;
    const node = await startNode({
      ...nodeOptions,
      onRelaySessionStatus: (status: RelaySessionStatus) => {
        if (startupOutputSent) {
          print(JSON.stringify({ relaySessionStatus: status }));
        }
      }
    });
    const relayClient = nodeOptions.relaySessions?.client;
    print(JSON.stringify({
      identity: node.identity.publicIdentity.id,
      address: node.address,
      ...(relayClient === undefined
        ? {}
        : {
            relaySession: {
              relayIdentityId: relayClient.relayIdentityId,
              relayAddress: relayClient.relayAddress,
              status: node.relaySessionConnected ? "connected" : "connecting"
            }
          }),
      ...(node.relaySessionAddress === undefined
        ? {}
        : { relaySessionAddress: node.relaySessionAddress })
    }));
    startupOutputSent = true;
    for (const [service, target] of parseForwards(environment)) {
      node.forward(service, target);
    }
    await waitForShutdown(() => node.stop());
    return;
  }

  if (command === "connect") {
    const [stateDirectory, host, portText] = rest;
    const port = Number(portText);
    if (
      rest.length !== 3 ||
      stateDirectory === undefined ||
      host === undefined ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      throw new Error(USAGE);
    }
    const node = await startNode(getNodeOptions(stateDirectory, { ...environment, DTN_PORT: "0" }, 0));
    try {
      const peer = await node.connect({ host, port });
      print(JSON.stringify({
        id: peer.id,
        ...(peer.id === node.identity.publicIdentity.id
          ? { sibling: true, inbox: node.inbox.list().length }
          : { label: node.contacts.getById(peer.id)?.label }),
        peers: node.contacts.list().length
      }));
    } finally {
      await node.stop();
    }
    return;
  }

  if (command === "send") {
    if (rest.length < 3) {
      throw new Error(USAGE);
    }
    const [stateDirectory, contactLabel, ...messageParts] = rest;
    if (stateDirectory === undefined || contactLabel === undefined) {
      throw new Error(USAGE);
    }
    let service: string | undefined;
    if (messageParts[0] === "--service") {
      service = messageParts[1];
      messageParts.splice(0, 2);
      if (service === undefined || messageParts.length === 0) {
        throw new Error(USAGE);
      }
    }
    const recipient = (() => { const store = createContactStore(join(stateDirectory, "contacts.json")); return store.get(contactLabel) ?? store.getById(contactLabel); })();
    if (recipient === undefined) {
      throw new Error(`Recipient contact is not bookmarked: ${contactLabel}`);
    }
    const sendEnvironment = { ...environment, DTN_PORT: "0" };
    const node = await startNode(getNodeOptions(stateDirectory, sendEnvironment, 0));
    try {
      await waitForRoute(node, recipient.publicIdentity.id, getRouteWaitMs(environment));
      const outcome = await node.send(
        contactLabel,
        Buffer.from(messageParts.join(" ")),
        service === undefined ? {} : { service }
      );
      print(JSON.stringify(outcome, null, 2));
    } finally {
      await node.stop();
    }
    return;
  }

  if (command === "history" || command === "economy") {
    const [stateDirectory] = rest;
    if (stateDirectory === undefined || rest.length !== 1) {
      throw new Error(USAGE);
    }
    const identity = loadIdentity(
      join(stateDirectory, "identity.json"),
      requirePassphrase(environment)
    );
    const contacts = createContactStore(join(stateDirectory, "contacts.json"));
    const inbox = createInbox(join(stateDirectory, "inbox.json"), identity, contacts);
    const unused = (): never => {
      throw new Error("This command only reads state");
    };
    if (command === "history") {
      const ledger = createLedger({
        identity,
        filePath: join(stateDirectory, "ledger.json"),
        contacts,
        inbox,
        append: unused,
        onError: unused
      });
      print(JSON.stringify(ledger.history().map((entry) => ({
        ...entry,
        body: entry.body.toString("utf8")
      })), null, 2));
      return;
    }
    const vault = createVault({
      identity,
      filePath: join(stateDirectory, "vault.json"),
      inbox,
      contacts,
      accept: unused,
      onError: unused
    });
    print(JSON.stringify(vault.economy(), null, 2));
    return;
  }

  if (command === "inbox") {
    const [action, stateDirectory, packetId] = rest;
    if (stateDirectory === undefined) {
      throw new Error(USAGE);
    }
    const identity = loadIdentity(
      join(stateDirectory, "identity.json"),
      requirePassphrase(environment)
    );
    const contacts = createContactStore(join(stateDirectory, "contacts.json"));
    const inbox = createInbox(join(stateDirectory, "inbox.json"), identity, contacts);
    if (action === "list" && packetId === undefined && rest.length === 2) {
      print(JSON.stringify(inbox.list().flatMap((summary) => {
        const { service } = decodeServiceMessage(inbox.read(summary.packetId) ?? Buffer.alloc(0));
        if (isSystemService(service)) {
          return [];
        }
        return [service === undefined ? summary : { ...summary, service }];
      }), null, 2));
      return;
    }
    if (action === "read" && packetId !== undefined && rest.length === 3) {
      const message = inbox.read(packetId);
      if (message === undefined) {
        throw new Error(`Inbox message not found: ${packetId}`);
      }
      print(decodeServiceMessage(message).body.toString("utf8"));
      return;
    }
    throw new Error(USAGE);
  }

  throw new Error(`Unknown command: ${command}\n${USAGE}`);
}

const entryPath = process.argv[1];
if (entryPath !== undefined && import.meta.url === pathToFileURL(resolve(entryPath)).href) {
  void runCli(process.argv.slice(2)).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
