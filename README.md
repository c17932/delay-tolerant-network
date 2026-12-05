# Delay-Tolerant Network

An identity-first network prototype. Peers are identified by stable IDs derived
from their Ed25519 public keys; identities also bind an X25519 encryption key to
that signing identity. Messages are encrypted for a recipient, authenticated
with AES-256-GCM, and signed by the sender.

## Current milestone

This package implements cryptographic identity creation, encrypted identity
persistence, public identity bookmarks, message sealing/opening, durable
outbound and recipient inboxes, signed LAN discovery, bounded relay-first
routing, authenticated TCP transport, and a managed node lifecycle API. The
message crypto and queues are transport-independent so other adapters can be
added without changing the identity scheme.

The local transport binds only to loopback by default. To accept connections
from other devices on a trusted LAN, pass an explicit interface address such
as `0.0.0.0` to `listenLocal`; use a firewall. TCP itself is not encrypted, but
message envelopes are encrypted end-to-end and transport requests are
authenticated with identity signatures.

Requires Node.js with Ed25519 and X25519 support.

```sh
npm install
npm test
npm run build
```

Identity private keys can be persisted with a passphrase:

```ts
import { createIdentity, loadIdentity, saveIdentity } from "./src/index.js";

const identity = createIdentity();
saveIdentity(identity, "./identity.json", "a-long-unique-passphrase");

const restored = loadIdentity("./identity.json", "a-long-unique-passphrase");
```

Public identities can be bookmarked locally without registering or enrolling
the device:

```ts
import { createContactStore } from "./src/index.js";

const contacts = createContactStore("./contacts.json");
contacts.add("alice", alicePublicIdentity);
contacts.add("trusted relay", relayPublicIdentity, { relay: true });

const alice = contacts.get("alice");
```

Relay permission is local policy: a peer is installed as a relay route only
when its bookmark has `{ relay: true }`. Existing bookmarks default to direct
routes. Change a saved role with `contacts.setRelay("trusted relay", true)`;
trusted discovery applies role changes to active routes and restores previous
routes when advertisements expire. Set a persistent endpoint with
`contacts.setEndpoint("trusted relay", { host: "192.168.1.30", port: 4000 })`;
the node installs saved endpoints at startup, so static routing also works
without multicast discovery.
Nodes persist smoothed latency and success-rate estimates with each contact
after route attempts. Estimates remain bounded and are loaded at restart;
`contact list` displays the saved route metrics.
TCP endpoints are represented as `{ transport: "tcp", address: { host, port } }`.
The older `{ host, port }` form remains accepted. Custom adapters can use
transport-tagged JSON addresses such as
`{ transport: "mesh-radio", address: { node: "node-17", channel: 4 } }`.

Encrypted message envelopes can be retained across restarts and retried later:

```ts
import { createMessageQueue } from "./src/index.js";

const queue = createMessageQueue("./outbox.json");
const queued = queue.enqueue(envelope);

await queue.retryDue(async (message) => {
  await sendLocalMessage(
    { host: "127.0.0.1", port: 4000 },
    message.envelope,
    myIdentity,
    message.recipientId
  );
});
```

Peers on a trusted LAN can publish signed discovery advertisements:

```ts
import { listenForPeers } from "./src/index.js";

const discovery = await listenForPeers(
  myIdentity,
  async (peer) => console.log(peer.identity.id, peer.endpoint),
  (error) => console.error(error)
);

discovery.publish({ host: "192.168.1.20", port: 4000 });
```

To populate a router automatically, accept advertisements only for bookmarked
identities and expire routes when an advertisement or bookmark becomes stale:

```ts
import { listenForTrustedPeers } from "./src/index.js";

const discovery = await listenForTrustedPeers(
  myIdentity,
  contacts,
  router,
  (error) => console.error(error)
);
discovery.publish({ host: "192.168.1.20", port: 4000 });
```

Routing tries configured relays first, ranks peers within each route class using
bounded latency, reliability, load, and carbon estimates, and then tries a
direct recipient route. Each routed packet carries a fixed hop/expiry budget;
failed attempts are persisted with that routing state for bounded retries.
Relays forward the original encrypted envelope without decrypting it:

```ts
import {
  createInbox,
  createRouter,
  listenLocal,
  sendLocalRoutedPacket
} from "./src/index.js";

const inbox = createInbox("./inbox.json", myIdentity, contacts);
const router = createRouter(
  myIdentity,
  queue,
  (route, packet) => sendLocalRoutedPacket(route.endpoint, packet, myIdentity, route.id),
  (envelope, packetId) => inbox.accept(packetId, envelope)
);

const server = await listenLocal(
  () => {},
  console.error,
  {
    identity: myIdentity,
    authorizedPeerIds: trustedRelayIds,
    onRoutedPacket: (packet) => router.accept(packet)
  }
);
router.addRoute({
  id: relayIdentityId,
  kind: "relay",
  endpoint: { host: "192.168.1.30", port: 4000 }
});
```

Create the recipient inbox using the local identity and contact store. The
sender must be bookmarked, and the inbox verifies and decrypts the envelope
before atomically persisting its encrypted form. Since the router issues the
signed end-to-end receipt only after this callback resolves, use this inbox (or
an equivalent validating durable store) rather than an in-memory delivery
callback when receipts must represent durable recipient acceptance. Import
`createInbox` from `./src/index.js` alongside the imports shown above.

Routes must be explicitly supplied from trusted discovery/contact data; the
prototype authenticates direct and routed TCP requests and acknowledgements
with Ed25519 identity signatures and requires an explicit peer allow-list or
authorization callback. It limits each
authorized peer to 60 packets/minute and 4 concurrent routed packets by
default. Each TCP hop acknowledges only after its router has durably saved the
packet. Signed recipient receipts are returned end-to-end when the route is
available; queued packets are retried until that receipt arrives. Applications
can call `retryQueued()` directly or use `router.startRetryWorker()` and stop
the returned worker with `.stop()`. Retries are bounded to 12 attempts by
default. Each queue
is capped at 10,000 entries and 256 MiB by default, with configurable limits.
The delivery callback receives the stable packet ID so applications can make
their inbox writes idempotent across a crash between delivery and receipt save.
Both direct and routed TCP sends now require the sender identity and the
expected peer ID; listeners require their own identity plus an allow-list or
authorization callback. For bookmark-driven access control, use
`isPeerAuthorized: (id) => contacts.getById(id) !== undefined`.

## Running a node

`startNode` loads an encrypted identity from `identity.json` in the state
directory, opens the contact store, inbox, and outbox, then starts its
authenticated listener(s) and retry worker. Create the identity file once before
starting the node:

```ts
import { mkdirSync } from "node:fs";
import { createIdentity, saveIdentity, startNode } from "./src/index.js";

const stateDirectory = "./node-state";
const passphrase = process.env.DTN_PASSPHRASE!;
mkdirSync(stateDirectory, { recursive: true });
saveIdentity(
  createIdentity(),
  `${stateDirectory}/identity.json`,
  passphrase
);

const node = await startNode({
  stateDirectory,
  identityPassphrase: passphrase,
  listen: { host: "0.0.0.0", port: 4000 }
});
console.log(node.identity.publicIdentity.id, node.address);

const result = await node.send("alice", Buffer.from("hello"));
console.log(result.status);

// Add static routes with node.router.addRoute(); stop the node during shutdown.
```

`startNode` uses the authenticated `tcpTransport` by default. Applications can
provide a `DtnTransport` through `NodeOptions.transport` to replace the node's
listener and routed-packet sender without changing `node.send`, inbox
notifications, or store-and-forward behavior. Each adapter owns its tagged,
JSON-serializable endpoint format.
The built-in `udpTransport` uses authenticated, signed datagrams with bounded
retries and duplicate suppression. Its endpoint is tagged `udp4` or `udp6`;
the UDP adapter rejects datagrams above 60 KiB rather than fragmenting them.
`udpTcpFallbackTransport` listens on both UDP and TCP and advertises a composite
`udp-tcp` endpoint. It tries UDP first, then retries over authenticated TCP if
UDP fails or the datagram exceeds the UDP limit. Both peers must use this
adapter for that fallback; the peer's single composite endpoint contains both
listener addresses.
Signed multicast advertisements retain the legacy TCP address and include the
composite endpoint when available. New peers prefer the composite endpoint;
older peers continue to use the TCP address.

`node.send(recipient, plaintext)` takes a contact label or identity ID and requires the recipient to be bookmarked in the
local `contacts.json`; it encrypts for that identity and returns the router's
`RouteOutcome` (`delivered`, `forwarded`, or `queued`). When routes are
unavailable, the encrypted envelope and bounded routing state remain in the
outbox for retry.

Subscribe to messages accepted by the node with `node.onMessage`. Callbacks run
after the encrypted message has been validated and persisted in the inbox.
Pass `{ replay: true }` to also receive messages already stored when the
subscription is created; otherwise use `node.inbox.list()` and
`node.inbox.read(packetId)` to inspect earlier messages. The returned function
unsubscribes the listener:

```ts
const unsubscribe = node.onMessage((message) => {
  console.log(message.senderId, message.packetId, message.plaintext);
});
```

This is a message-oriented API, not a TCP byte stream. The default adapter uses
authenticated TCP, while UDP and UDP/TCP fallback adapters are also available.
The application sends complete messages, which can be delivered immediately or
retained and forwarded when a peer becomes reachable.

Contact bookmarks are loaded from `contacts.json` and authorize direct
transport senders and discovered routes. Mark a trusted peer as a relay with
`node.contacts.setRelay(label, true)`; its signed discovery advertisements then
install relay-first routes. Discovery is opt-in: pass
`discovery: { interfaceAddress: "192.168.1.20" }` and an externally reachable
`advertiseHost` to publish signed advertisements. `node.stop()` stops retries,
closes discovery if enabled, and closes the listener; it is safe to call more
than once. The node exposes `contacts`, `inbox`, `queue`, and `router` for
application use. State files are `identity.json`, `contacts.json`, `outbox.json`,
and `inbox.json` inside `stateDirectory`.
State snapshots are written to unique same-directory temporary files, flushed
to disk, then atomically renamed into place; the containing directory is also
flushed so the replacement survives a crash or power loss on filesystems that
honor these sync operations.

## Quick example: delayed delivery

`npm run example` runs `examples/delayed-delivery.ts`: Alice sends to Bob while
Bob is offline, the encrypted message waits in Alice's durable outbox, and it is
delivered once Bob starts and a route to him is known. The retry worker retries
failed messages with exponential backoff (30s base), and nodes also retry queued
messages immediately whenever a route is added or its endpoint changes
(including at startup), so a recipient coming online is served without waiting.

## Groups and directory records

`node.groups` (`groups.json`) holds named groups of contact labels and of other
groups; `groups.resolve(name)` expands nesting to unique contacts and cycles are
rejected. `node.sendToGroup(name, bytes)` sends to each member independently
(each is encrypted per recipient and queued for retry if unreachable) and
returns a per-contact outcome or error.

`createIdentityRecord(identity, { name, endpoints })` produces a signed,
expiring, self-certifying record. `node.directory` (`directory.json`) stores
records received from anyone (`put`/`merge`), keeps the newest valid record per
identity, and supports `lookup(id)` and `search(query)`. Records only help
*find* an identity and its endpoints; to message someone you still bookmark
them. 
### Directory gossip

Opt in with `startNode({ ..., directoryGossip: { name: "alice", intervalMs: 60000, fanout: 3 } })`.
The node publishes its own signed record (name and listening endpoint,
refreshed automatically) and periodically syncs digests with a few random
bookmarked contacts, exchanging only the records each side lacks. Gossip is
carried as ordinary encrypted DTN messages, so it is store-and-forward: an
offline peer catches up when it reconnects, and records spread transitively
(Carol can learn Alice through Bob without bookmarking her). Protocol messages
are consumed by the node and never reach `onMessage` or the inbox. Every record
is signature-checked on receipt, so relaying peers need not be trusted.

- `await node.searchDirectory("ali", { timeoutMs })` asks contacts' directories
  and returns local matches; late replies are merged for later searches.
- `node.bookmarkFromDirectory(id, label, { useEndpoint })` bookmarks a found
  identity. Gossiped endpoints are untrusted, so the published endpoint is saved
  and routed only with `useEndpoint: true`.

Limits: gossip only flows between mutually bookmarked contacts (a "directory
node" is just a node you bookmark), so there is no stranger-facing public
query path yet; names are self-asserted, so trust the identity ID rather than
the name; search asks direct contacts only (one hop), relying on gossip to have
spread records further.

## Persistent internet relay

For recipients behind NAT or firewalls, run a public node with a persistent
relay-session listener. The relay must bookmark every client identity it will
authorize. Clients create an authenticated outbound TCP session to that
listener, so they do not need inbound ports open. The relay keeps its ordinary
TCP route listener as well; clients send routed messages to that endpoint, and
the relay forwards them over an active session or keeps them in its durable
outbox until the recipient reconnects.

```ts
const relay = await startNode({
  stateDirectory: "./relay-state",
  identityPassphrase: process.env.DTN_PASSPHRASE!,
  listen: { host: "0.0.0.0", port: 4000 },
  relaySessions: { server: { host: "0.0.0.0", port: 4500 } }
});
console.log(relay.identity.publicIdentity.id, relay.address, relay.relaySessionAddress);
```

Configure a client with the relay's session address and pinned identity:

```ts
const node = await startNode({
  stateDirectory: "./bob-state",
  identityPassphrase: process.env.DTN_PASSPHRASE!,
  relaySessions: {
    client: {
      relayAddress: { host: "relay.example.net", port: 4500 },
      relayIdentityId: "the-relay-public-identity-id"
    }
  }
});
```

The relay must bookmark Bob and the sender. The sender bookmarks Bob's
identity, then bookmarks the relay as a relay and sets its ordinary TCP route.
Messages addressed to Bob can then be delivered through that relay when Bob's
outbound session is active, or retained there until Bob reconnects. This is a
configured relay service, not a global identity directory; clients still need
trusted contact identities and a known relay address.

## CLI

The CLI uses `DTN_PASSPHRASE` from the environment; provide it through your
usual secret-management mechanism rather than a command-line argument.

```sh
npm run cli -- init ./node-state
npm run cli -- identity export ./node-state ./peer-public.json
npm run cli -- contact add ./node-state relay ./peer-public.json --relay
npm run cli -- contact route ./node-state relay 192.168.1.30 4000
npm run cli -- contact endpoint ./node-state relay ./relay-endpoint.json
npm run cli -- contact list ./node-state
npm run cli -- outbox prune ./node-state
DTN_HOST=0.0.0.0 DTN_PORT=4000 DTN_ADVERTISE_HOST=192.168.1.20 \
  npm run cli -- run ./node-state
```

Use the UDP adapter with static transport-tagged contact endpoints:

```sh
DTN_TRANSPORT=udp DTN_HOST=0.0.0.0 DTN_PORT=4000 \
  npm run cli -- run ./node-state
npm run cli -- contact endpoint ./node-state relay ./relay-udp-endpoint.json
```

Configure a public relay with `DTN_RELAY_SESSION_PORT` in addition to its
ordinary `DTN_PORT`. A client connects with `DTN_RELAY_HOST`, `DTN_RELAY_PORT`
(the session port), and `DTN_RELAY_ID` (the pinned identity ID):

```sh
DTN_HOST=0.0.0.0 DTN_PORT=4000 DTN_RELAY_SESSION_PORT=4500 \
  npm run cli -- run ./relay-state
DTN_RELAY_HOST=relay.example.net DTN_RELAY_PORT=4500 \
DTN_RELAY_ID=<relay-identity-id> npm run cli -- run ./bob-state
```

Bookmark each client identity on the relay so its session can be authorized.
The sender also needs a relay contact with an ordinary TCP route, marked
`--relay`; the recipient needs no public endpoint.

For the CLI, first bookmark the relay identity and set its ordinary TCP route,
then save the session address once:

```sh
npm run cli -- contact add ./bob-state relay ./relay-public.json --relay
npm run cli -- contact route ./bob-state relay relay.example.net 4000
npm run cli -- relay add ./bob-state relay relay.example.net 4500
npm run cli -- run ./bob-state
```

`relay add` pins the bookmarked relay identity and persists the outbound
session address in the state directory. The running CLI emits JSON status lines
as it connects, reconnects, and becomes connected. `status` reports whether a
relay is configured; live connection state is reported by the running process.

For automatic UDP-first delivery with TCP fallback, run both peers with the
combined adapter:

```sh
DTN_TRANSPORT=udp-tcp DTN_HOST=0.0.0.0 DTN_PORT=4000 \
  npm run cli -- run ./node-state
```

Add the peer's complete `udp-tcp` endpoint from its startup output with
`contact endpoint`. The combined adapter falls back over TCP for datagrams
above 60 KiB or when UDP delivery fails. The combined adapter can use LAN
discovery; UDP-only mode cannot, because discovery requires a TCP endpoint.

The composite endpoint has this shape:

```json
{
  "transport": "udp-tcp",
  "address": {
    "udp": { "transport": "udp4", "address": { "host": "192.168.1.30", "port": 4000 } },
    "tcp": { "transport": "tcp", "address": { "host": "192.168.1.30", "port": 4000 } }
  }
}
```

Use a separate state directory for each peer. The recipient runs `run` with
discovery enabled; the sender's directory must bookmark that recipient:

```sh
DTN_HOST=0.0.0.0 DTN_PORT=4000 DTN_ADVERTISE_HOST=192.168.1.20 \
  npm run cli -- run ./bob-node
DTN_HOST=0.0.0.0 DTN_ADVERTISE_HOST=192.168.1.21 \
  npm run cli -- send ./alice-node bob "hello"
```

When discovery is enabled, `send` waits up to 10 seconds for a trusted route by
default (`DTN_ROUTE_WAIT_MS` changes the limit); if none appears, it reports a
queued result and preserves the encrypted message for retry. Static endpoints
configured with `contact route` load automatically when the node starts.
Use `contact endpoint` with a JSON file for a transport-tagged endpoint; the
legacy `contact route` command is shorthand for a TCP host and port.
Inspect or read persisted messages with `npm run cli -- inbox list ./bob-node` and
`npm run cli -- inbox read ./bob-node <packet-id>`. `run` stays active until
interrupted and closes the node cleanly on `SIGINT` or `SIGTERM`. Do not run
multiple processes against the same state directory at once.
Use `npm run cli -- status ./node-state` to inspect bookmarked routes, saved
metrics, and inbox/outbox counts; `npm run cli -- outbox list ./node-state`
shows retry timing and errors without printing encrypted envelopes.
Run `npm run cli -- outbox prune ./node-state` to remove successfully sent or
delivered messages and expired routed packets. Retryable failures and unexpired
queued messages are preserved.

Groups and the directory from the CLI:

```sh
npm run cli -- group create ./alice friends
npm run cli -- group add ./alice friends contact bob
npm run cli -- group add ./alice everyone group friends
npm run cli -- send-group ./alice everyone "hello all"
DTN_ENDPOINT_FILE=./endpoints.json npm run cli -- directory export ./bob ./bob-record.json bobby
npm run cli -- directory import ./alice ./bob-record.json
npm run cli -- directory search ./alice bob
npm run cli -- directory bookmark ./alice <identity-id> bob
DTN_DIRECTORY_GOSSIP=1 DTN_NAME=alice npm run cli -- run ./alice
```

`DTN_DIRECTORY_GOSSIP=1` enables directory gossip for `run`; `directory
export` signs a record that can be shared out of band.

The node and state-mutating CLI commands acquire `.dtn-node.lock` so concurrent
writers fail rather than corrupting state. If startup reports a stale or
unreadable lock, first confirm that no process is using the directory, then
remove that lock file manually; stale locks are never removed automatically.

## Delivery semantics

- **At-least-once, de-duplicated.** A message is retried until the recipient's
  signed receipt arrives. The recipient de-duplicates by packet ID (and
  directly delivered envelopes by a hash of the envelope signature), so the
  application sees each message once per inbox; there is no ordering guarantee.
- **Lifetime.** Messages expire after 3 days by default (`maxMessageAgeMs`,
  hard maximum 30 days). Retries back off from 30s up to 1 hour, up to 100
  attempts, and a new or changed route triggers an immediate retry.
- **Failure is reported.** `startNode({ onDelivery })` fires with `delivered` or
  `failed` (expired / attempts exhausted); `node.deliveryStatus(queueId)` reads
  the outbox entry for a queued send.
- **Limits.** `send` rejects plaintext over `maxMessageBytes` (default 512 KiB,
  max 700 KiB); the outbox and inbox default to 10,000 entries / 256 MiB and
  refuse new entries when full.

## Security notes

- Every transport request is signed by an authorised (bookmarked) peer and
  rate-limited per peer. Frames are not encrypted on the wire, but message
  contents are end-to-end encrypted and signed; replayed frames are
  de-duplicated rather than re-delivered.
- Directory records are self-signed. They are rejected if issued in the future
  or carry oversized endpoints; a full store evicts the record closest to
  expiry; gossip is rate-limited per sender. Names are unverified: trust the
  identity ID.
- Gossiped endpoints are untrusted: `bookmarkFromDirectory` only dials one with
  `useEndpoint: true`.
- Known limits: a transport-level replay still consumes the replaying peer's
  rate budget; there is no key rotation/revocation (a lost key cannot sign its
  own revocation, so re-bookmark the new identity out of band); multi-hop search
  and stranger-facing directory queries are not implemented (trust is
  bookmark-based).
- Not verified here: behaviour across real networks or NAT; only loopback was tested.
