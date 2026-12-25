# Delay-Tolerant Network

An identity-first network prototype. Peers are identified by stable IDs derived
from their Ed25519 public keys; identities also bind an X25519 encryption key to
that signing identity. Messages are encrypted for a recipient, authenticated
with AES-256-GCM, and signed by the sender.

## Current milestone

This package implements cryptographic identity creation, encrypted identity
persistence, public identity bookmarks, message sealing/opening, durable
outbound and recipient inboxes, signed LAN discovery, bounded metric-ranked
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
contacts.add("carol", carolPublicIdentity);

const alice = contacts.get("alice");
```

There are no node roles: every trusted peer is an equal routing candidate, and
any node may carry traffic for others. Which peer is used is decided purely by
measured metrics. Set a persistent endpoint with
`contacts.setEndpoint("carol", { host: "192.168.1.30", port: 4000 })`;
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

Routing ranks every eligible peer by bounded latency, reliability, load, and
carbon estimates, with no role or class distinctions, and tries the best-scoring
routes first; the recipient's own route is always among the attempts. Each routed
packet carries a fixed hop/expiry budget; failed attempts are persisted with that
routing state for bounded retries.
Forwarding nodes pass the original encrypted envelope on without decrypting it:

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
    authorizedPeerIds: trustedPeerIds,
    onRoutedPacket: (packet) => router.accept(packet)
  }
);
router.addRoute({
  id: peerIdentityId,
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

`node.send(label, plaintext)` requires the recipient to be bookmarked in the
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
transport senders and discovered routes. Signed discovery
advertisements from bookmarked peers install routes that are ranked by metrics
like any other. Discovery is opt-in: pass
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

## Pointing a node at any node

Nodes need no special roles and no pre-shared keys. Give a node the address of
any other node and it greets it: both sides prove their identities, exchange
where they can be reached, and swap lists of peers they know. Peers are then
learned transitively, ranked by the same metrics as every other route, and
messages queue and forward whenever a route becomes available.

```ts
const node = await startNode({
  stateDirectory: "./state",
  identityPassphrase,
  advertiseHost: "203.0.113.5", // lets others reach you; omit if unreachable
  peers: { bootstrap: [{ host: "198.51.100.7", port: 4000 }] }
});
await node.send(peerIdentityId, Buffer.from("hello")); // label or identity ID
```

Every message carries a self-authenticating introduction of its sender, so a
recipient can verify and accept messages from senders it has never bookmarked.
Policy is configurable through `peers`: `trust` (`"open"` default, `"known"`, or
a function of the peer's public identity), `remember` (boolean or function),
`forgetAfterMs` (drop remembered peers unheard for that long; bookmarks added
with `contacts.add` are never dropped), `gossip`, and `maxLearnedPeers`.
`node.connect(address)` greets a node at runtime. Met peers are remembered as
"learned" contacts; `contacts.keep(labelOrId, newLabel?)` (CLI: `contact keep`)
promotes one to a permanent bookmark. Messages for peers that are offline are
stored in the outbox and delivered when a route returns. From the CLI use
`DTN_BOOTSTRAP=host:port,...`, `DTN_TRUST`, `DTN_REMEMBER`,
`DTN_FORGET_AFTER_MS`, or `npm run cli -- connect <state> <host> <port>`.

Greeting and gossip run over TCP. Signed LAN discovery follows the same peer
policy: strangers are admitted (and remembered) only when `trust` and
`remember` allow it.

## One identity, many devices

Everything a node does is derived from one identity: an Ed25519 signing key and
an X25519 encryption key. Nothing ties it to a machine, so take it with you:

```sh
# on the first device: write the two private keys (mode 0600; guard this file)
DTN_PASSPHRASE=... npm run cli -- identity keys ./state ./keys.json
# on the new device: rebuild the same identity (or import a copied identity.json)
DTN_PASSPHRASE=... npm run cli -- identity import ./state ./keys.json
```

From code, `exportIdentityKeys(identity)` and `restoreIdentity(keys)` do the same.

Devices holding the same identity recognise each other during the handshake
(only the owner of the keys can complete it) and become **siblings**: they trust
each other outright and pull each other's inbox, so a message that reached one
device shows up on the rest, and a new device inherits your history. Point one
sibling at another with `connect`, `DTN_BOOTSTRAP`, or the `bootstrap` option;
setting `advertiseHost` lets the other side find you in return. Siblings are
saved in `siblings.json` and re-synced on every gossip tick (or call
`node.sync()`). Sibling sync needs TCP.

### One set of everything

An identity's durable state is a ledger of messages sealed to itself, stored in
the inbox next to everything else: bookmarked contacts, an append-only log of
what you sent, and deletions. Because they are ordinary inbox entries they sync
between siblings and replicate like any other data. `node.history()` (CLI:
`history <state>`) returns all traffic in and out; `node.delete(packetId)`
removes a message on every device and from every replica. Bookmarks sync with
last-writer-wins; learned peers and route metrics stay local. Only the node's
own keys can write the ledger. The `dtn.` service prefix is reserved for it.
Bookmark changes made through the offline `contact` CLI are not synced; use the
API on a running node.

### Long-term store-and-forward

Each gossip tick (or `node.replicate()`) a node places encrypted copies of its
identity's messages and ledger on up to `replicas` (default 3) other nodes,
picking peers by score: reliability, measured bit rate, latency, load and
carbon. Holders cannot read what they keep. Any node pointed at a holder with
only the keys gets everything back (`node.connect(address)` pulls it), until
the identity deletes it, which tells every holder to drop its copy.

Storage is an economy of **bit-moments** (byte-seconds). Each node keeps a book
per peer: holding a peer's data earns credit with them, having yours held
spends it, so `balance = (bytes they hold of ours − bytes we hold of theirs) ×
time`. A new peer may owe up to `creditLineByteSeconds` (default 8 MiB for a
day); each placement must be affordable for `minimumHoldSeconds` (3600) and
stays within `maxBytesPerPeer` (64 MiB) and `capacityBytes` (256 MiB) overall.
A peer past twice its credit line has its data evicted, oldest first. The
holder reports this on the next exchange and the owner re-places the copy
elsewhere. Your inbox and the other replicas are untouched. Tune with the
`vault` node option or turn it off with `vault: false`. `node.economy()` (CLI:
`economy <state>`) reports each peer's balance, what is held each way, bit rate
and placement score. Books are bilateral and need no global authority.

### Dedicated storage nodes

There is no special node type. A node run on an efficient machine with
big limits and a low-carbon profile simply earns bit-moments from everyone it
stores for (placement already favours peers with low `carbonGramsPerMb`, high
bit rate and reliability, so such nodes get chosen). It can sell what it
harvests: `node.issueCredit({ to, at, byteSeconds })` signs a note moving some
of its credit at node `at` to a client, and the client calls
`node.redeemCredit(note)` to have `at` apply it (once; expired, forged or
overspent notes are refused). The client can then place data at `at` without
earning it, while the heavy storage runs where it is cheapest in carbon. How
the client pays the dedicated node is outside the protocol.

## Services

A message may name the application it is for. The service name travels inside
the encrypted payload, so relays never see it.

```ts
await node.send(contactId, Buffer.from("hello"), { service: "chat" });
node.onMessage((message) => {/* message.service, message.plaintext */}, { service: "chat" });
node.forward("mail", { port: 2525 }); // each "mail" message is written to 127.0.0.1:2525
```

From the CLI: `send <state> <contact> --service chat "hello"` and
`DTN_FORWARD=mail=2525,chat=127.0.0.1:3000 npm run cli -- run <state>`.
`inbox list` shows each message's service. Messages without a service are
ordinary messages. The `onMessage`/`forward` option `replay: true` also
delivers what is already in the inbox.

## Persistent internet sessions

For recipients behind NAT or firewalls, run a node with a persistent
session listener enabled. That node must bookmark every client identity it will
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
identity, then bookmarks the public node and sets its ordinary TCP route.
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
npm run cli -- contact add ./node-state relay ./peer-public.json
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
The sender also needs a contact for that node with an ordinary TCP route; the
recipient needs no public endpoint. Any node can host sessions; no special
role is configured.

For the CLI, first bookmark the relay identity and set its ordinary TCP route,
then save the session address once:

```sh
npm run cli -- contact add ./bob-state relay ./relay-public.json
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

The node and state-mutating CLI commands acquire `.dtn-node.lock` so concurrent
writers fail rather than corrupting state. If startup reports a stale or
unreadable lock, first confirm that no process is using the directory, then
remove that lock file manually; stale locks are never removed automatically.
