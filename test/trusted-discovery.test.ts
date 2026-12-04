import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createContactStore,
  createIdentity,
  createMessageQueue,
  createPeerAdvertisement,
  createRouter,
  createTrustedRouteManager
} from "../src/index.js";

test("installs only bookmarked advertisements and restores/expunges routes", () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-trusted-peers-"));
  try {
    let time = 100;
    const alice = createIdentity();
    const bob = createIdentity();
    const mallory = createIdentity();
    const carol = createIdentity();
    const contacts = createContactStore(join(directory, "contacts.json"));
    contacts.add("Alice", alice.publicIdentity, { relay: true });
    contacts.add("Carol", carol.publicIdentity);
    const router = createRouter(
      bob,
      createMessageQueue(join(directory, "queue.json")),
      async () => {},
      () => {},
      { now: () => time }
    );
    const priorRoute = {
      id: alice.publicIdentity.id,
      kind: "direct" as const,
      endpoint: { host: "192.168.1.9", port: 4000 }
    };
    router.addRoute(priorRoute);
    const manager = createTrustedRouteManager(contacts, router, {
      now: () => time,
      pruneIntervalMs: 0
    });

    const udpTcpEndpoint = {
      transport: "udp-tcp",
      address: {
        udp: {
          transport: "udp4",
          address: { host: "192.168.1.20", port: 4500 }
        },
        tcp: {
          transport: "tcp",
          address: { host: "192.168.1.20", port: 4500 }
        }
      }
    } as const;
    const trustedAdvertisement = createPeerAdvertisement(
      alice,
      { host: "192.168.1.20", port: 4500 },
      time,
      1000,
      udpTcpEndpoint
    );
    const untrustedAdvertisement = createPeerAdvertisement(
      mallory,
      { host: "192.168.1.30", port: 4600 },
      time,
      1000
    );
    const directAdvertisement = createPeerAdvertisement(
      carol,
      { host: "192.168.1.25", port: 4550 },
      time,
      1000
    );

    assert.equal(manager.accept(trustedAdvertisement), true);
    assert.equal(router.listRoutes().find((route) => route.id === alice.publicIdentity.id)?.kind, "relay");
    assert.deepEqual(
      router.listRoutes().find((route) => route.id === alice.publicIdentity.id)?.endpoint,
      udpTcpEndpoint
    );
    assert.equal(manager.accept(directAdvertisement), true);
    assert.equal(router.listRoutes().find((route) => route.id === carol.publicIdentity.id)?.kind, "direct");
    assert.equal(manager.accept(untrustedAdvertisement), false);
    assert.equal(router.listRoutes().some((route) => route.id === mallory.publicIdentity.id), false);

    assert.equal(contacts.setRelay("Alice", false), true);
    manager.prune();
    assert.equal(router.listRoutes().find((route) => route.id === alice.publicIdentity.id)?.kind, "direct");
    assert.equal(contacts.setRelay("Alice", true), true);
    manager.prune();
    assert.equal(router.listRoutes().find((route) => route.id === alice.publicIdentity.id)?.kind, "relay");

    time = 1200;
    manager.prune();
    assert.deepEqual(
      router.listRoutes().find((route) => route.id === alice.publicIdentity.id),
      { ...priorRoute, metrics: { latencyMs: 1000, successRate: 0.8, load: 0.5, carbonGramsPerMb: 100 } }
    );

    time = 1300;
    assert.equal(manager.accept(createPeerAdvertisement(
      alice,
      { host: "192.168.1.21", port: 4501 },
      time,
      1000
    )), true);
    contacts.remove("Alice");
    manager.prune();
    assert.deepEqual(router.listRoutes().find((route) => route.id === alice.publicIdentity.id)?.endpoint, priorRoute.endpoint);
    manager.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
