import assert from "node:assert/strict";
import test from "node:test";
import {
  createIdentity,
  createPeerAdvertisement,
  validatePeerAdvertisement
} from "../src/index.js";

test("creates and validates a signed peer advertisement", () => {
  const alice = createIdentity();
  const advertisement = createPeerAdvertisement(
    alice,
    { host: "192.168.1.20", port: 4000 },
    100,
    1000
  );

  validatePeerAdvertisement(advertisement, 500);
  assert.equal(advertisement.identity.id, alice.publicIdentity.id);
  assert.equal(advertisement.endpoint.port, 4000);
  assert.throws(
    () => validatePeerAdvertisement(advertisement, 2000),
    /expired/
  );
  assert.throws(
    () => validatePeerAdvertisement({
      ...advertisement,
      nonce: "altered"
    }, 500),
    /signature is invalid/
  );
});

test("adds a signed transport endpoint without changing the legacy TCP address", () => {
  const alice = createIdentity();
  const tcpEndpoint = { host: "192.168.1.20", port: 4000 };
  const transportEndpoint = {
    transport: "udp-tcp",
    address: {
      udp: {
        transport: "udp4",
        address: { host: "192.168.1.20", port: 4000 }
      },
      tcp: {
        transport: "tcp",
        address: { host: "192.168.1.20", port: 4000 }
      }
    }
  } as const;
  const advertisement = createPeerAdvertisement(
    alice,
    tcpEndpoint,
    100,
    1000,
    transportEndpoint
  );

  validatePeerAdvertisement(advertisement, 500);
  assert.deepEqual(advertisement.endpoint, tcpEndpoint);
  assert.deepEqual(advertisement.transportEndpoint, transportEndpoint);
  assert.throws(
    () => validatePeerAdvertisement({
      ...advertisement,
      transportEndpoint: { transport: "udp-tcp", address: null }
    }, 500),
    /transport endpoint/
  );
});

