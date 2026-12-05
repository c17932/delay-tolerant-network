import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { createInterface, type Interface as ReadlineInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runCli } from "../src/cli.js";
import {
  createContactStore,
  createIdentity,
  isUdpTcpEndpoint,
  saveIdentity,
  type TransportEndpoint
} from "../src/index.js";

test("initializes identities, exports public keys, bookmarks relays, and sends", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-cli-"));
  const aliceDirectory = join(directory, "alice");
  const bobDirectory = join(directory, "bob");
  const publicIdentityPath = join(directory, "bob-public.json");
  const passphrase = "cli test passphrase";
  const environment = { DTN_PASSPHRASE: passphrase };
  const output: string[] = [];
  const print = (text: string): void => {
    output.push(text);
  };

  try {
    await runCli(["init", aliceDirectory], environment, print);
    await runCli(["init", bobDirectory], environment, print);
    await assert.rejects(
      () => runCli(["init", aliceDirectory], environment, print),
      /Identity already exists/
    );
    await assert.rejects(
      () => runCli(
        ["run", aliceDirectory],
        { ...environment, DTN_RELAY_HOST: "relay.example.net" },
        print
      ),
      /Set DTN_RELAY_HOST, DTN_RELAY_PORT, and DTN_RELAY_ID together/
    );
    await runCli(
      ["identity", "export", bobDirectory, publicIdentityPath],
      environment,
      print
    );
    const publicIdentity = JSON.parse(readFileSync(publicIdentityPath, "utf8")) as
      Record<string, unknown> & { readonly id: string };
    assert.equal("signingPrivateKey" in publicIdentity, false);
    assert.equal("encryptionPrivateKey" in publicIdentity, false);

    await runCli(
      ["contact", "add", aliceDirectory, "bob relay", publicIdentityPath, "--relay"],
      environment,
      print
    );
    await runCli(
      ["contact", "route", aliceDirectory, "bob relay", "127.0.0.1", "4001"],
      environment,
      print
    );
    await runCli(
      ["relay", "add", aliceDirectory, "bob relay", "relay.example.net", "4501"],
      environment,
      print
    );
    assert.deepEqual(
      JSON.parse(readFileSync(join(aliceDirectory, "relay-session.json"), "utf8")),
      {
        version: 1,
        host: "relay.example.net",
        port: 4501,
        relayIdentityId: publicIdentity.id
      }
    );
    await runCli(["contact", "list", aliceDirectory], environment, print);
    assert.match(output.at(-1) ?? "", /"relay": true/);
    assert.match(output.at(-1) ?? "", /"port": 4001/);

    await runCli(
      ["send", aliceDirectory, "bob relay", "queued from cli"],
      environment,
      print
    );
    assert.match(output.at(-1) ?? "", /"status": "queued"/);
    await runCli(["outbox", "list", aliceDirectory], environment, print);
    const outbox = JSON.parse(output.at(-1) ?? "[]") as readonly Record<string, unknown>[];
    assert.equal(outbox[0]?.status, "failed");
    assert.equal("envelope" in (outbox[0] ?? {}), false);
    await runCli(["outbox", "prune", aliceDirectory], environment, print);
    assert.deepEqual(JSON.parse(output.at(-1) ?? "{}"), { removed: 0 });
    await runCli(["outbox", "list", aliceDirectory], environment, print);
    assert.equal(
      (JSON.parse(output.at(-1) ?? "[]") as readonly Record<string, unknown>[])[0]?.status,
      "failed"
    );
    await runCli(["status", aliceDirectory], environment, print);
    const status = JSON.parse(output.at(-1) ?? "{}") as {
      readonly outbox?: { readonly failed?: number };
      readonly contacts?: readonly { readonly metrics?: unknown }[];
      readonly relaySession?: { readonly status?: string };
    };
    assert.equal(status.outbox?.failed, 1);
    assert.ok(status.contacts?.[0]?.metrics !== undefined);
    assert.equal(status.relaySession?.status, "configured");
    await runCli(["inbox", "list", aliceDirectory], environment, print);
    assert.equal(output.at(-1), "[]");

    const endpointFile = join(directory, "mesh-endpoint.json");
    writeFileSync(endpointFile, JSON.stringify({
      transport: "mesh-radio",
      address: { node: "node-17", channel: 4 }
    }));
    await runCli(
      ["contact", "endpoint", aliceDirectory, "bob relay", endpointFile],
      environment,
      print
    );
    assert.match(output.at(-1) ?? "", /"transport":"mesh-radio"/);
    await runCli(["contact", "list", aliceDirectory], environment, print);
    assert.match(output.at(-1) ?? "", /"node": "node-17"/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("sends and reads a message across two CLI processes", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-cli-e2e-"));
  const aliceDirectory = join(directory, "alice");
  const bobDirectory = join(directory, "bob");
  const passphrase = "cli integration passphrase";
  const aliceIdentity = createIdentity();
  const bobIdentity = createIdentity();
  mkdirSync(aliceDirectory, { recursive: true, mode: 0o700 });
  mkdirSync(bobDirectory, { recursive: true, mode: 0o700 });
  saveIdentity(aliceIdentity, join(aliceDirectory, "identity.json"), passphrase);
  saveIdentity(bobIdentity, join(bobDirectory, "identity.json"), passphrase);
  createContactStore(join(bobDirectory, "contacts.json")).add(
    "alice",
    aliceIdentity.publicIdentity
  );
  const environment: NodeJS.ProcessEnv = {
    ...process.env,
    DTN_PASSPHRASE: passphrase,
    DTN_HOST: "127.0.0.1",
    DTN_PORT: "0",
    DTN_TRANSPORT: "udp-tcp"
  };
  delete environment.DTN_ADVERTISE_HOST;
  delete environment.DTN_INTERFACE_ADDRESS;
  const child = spawn(
    process.execPath,
    ["--import", "tsx", fileURLToPath(new URL("../src/cli.ts", import.meta.url)), "run", bobDirectory],
    { cwd: process.cwd(), env: environment, stdio: ["ignore", "pipe", "pipe"] }
  );
  let childErrorOutput = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    childErrorOutput += chunk;
  });
  let readyOutput: ReadlineInterface | undefined;

  try {
    const readyLine = await new Promise<string>((resolvePromise, rejectPromise) => {
      readyOutput = createInterface({ input: child.stdout });
      const timer = setTimeout(() => rejectPromise(new Error("CLI node did not start")), 5000);
      readyOutput.once("line", (line) => {
        clearTimeout(timer);
        resolvePromise(line);
      });
      child.once("error", (error) => {
        clearTimeout(timer);
        rejectPromise(error);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        rejectPromise(new Error(`CLI node exited early (${code}): ${childErrorOutput}`));
      });
    });
    const ready = JSON.parse(readyLine) as {
      readonly address: TransportEndpoint;
    };
    assert.ok(isUdpTcpEndpoint(ready.address));
    assert.equal(ready.address.address.udp.address.host, "127.0.0.1");
    assert.ok(ready.address.address.udp.address.port > 0);
    assert.equal(ready.address.address.tcp.address.host, "127.0.0.1");
    assert.ok(ready.address.address.tcp.address.port > 0);
    await assert.rejects(
      () => runCli(
        ["contact", "add", bobDirectory, "unused", "unused-public-identity.json"],
        environment,
        () => {}
      ),
      /State directory is already in use/
    );

    const aliceContacts = createContactStore(join(aliceDirectory, "contacts.json"));
    aliceContacts.add("bob", bobIdentity.publicIdentity, {
      endpoint: ready.address
    });
    const sendOutput: string[] = [];
    await runCli(
      ["send", aliceDirectory, "bob", "message from another CLI process"],
      environment,
      (text) => {
        sendOutput.push(text);
      }
    );
    const outcome = JSON.parse(sendOutput[0] ?? "{}") as {
      readonly status?: string;
      readonly packetId?: string;
    };
    assert.equal(outcome.status, "delivered");
    assert.ok(outcome.packetId);

    const inboxOutput: string[] = [];
    await runCli(["inbox", "list", bobDirectory], environment, (text) => {
      inboxOutput.push(text);
    });
    const inbox = JSON.parse(inboxOutput[0] ?? "[]") as readonly {
      readonly packetId: string;
    }[];
    assert.deepEqual(inbox.map((entry) => entry.packetId), [outcome.packetId]);

    const messageOutput: string[] = [];
    await runCli(
      ["inbox", "read", bobDirectory, outcome.packetId],
      environment,
      (text) => {
        messageOutput.push(text);
      }
    );
    assert.deepEqual(messageOutput, ["message from another CLI process"]);
  } finally {
    readyOutput?.close();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
      await new Promise<void>((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          rejectPromise(new Error(`CLI node did not stop cleanly: ${childErrorOutput}`));
        }, 5000);
        child.once("exit", () => {
          clearTimeout(timer);
          resolvePromise();
        });
      });
    }
    rmSync(directory, { recursive: true, force: true });
  }
});

test("manages groups and directory records offline", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dtn-cli-dir-"));
  const aliceDirectory = join(directory, "alice");
  const bobDirectory = join(directory, "bob");
  const recordPath = join(directory, "bob-record.json");
  const endpointPath = join(directory, "endpoints.json");
  const environment = { DTN_PASSPHRASE: "cli directory passphrase" };
  const output: string[] = [];
  const print = (text: string): void => {
    output.push(text);
  };

  try {
    await runCli(["init", aliceDirectory], environment, print);
    await runCli(["init", bobDirectory], environment, print);
    const bobId = output[1]!;
    writeFileSync(
      endpointPath,
      JSON.stringify([{ transport: "tcp", address: { host: "10.0.0.7", port: 4000 } }])
    );
    await runCli(
      ["directory", "export", bobDirectory, recordPath, "bobby"],
      { ...environment, DTN_ENDPOINT_FILE: endpointPath },
      print
    );
    await runCli(["directory", "import", aliceDirectory, recordPath], environment, print);
    output.length = 0;
    await runCli(["directory", "search", aliceDirectory, "bobb"], environment, print);
    assert.equal((JSON.parse(output[0]!) as unknown[]).length, 1);

    await runCli(["directory", "bookmark", aliceDirectory, bobId, "bob"], environment, print);
    const bob = createContactStore(join(aliceDirectory, "contacts.json")).get("bob");
    assert.equal(bob?.publicIdentity.id, bobId);
    assert.ok(bob?.endpoint !== undefined);

    await runCli(["group", "create", aliceDirectory, "friends"], environment, print);
    await runCli(["group", "create", aliceDirectory, "all"], environment, print);
    await assert.rejects(
      () => runCli(["group", "add", aliceDirectory, "friends", "contact", "ghost"], environment, print),
      /not bookmarked/
    );
    await runCli(["group", "add", aliceDirectory, "friends", "contact", "bob"], environment, print);
    await runCli(["group", "add", aliceDirectory, "all", "group", "friends"], environment, print);
    await assert.rejects(
      () => runCli(["group", "add", aliceDirectory, "friends", "group", "all"], environment, print),
      /cycle/
    );
    output.length = 0;
    await runCli(["group", "show", aliceDirectory, "all"], environment, print);
    assert.deepEqual((JSON.parse(output[0]!) as { contacts: string[] }).contacts, ["bob"]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
