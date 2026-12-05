import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createGroupStore } from "../src/index.js";

test("resolves nested groups to unique contacts, persists, and rejects cycles", () => {
  const file = join(mkdtempSync(join(tmpdir(), "dtn-groups-")), "groups.json");
  const groups = createGroupStore(file);
  groups.create("team");
  groups.create("everyone");
  groups.addMember("team", { kind: "contact", name: "alice" });
  groups.addMember("team", { kind: "contact", name: "bob" });
  groups.addMember("everyone", { kind: "group", name: "Team" });
  groups.addMember("everyone", { kind: "contact", name: "ALICE" });
  groups.addMember("everyone", { kind: "contact", name: "carol" });

  assert.deepEqual([...groups.resolve("everyone")].sort(), ["ALICE", "bob", "carol"].sort());
  assert.throws(
    () => groups.addMember("team", { kind: "group", name: "everyone" }),
    /cycle/
  );
  assert.throws(() => groups.addMember("team", { kind: "group", name: "team" }), /cycle/);

  const reloaded = createGroupStore(file);
  assert.equal(reloaded.resolve("everyone").length, 3);
  assert.equal(reloaded.remove("team"), true);
  assert.deepEqual([...reloaded.resolve("everyone")].sort(), ["ALICE", "carol"].sort());
});
