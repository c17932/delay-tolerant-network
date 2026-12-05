import { existsSync, readFileSync } from "node:fs";
import { writeFileAtomically } from "./atomic-write.js";

export interface GroupMember {
  readonly kind: "contact" | "group";
  readonly name: string;
}

export interface Group {
  readonly name: string;
  readonly members: readonly GroupMember[];
}

interface StoredGroups {
  readonly version: 1;
  readonly groups: readonly Group[];
}

export interface GroupStore {
  readonly filePath: string;
  create(name: string): Group;
  remove(name: string): boolean;
  addMember(group: string, member: GroupMember): Group;
  removeMember(group: string, member: GroupMember): boolean;
  get(name: string): Group | undefined;
  list(): readonly Group[];
  /** Expands nested groups to a de-duplicated list of contact labels. */
  resolve(name: string): readonly string[];
}

const MAX_GROUPS = 10_000;
const MAX_MEMBERS = 10_000;

function normalizeName(name: string): string {
  const normalized = name.trim();
  if (normalized.length === 0) {
    throw new Error("Group name must not be empty");
  }
  if (normalized.length > 128) {
    throw new Error("Group name is too long");
  }
  return normalized;
}

function key(name: string): string {
  return normalizeName(name).toLocaleLowerCase();
}

function memberKey(member: GroupMember): string {
  return `${member.kind}:${key(member.name)}`;
}

function parseMember(value: unknown): GroupMember {
  if (
    typeof value !== "object" ||
    value === null ||
    !("kind" in value) ||
    (value.kind !== "contact" && value.kind !== "group") ||
    !("name" in value) ||
    typeof value.name !== "string"
  ) {
    throw new Error("Group store contains an invalid member");
  }
  return { kind: value.kind, name: normalizeName(value.name) };
}

export function loadGroups(filePath: string): readonly Group[] {
  if (!existsSync(filePath)) {
    return [];
  }
  const value: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    value.version !== 1 ||
    !("groups" in value) ||
    !Array.isArray(value.groups)
  ) {
    throw new Error("Group store has an invalid format");
  }
  const groups: Group[] = [];
  const names = new Set<string>();
  for (const item of value.groups) {
    if (
      typeof item !== "object" ||
      item === null ||
      !("name" in item) ||
      typeof item.name !== "string" ||
      !("members" in item) ||
      !Array.isArray(item.members)
    ) {
      throw new Error("Group store contains an invalid group");
    }
    const name = normalizeName(item.name);
    if (names.has(key(name))) {
      throw new Error("Group store contains duplicate groups");
    }
    names.add(key(name));
    groups.push({ name, members: item.members.map(parseMember) });
  }
  return groups;
}

export function createGroupStore(filePath: string): GroupStore {
  let groups = [...loadGroups(filePath)];

  const persist = (next: readonly Group[]): void => {
    const stored: StoredGroups = { version: 1, groups: next };
    writeFileAtomically(filePath, JSON.stringify(stored, null, 2));
    groups = [...next];
  };
  const find = (name: string): Group | undefined =>
    groups.find((group) => key(group.name) === key(name));
  const require = (name: string): Group => {
    const group = find(name);
    if (group === undefined) {
      throw new Error(`Group does not exist: ${name}`);
    }
    return group;
  };
  // True when `target` is `from` or reachable from it through nested groups.
  const reaches = (from: string, target: string): boolean => {
    const seen = new Set<string>();
    const stack = [from];
    while (stack.length > 0) {
      const current = key(stack.pop()!);
      if (current === key(target)) {
        return true;
      }
      if (seen.has(current)) {
        continue;
      }
      seen.add(current);
      for (const member of find(current)?.members ?? []) {
        if (member.kind === "group") {
          stack.push(member.name);
        }
      }
    }
    return false;
  };

  return {
    filePath,
    create(name) {
      const normalized = normalizeName(name);
      if (find(normalized) !== undefined) {
        throw new Error(`Group already exists: ${normalized}`);
      }
      if (groups.length >= MAX_GROUPS) {
        throw new Error("Group store is full");
      }
      const group: Group = { name: normalized, members: [] };
      persist([...groups, group]);
      return group;
    },
    remove(name) {
      const existing = find(name);
      if (existing === undefined) {
        return false;
      }
      persist(
        groups
          .filter((group) => group !== existing)
          .map((group) => ({
            ...group,
            members: group.members.filter(
              (member) => !(member.kind === "group" && key(member.name) === key(name))
            )
          }))
      );
      return true;
    },
    addMember(groupName, member) {
      const group = require(groupName);
      const parsed = parseMember(member);
      if (group.members.some((existing) => memberKey(existing) === memberKey(parsed))) {
        return group;
      }
      if (group.members.length >= MAX_MEMBERS) {
        throw new Error("Group has too many members");
      }
      if (parsed.kind === "group") {
        require(parsed.name);
        if (reaches(parsed.name, group.name)) {
          throw new Error("Adding this group would create a cycle");
        }
      }
      const updated: Group = { ...group, members: [...group.members, parsed] };
      persist(groups.map((existing) => (existing === group ? updated : existing)));
      return updated;
    },
    removeMember(groupName, member) {
      const group = require(groupName);
      const members = group.members.filter(
        (existing) => memberKey(existing) !== memberKey(member)
      );
      if (members.length === group.members.length) {
        return false;
      }
      persist(groups.map((existing) => (existing === group ? { ...group, members } : existing)));
      return true;
    },
    get: find,
    list: () => [...groups],
    resolve(name) {
      require(name);
      const labels = new Map<string, string>();
      const visited = new Set<string>();
      const visit = (groupName: string): void => {
        if (visited.has(key(groupName))) {
          return;
        }
        visited.add(key(groupName));
        for (const member of require(groupName).members) {
          if (member.kind === "contact") {
            labels.set(key(member.name), member.name);
          } else {
            visit(member.name);
          }
        }
      };
      visit(name);
      return [...labels.values()];
    }
  };
}
