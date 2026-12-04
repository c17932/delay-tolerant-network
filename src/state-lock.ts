import { randomUUID } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { join } from "node:path";

interface LockRecord {
  readonly version: 1;
  readonly pid: number;
  readonly token: string;
  readonly startedAt: number;
}

function isLockRecord(value: unknown): value is LockRecord {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return record.version === 1 &&
    Number.isInteger(record.pid) &&
    typeof record.token === "string" &&
    record.token.length > 0 &&
    Number.isInteger(record.startedAt);
}

function processIsRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "ESRCH"
    ) {
      return false;
    }
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "EPERM"
    ) {
      return true;
    }
    throw error;
  }
}

function existingLockError(lockPath: string): Error {
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(lockPath, "utf8"));
  } catch {
    return new Error(
      `State directory has an unreadable lock file: ${lockPath}. ` +
      "Verify no node is running before removing it."
    );
  }
  if (!isLockRecord(value)) {
    return new Error(
      `State directory has an invalid lock file: ${lockPath}. ` +
      "Verify no node is running before removing it."
    );
  }
  if (!processIsRunning(value.pid)) {
    return new Error(
      `State lock is stale (owner PID ${value.pid} is not running): ${lockPath}. ` +
      "Verify the process is stopped, then remove this file."
    );
  }
  return new Error(
    `State directory is already in use by PID ${value.pid}: ${lockPath}`
  );
}

export function acquireStateLock(stateDirectory: string): () => void {
  const lockPath = join(stateDirectory, ".dtn-node.lock");
  const record: LockRecord = {
    version: 1,
    pid: process.pid,
    token: randomUUID(),
    startedAt: Date.now()
  };
  let descriptor: number;
  try {
    descriptor = openSync(lockPath, "wx", 0o600);
  } catch (error) {
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "EEXIST"
    ) {
      throw existingLockError(lockPath);
    }
    throw error;
  }

  try {
    writeFileSync(descriptor, JSON.stringify(record), { encoding: "utf8" });
    fsyncSync(descriptor);
  } catch (error) {
    closeSync(descriptor);
    unlinkSync(lockPath);
    throw error;
  }
  closeSync(descriptor);

  let released = false;
  return () => {
    if (released) {
      return;
    }
    const current: unknown = JSON.parse(readFileSync(lockPath, "utf8"));
    if (!isLockRecord(current) || current.token !== record.token) {
      throw new Error("State lock ownership changed while the node was running");
    }
    unlinkSync(lockPath);
    released = true;
    const directoryDescriptor = openSync(stateDirectory, "r");
    try {
      fsyncSync(directoryDescriptor);
    } finally {
      closeSync(directoryDescriptor);
    }
  };
}
