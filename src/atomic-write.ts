import { randomUUID } from "node:crypto";
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  openSync,
  renameSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { dirname } from "node:path";

function isMissingFile(error: unknown): boolean {
  return typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "ENOENT";
}

export function writeFileAtomically(
  filePath: string,
  contents: string,
  mode = 0o600
): void {
  const temporaryPath = `${filePath}.tmp-${process.pid}-${randomUUID()}`;
  let descriptor: number | undefined;
  let temporaryCreated = false;
  let renamed = false;

  try {
    descriptor = openSync(temporaryPath, "wx", mode);
    temporaryCreated = true;
    writeFileSync(descriptor, contents, { encoding: "utf8" });
    fchmodSync(descriptor, mode);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;

    renameSync(temporaryPath, filePath);
    renamed = true;

    const directoryDescriptor = openSync(dirname(filePath), "r");
    try {
      fsyncSync(directoryDescriptor);
    } finally {
      closeSync(directoryDescriptor);
    }
  } catch (error) {
    const cleanupErrors: unknown[] = [];
    if (descriptor !== undefined) {
      try {
        closeSync(descriptor);
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
      }
    }
    if (temporaryCreated && !renamed) {
      try {
        unlinkSync(temporaryPath);
      } catch (cleanupError) {
        if (!isMissingFile(cleanupError)) {
          cleanupErrors.push(cleanupError);
        }
      }
    }
    if (cleanupErrors.length > 0) {
      throw new AggregateError(
        [error, ...cleanupErrors],
        "Atomic file write failed and cleanup was incomplete"
      );
    }
    throw error;
  }
}
