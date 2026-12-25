import { createConnection } from "node:net";

const MAGIC = Buffer.from("dtn-svc\u0001", "utf8");
const MAX_SERVICE_NAME_BYTES = 64;
const SERVICE_NAME = /^[a-z0-9][a-z0-9._-]*$/i;

export interface ServiceMessage {
  /** Application the message is addressed to; undefined for a plain message. */
  readonly service?: string;
  readonly body: Buffer;
}

export interface ServiceTarget {
  /** Defaults to 127.0.0.1: services are meant to be internal. */
  readonly host?: string;
  readonly port: number;
}

/** Service names under "dtn." carry the identity's own ledger entries, never app traffic. */
export const SYSTEM_SERVICE_PREFIX = "dtn.";

export function isSystemService(service: string | undefined): boolean {
  return service !== undefined && service.toLowerCase().startsWith(SYSTEM_SERVICE_PREFIX);
}

/** Validates a name an application may use. */
export function validateServiceName(service: string): void {
  if (isSystemService(service)) {
    throw new Error(`Service names starting with "${SYSTEM_SERVICE_PREFIX}" are reserved`);
  }
  validateServiceLabel(service);
}

export function validateServiceLabel(service: string): void {
  if (
    Buffer.byteLength(service) > MAX_SERVICE_NAME_BYTES ||
    !SERVICE_NAME.test(service)
  ) {
    throw new Error(
      `Service names are 1-${MAX_SERVICE_NAME_BYTES} letters, digits, dots, dashes or underscores`
    );
  }
}

/**
 * Frames a message for an application-level service. The service name travels
 * inside the encrypted payload, so relays never see it. Plain messages are
 * left untouched.
 */
export function encodeServiceMessage(
  body: Uint8Array,
  service?: string
): Buffer {
  const bytes = Buffer.from(body);
  if (service === undefined) {
    return bytes.subarray(0, MAGIC.length).equals(MAGIC)
      ? Buffer.concat([MAGIC, Buffer.from([0]), bytes])
      : bytes;
  }
  validateServiceLabel(service);
  const name = Buffer.from(service, "utf8");
  return Buffer.concat([MAGIC, Buffer.from([name.length]), name, bytes]);
}

export function decodeServiceMessage(plaintext: Uint8Array): ServiceMessage {
  const bytes = Buffer.from(plaintext);
  if (
    bytes.length <= MAGIC.length ||
    !bytes.subarray(0, MAGIC.length).equals(MAGIC)
  ) {
    return { body: bytes };
  }
  const length = bytes[MAGIC.length]!;
  const bodyStart = MAGIC.length + 1 + length;
  if (length > MAX_SERVICE_NAME_BYTES || bodyStart > bytes.length) {
    return { body: bytes };
  }
  const name = bytes.subarray(MAGIC.length + 1, bodyStart).toString("utf8");
  if (length > 0 && !SERVICE_NAME.test(name)) {
    return { body: bytes };
  }
  return {
    ...(length === 0 ? {} : { service: name }),
    body: bytes.subarray(bodyStart)
  };
}

/** Delivers a message body to a local TCP port: connect, write, close. */
export function forwardToPort(
  target: ServiceTarget,
  body: Uint8Array,
  timeoutMs = 5000
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const socket = createConnection({
      host: target.host ?? "127.0.0.1",
      port: target.port
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy(new Error(`Timed out forwarding to port ${target.port}`));
    });
    socket.once("error", reject);
    socket.once("connect", () => {
      socket.end(Buffer.from(body));
    });
    socket.once("close", () => resolve());
  });
}
