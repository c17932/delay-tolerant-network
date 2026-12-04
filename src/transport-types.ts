export interface LocalAddress {
  readonly host: string;
  readonly port: number;
}

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | readonly JsonValue[]
  | LocalAddress
  | { readonly [key: string]: JsonValue };

export interface TaggedTransportEndpoint {
  readonly transport: string;
  readonly address: JsonValue;
  readonly host?: never;
  readonly port?: never;
}

export interface TcpTransportEndpoint extends TaggedTransportEndpoint {
  readonly transport: "tcp";
  readonly address: LocalAddress;
}

type UdpSocketEndpoint = {
  readonly [key: string]: JsonValue;
  readonly transport: "udp4" | "udp6";
  readonly address: LocalAddress;
};

type TcpSocketEndpoint = {
  readonly [key: string]: JsonValue;
  readonly transport: "tcp";
  readonly address: LocalAddress;
};

export interface UdpTcpEndpoint extends TaggedTransportEndpoint {
  readonly transport: "udp-tcp";
  readonly address: {
    readonly [key: string]: JsonValue;
    readonly udp: UdpSocketEndpoint;
    readonly tcp: TcpSocketEndpoint;
  };
}

export type TransportEndpoint = LocalAddress | TaggedTransportEndpoint;

export function isLocalAddress(value: unknown): value is LocalAddress {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  return keys.length === 2 &&
    keys.includes("host") &&
    keys.includes("port") &&
    typeof record.host === "string" &&
    record.host.length > 0 &&
    typeof record.port === "number" &&
    Number.isInteger(record.port) &&
    record.port >= 1 &&
    record.port <= 65535;
}

function isJsonValue(value: unknown, seen = new Set<object>()): value is JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    typeof value === "number" && Number.isFinite(value)
  ) {
    return true;
  }
  if (typeof value !== "object" || seen.has(value)) {
    return false;
  }
  seen.add(value);
  let valid: boolean;
  if (Array.isArray(value)) {
    valid = value.every((item) => isJsonValue(item, seen));
  } else {
    const prototype = Object.getPrototypeOf(value);
    valid = (prototype === Object.prototype || prototype === null) &&
      Object.values(value).every((item) => isJsonValue(item, seen));
  }
  seen.delete(value);
  return valid;
}

export function isTransportEndpoint(value: unknown): value is TransportEndpoint {
  if (isLocalAddress(value)) {
    return true;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (
    keys.length !== 2 ||
    !keys.includes("transport") ||
    !keys.includes("address") ||
    typeof record.transport !== "string" ||
    !/^[a-z][a-z0-9+.-]{0,63}$/.test(record.transport) ||
    !("address" in record) ||
    !isJsonValue(record.address)
  ) {
    return false;
  }
  return record.transport !== "tcp" || isLocalAddress(record.address);
}

export function isUdpTcpEndpoint(value: unknown): value is UdpTcpEndpoint {
  if (
    !isTransportEndpoint(value) ||
    !("transport" in value) ||
    value.transport !== "udp-tcp" ||
    typeof value.address !== "object" ||
    value.address === null ||
    Array.isArray(value.address)
  ) {
    return false;
  }
  const address = value.address as Record<string, unknown>;
  const udp = address.udp;
  const tcp = address.tcp;
  return isTransportEndpoint(udp) &&
    "transport" in udp &&
    (udp.transport === "udp4" || udp.transport === "udp6") &&
    isLocalAddress(udp.address) &&
    isTransportEndpoint(tcp) &&
    "transport" in tcp &&
    tcp.transport === "tcp" &&
    isLocalAddress(tcp.address);
}

export function localAddressFromEndpoint(
  endpoint: TransportEndpoint
): LocalAddress | undefined {
  if (isLocalAddress(endpoint)) {
    return endpoint;
  }
  return endpoint.transport === "tcp" && isLocalAddress(endpoint.address)
    ? endpoint.address
    : undefined;
}
