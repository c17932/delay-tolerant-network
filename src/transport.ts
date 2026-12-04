import {
  listenLocal,
  sendLocalRoutedPacket,
  type EnvelopeHandler,
  type RoutedAcknowledgement,
  type TransportErrorHandler,
  type TransportListenOptions
} from "./local-transport.js";
import type { Identity } from "./index.js";
import type { RoutedPacket } from "./routing.js";
import {
  localAddressFromEndpoint,
  type LocalAddress,
  type TransportEndpoint
} from "./transport-types.js";

export interface TransportServer {
  readonly endpoint: TransportEndpoint;
  readonly tcpAddress?: LocalAddress;
  readonly discoveryEndpoint?: (advertiseHost: string) => TransportEndpoint;
  close(): Promise<void>;
}

export interface DtnTransport {
  listen(
    onEnvelope: EnvelopeHandler,
    onError: TransportErrorHandler,
    options: TransportListenOptions
  ): Promise<TransportServer>;
  sendRoutedPacket(
    endpoint: TransportEndpoint,
    packet: RoutedPacket,
    sender: Identity,
    expectedPeerId: string
  ): Promise<RoutedAcknowledgement>;
}

export const tcpTransport: DtnTransport = {
  async listen(onEnvelope, onError, options) {
    const server = await listenLocal(onEnvelope, onError, options);
    const address = { host: server.host, port: server.port };
    return {
      endpoint: { transport: "tcp", address },
      tcpAddress: address,
      close: () => server.close()
    };
  },
  sendRoutedPacket(endpoint, packet, sender, expectedPeerId) {
    const address = localAddressFromEndpoint(endpoint);
    if (address === undefined) {
      const transport = "transport" in endpoint ? endpoint.transport : "unknown";
      throw new Error(`TCP transport cannot send to ${transport} endpoint`);
    }
    return sendLocalRoutedPacket(address, packet, sender, expectedPeerId);
  }
};
