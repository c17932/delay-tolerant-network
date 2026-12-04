import type { Identity } from "./index.js";
import type { RoutedPacket } from "./routing.js";
import {
  tcpTransport,
  type DtnTransport,
  type TransportServer
} from "./transport.js";
import { udpTransport } from "./udp-transport.js";
import {
  isUdpTcpEndpoint,
  isLocalAddress,
  type LocalAddress,
  type TransportEndpoint,
  type UdpTcpEndpoint
} from "./transport-types.js";
import type {
  EnvelopeHandler,
  RoutedAcknowledgement,
  TransportErrorHandler,
  TransportListenOptions
} from "./local-transport.js";

function isUdpEndpoint(endpoint: TransportEndpoint): endpoint is UdpTcpEndpoint["address"]["udp"] {
  return "transport" in endpoint &&
    (endpoint.transport === "udp4" || endpoint.transport === "udp6") &&
    isLocalAddress(endpoint.address);
}

function isTcpEndpoint(endpoint: TransportEndpoint): endpoint is UdpTcpEndpoint["address"]["tcp"] {
  return "transport" in endpoint &&
    endpoint.transport === "tcp" &&
    isLocalAddress(endpoint.address);
}

async function closeServers(servers: readonly TransportServer[]): Promise<void> {
  const results = await Promise.allSettled(
    servers.map(async (server) => server.close())
  );
  const errors = results.flatMap((result) =>
    result.status === "rejected" ? [result.reason] : []
  );
  if (errors.length > 0) {
    throw new AggregateError(errors, "Unable to close all UDP/TCP transport listeners");
  }
}

export const udpTcpFallbackTransport: DtnTransport = {
  async listen(
    onEnvelope: EnvelopeHandler,
    onError: TransportErrorHandler,
    options: TransportListenOptions
  ): Promise<TransportServer> {
    const udpServer = await udpTransport.listen(onEnvelope, onError, options);
    let tcpServer: TransportServer;
    try {
      tcpServer = await tcpTransport.listen(onEnvelope, onError, options);
    } catch (error) {
      try {
        await udpServer.close();
      } catch (closeError) {
        throw new AggregateError(
          [error, closeError],
          "TCP listener failed to start and the UDP listener did not close cleanly"
        );
      }
      throw error;
    }

    const udpEndpoint = udpServer.endpoint;
    const tcpEndpoint = tcpServer.endpoint;
    if (!isUdpEndpoint(udpEndpoint) || !isTcpEndpoint(tcpEndpoint)) {
      const error = new Error("UDP/TCP adapter received an unexpected listener endpoint");
      try {
        await closeServers([udpServer, tcpServer]);
      } catch (closeError) {
        throw new AggregateError([error, closeError], error.message);
      }
      throw error;
    }

    const endpoint: UdpTcpEndpoint = {
      transport: "udp-tcp",
      address: {
        udp: udpEndpoint,
        tcp: tcpEndpoint
      }
    };
    return {
      endpoint,
      tcpAddress: tcpServer.tcpAddress,
      discoveryEndpoint: (advertiseHost) => {
        const discoveryEndpoint: UdpTcpEndpoint = {
          transport: "udp-tcp",
          address: {
            udp: {
              ...udpEndpoint,
              address: { ...udpEndpoint.address, host: advertiseHost }
            },
            tcp: {
              ...tcpEndpoint,
              address: { ...tcpEndpoint.address, host: advertiseHost }
            }
          },
        };
        return discoveryEndpoint;
      },
      close: () => closeServers([udpServer, tcpServer])
    };
  },
  async sendRoutedPacket(
    endpoint: TransportEndpoint,
    packet: RoutedPacket,
    sender: Identity,
    expectedPeerId: string
  ): Promise<RoutedAcknowledgement> {
    if (!isUdpTcpEndpoint(endpoint)) {
      return isUdpEndpoint(endpoint)
        ? udpTransport.sendRoutedPacket(endpoint, packet, sender, expectedPeerId)
        : tcpTransport.sendRoutedPacket(endpoint, packet, sender, expectedPeerId);
    }
    try {
      return await udpTransport.sendRoutedPacket(
        endpoint.address.udp,
        packet,
        sender,
        expectedPeerId
      );
    } catch (udpError) {
      try {
        return await tcpTransport.sendRoutedPacket(
          endpoint.address.tcp,
          packet,
          sender,
          expectedPeerId
        );
      } catch (tcpError) {
        throw new AggregateError(
          [udpError, tcpError],
          "UDP delivery and authenticated TCP fallback both failed"
        );
      }
    }
  }
};
