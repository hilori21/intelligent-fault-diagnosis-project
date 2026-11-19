
const PROTOCOLS = {
  1: "ICMP",
  6: "TCP",
  17: "UDP",
  47: "GRE",
  50: "ESP",
  58: "ICMPv6"
};

function readIPv4(data, offset) {
  return [
    data[offset],
    data[offset + 1],
    data[offset + 2],
    data[offset + 3]
  ].join(".");
}

function decodePacket(data, number, timestamp, linkType) {
  const view = new DataView(
    data.buffer,
    data.byteOffset,
    data.byteLength
  );

  const packet = {
    number,
    timestamp,
    source: "-",
    destination: "-",
    protocol: "Unknown",
    length: data.length,
    info: "Unknown packet",
    severity: "Normal",
    fault: "None",
    layers: [],
    hex: ""
  };

  packet.layers.push({
    name: "Frame",
    details: [
      `Packet number: ${number}`,
      `Packet length: ${data.length} bytes`,
      `Capture timestamp: ${timestamp}`
    ]
  });

  let offset = 0;
  let etherType = 0;

  // Ethernet II
  if (linkType === 1) {
    if (data.length < 14) return packet;

    const mac = (start) =>
      Array.from(data.slice(start, start + 6))
        .map(x => x.toString(16).padStart(2, "0"))
        .join(":");

    etherType = view.getUint16(12);

    packet.layers.push({
      name: "Ethernet II",
      details: [
        `Destination MAC: ${mac(0)}`,
        `Source MAC: ${mac(6)}`,
        `EtherType: 0x${etherType.toString(16)}`
      ]
    });

    offset = 14;

    // VLAN tag
    if (etherType === 0x8100 && data.length >= 18) {
      etherType = view.getUint16(16);
      offset = 18;
    }
  } else if (linkType === 101) {
    // Raw IP
    etherType = (data[0] >> 4) === 4 ? 0x0800 : 0x86dd;
  } else if (linkType === 113) {
    // Linux cooked capture
    if (data.length < 16) return packet;
    etherType = view.getUint16(14);
    offset = 16;
  } else {
    packet.info = `Unsupported link type: ${linkType}`;
    return packet;
  }

  // IPv4
  if (etherType === 0x0800) {
    if (data.length < offset + 20) return packet;

    const version = data[offset] >> 4;
    const headerLength = (data[offset] & 15) * 4;

    if (version !== 4 || data.length < offset + headerLength) {
      return packet;
    }

    const source = readIPv4(data, offset + 12);
    const destination = readIPv4(data, offset + 16);
    const ttl = data[offset + 8];
    const ipProtocol = data[offset + 9];

    packet.source = source;
    packet.destination = destination;

    packet.layers.push({
      name: "Internet Protocol Version 4",
      details: [
        `Source IP: ${source}`,
        `Destination IP: ${destination}`,
        `Header Length: ${headerLength} bytes`,
        `Time to Live: ${ttl}`,
        `Protocol: ${PROTOCOLS[ipProtocol] || ipProtocol}`
      ]
    });

    offset += headerLength;

    // TCP
    if (ipProtocol === 6 && data.length >= offset + 20) {
      const sourcePort = view.getUint16(offset);
      const destinationPort = view.getUint16(offset + 2);
      const sequence = view.getUint32(offset + 4);
      const acknowledgement = view.getUint32(offset + 8);
      const tcpHeaderLength = (data[offset + 12] >> 4) * 4;
      const flags = data[offset + 13];

      const flagNames = [];

      if (flags & 0x02) flagNames.push("SYN");
      if (flags & 0x10) flagNames.push("ACK");
      if (flags & 0x01) flagNames.push("FIN");
      if (flags & 0x04) flagNames.push("RST");
      if (flags & 0x08) flagNames.push("PSH");

      packet.protocol = "TCP";

      packet.layers.push({
        name: "Transmission Control Protocol",
        details: [
          `Source Port: ${sourcePort}`,
          `Destination Port: ${destinationPort}`,
          `Sequence Number: ${sequence}`,
          `Acknowledgement Number: ${acknowledgement}`,
          `Header Length: ${tcpHeaderLength} bytes`,
          `Flags: ${flagNames.join(", ") || "None"}`
        ]
      });

      if (flags & 0x04) {
        packet.severity = "Medium";
        packet.fault = "TCP Reset";
        packet.info = "TCP connection reset";
      } else {
        packet.info = `TCP ${sourcePort} → ${destinationPort} [${flagNames.join(", ")}]`;
      }

      offset += tcpHeaderLength;

      detectApplication(
        data,
        offset,
        sourcePort,
        destinationPort,
        packet
      );
    }

    // UDP
    else if (ipProtocol === 17 && data.length >= offset + 8) {
      const sourcePort = view.getUint16(offset);
      const destinationPort = view.getUint16(offset + 2);
      const udpLength = view.getUint16(offset + 4);

      packet.protocol = "UDP";

      packet.layers.push({
        name: "User Datagram Protocol",
        details: [
          `Source Port: ${sourcePort}`,
          `Destination Port: ${destinationPort}`,
          `UDP Length: ${udpLength}`
        ]
      });

      packet.info = `UDP ${sourcePort} → ${destinationPort}`;

      offset += 8;

      detectApplication(
        data,
        offset,
        sourcePort,
        destinationPort,
        packet
      );
    }

    // ICMP
    else if (ipProtocol === 1 && data.length >= offset + 4) {
      const type = data[offset];
      const code = data[offset + 1];

      packet.protocol = "ICMP";
      packet.info = `ICMP Type ${type}, Code ${code}`;

      packet.layers.push({
        name: "Internet Control Message Protocol",
        details: [
          `Type: ${type}`,
          `Code: ${code}`
        ]
      });
    } else {
      packet.protocol = PROTOCOLS[ipProtocol] || "IPv4";
      packet.info = packet.protocol + " packet";
    }
  }

  // ARP
  else if (etherType === 0x0806) {
    packet.protocol = "ARP";
    packet.info = "Address Resolution Protocol";

    packet.layers.push({
      name: "Address Resolution Protocol",
      details: [
        "Ethernet ARP packet",
        "Address resolution request or reply"
      ]
    });
  }

  // IPv6
  else if (etherType === 0x86dd) {
    packet.protocol = "IPv6";
    packet.info = "IPv6 packet";
    packet.layers.push({
      name: "Internet Protocol Version 6",
      details: ["IPv6 packet detected"]
    });
  }

  // Hexadecimal packet bytes
  packet.hex = Array.from(data)
    .map(x => x.toString(16).padStart(2, "0"))
    .join(" ");

  return packet;
}

function detectApplication(
  data,
  offset,
  sourcePort,
  destinationPort,
  packet
) {
  const port = destinationPort || sourcePort;

  const text = new TextDecoder()
    .decode(data.slice(offset, Math.min(data.length, offset + 500)));

  if (port === 53) {
    packet.protocol = "DNS";
    packet.info = "DNS packet";

    if (data.length > offset + 4) {
      const flags = (data[offset + 2] << 8) | data[offset + 3];
      const responseCode = flags & 15;

      if (responseCode === 3) {
        packet.severity = "Medium";
        packet.fault = "DNS NXDOMAIN";
        packet.info = "DNS domain does not exist";
      } else if (responseCode === 2) {
        packet.severity = "High";
        packet.fault = "DNS Server Failure";
        packet.info = "DNS server failure";
      }
    }
  } else if ([80, 8080, 8000].includes(port)) {
    packet.protocol = "HTTP";
    packet.info = text.split("\r\n")[0] || "HTTP traffic";

    const match = text.match(/^HTTP\/1\.[01] (\d{3})/);

    if (match) {
      const status = Number(match[1]);

      if (status >= 500) {
        packet.severity = "High";
        packet.fault = `HTTP Server Error ${status}`;
      } else if (status >= 400) {
        packet.severity = "Medium";
        packet.fault = `HTTP Client Error ${status}`;
      }
    }
  } else if (port === 443) {
    packet.protocol = "TLS";
    packet.info = "TLS encrypted traffic";
  } else if (port === 21) {
    packet.protocol = "FTP";
    packet.info = "FTP traffic";
  } else if (port === 25 || port === 587) {
    packet.protocol = "SMTP";
    packet.info = "SMTP traffic";
  } else if (port === 22) {
    packet.protocol = "SSH";
    packet.info = "SSH encrypted traffic";
  } else if (port === 67 || port === 68) {
    packet.protocol = "DHCP";
    packet.info = "DHCP traffic";
  } else if (port === 161 || port === 162) {
    packet.protocol = "SNMP";
    packet.info = "SNMP traffic";
  }
}

function parsePcap(buffer) {
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  const magic = view.getUint32(0, false);

  let littleEndian;
  let nano = false;

  if (magic === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magic === 0xd4c3b2a1) {
    littleEndian = true;
  } else if (magic === 0xa1b23c4d) {
    littleEndian = false;
    nano = true;
  } else if (magic === 0x4d3cb2a1) {
    littleEndian = true;
    nano = true;
  } else {
    throw new Error("Unsupported or invalid PCAP format.");
  }

  const linkType = view.getUint32(20, littleEndian);
  const packets = [];

  let offset = 24;

  while (offset + 16 <= buffer.byteLength && packets.length < 20000) {
    const seconds = view.getUint32(offset, littleEndian);
    const fraction = view.getUint32(offset + 4, littleEndian);
    const capturedLength = view.getUint32(offset + 8, littleEndian);

    if (
      capturedLength > buffer.byteLength ||
      offset + 16 + capturedLength > buffer.byteLength
    ) {
      break;
    }

    const timestamp = seconds + fraction / (nano ? 1e9 : 1e6);

    const packetData = bytes.slice(
      offset + 16,
      offset + 16 + capturedLength
    );

    packets.push(
      decodePacket(
        packetData,
        packets.length + 1,
        timestamp,
        linkType
      )
    );

    offset += 16 + capturedLength;
  }

  return packets;
}

export default parsePcap;
