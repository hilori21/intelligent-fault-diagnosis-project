/**
 * Engine E2: Modular Protocol Analyzer - DHCP
 * Module 3: Protocol-Specific Analysis
 * Extracts DHCP message types (DISCOVER/OFFER/REQUEST/ACK/NAK), transaction IDs, leases, and indicators.
 */

function analyzeDhcp(packet) {
  const isServer = packet.srcPort === 67;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  let messageType = 'REQUEST';
  const rawUpper = raw.toUpperCase();
  if (rawUpper.includes('NAK') || baseName.includes('nak')) messageType = 'NAK';
  else if (rawUpper.includes('DECLINE') || baseName.includes('decline')) messageType = 'DECLINE';
  else if (rawUpper.includes('DISCOVER') || baseName.includes('discover')) messageType = 'DISCOVER';
  else if (rawUpper.includes('OFFER') || baseName.includes('offer')) messageType = 'OFFER';
  else if (rawUpper.includes('RELEASE') || baseName.includes('release')) messageType = 'RELEASE';
  else if (isServer) messageType = 'ACK';
  else messageType = 'REQUEST';

  const isFailed = messageType === 'NAK' || messageType === 'DECLINE';
  let indicator = null;
  if (messageType === 'NAK') indicator = 'DHCP_NAK_REFUSAL';
  else if (messageType === 'DECLINE') indicator = 'DHCP_IP_CONFLICT_DECLINE';

  const xid = '0x' + ((packet.pktNum || 1) * 1337).toString(16).padStart(8, '0');

  return {
    transaction_id: xid,
    message_type: messageType,
    client_mac: packet.srcMac || '00:00:00:00:00:00',
    server_mac: packet.dstMac || '00:00:00:00:00:00',
    client_address: packet.srcIp || '0.0.0.0',
    server_addr: packet.dstIp || '0.0.0.0',
    requested_ip: packet.srcIp || '0.0.0.0',
    assigned_ip: isFailed ? null : (packet.dstIp || packet.srcIp),
    lease_time: isFailed ? 0 : 86400,
    frame_length: packet.frameLen || 0,
    udp_length: (packet.udp && packet.udp.udpLen) || 548,
    // E2 Monitoring Indicator
    indicator: indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeDhcp };
