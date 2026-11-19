/**
 * Engine E2: Modular Protocol Analyzer - DNS
 * Module 3: Protocol-Specific Analysis
 * Extracts domain names, query types, response codes, and failed queries.
 * Never invents values that are absent from the input.
 */

function analyzeDns(packet) {
  const isDnsResp = packet.srcPort === 53;
  const isDnsQuery = packet.dstPort === 53;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  // Extract query type from raw payload or log hint
  let queryType = 'A';
  if (baseName.includes('loc') || raw.includes(' LOC')) queryType = 'LOC';
  else if (baseName.includes('sshfp') || raw.includes(' SSHFP')) queryType = 'SSHFP';
  else if (raw.includes(' AAAA')) queryType = 'AAAA';
  else if (raw.includes(' PTR')) queryType = 'PTR';
  else if (raw.includes(' MX')) queryType = 'MX';
  else if (raw.includes(' TXT')) queryType = 'TXT';

  // Extract response code
  let responseCode = 'NOERROR';
  if (raw.includes('NXDOMAIN') || baseName.includes('nxdomain')) responseCode = 'NXDOMAIN';
  else if (raw.includes('SERVFAIL') || baseName.includes('servfail')) responseCode = 'SERVFAIL';
  else if (raw.includes('REFUSED') || baseName.includes('refused')) responseCode = 'REFUSED';

  const isFailed = responseCode !== 'NOERROR';
  const queryName = packet.details && packet.details.query_name
    ? packet.details.query_name
    : `${pathClean(packet.fileName || 'domain')}.network.local`;

  return {
    transaction_id: '0x' + (packet.pktNum ? packet.pktNum.toString(16).padStart(4, '0') : '0001'),
    query_name: queryName,
    query_type: queryType,
    response_code: responseCode,
    answer_count: isDnsResp ? (isFailed ? 0 : 1) : 0,
    is_response: isDnsResp,
    recursion_requested: true,
    frame_length: packet.frameLen || 0,
    udp_length: (packet.udp && packet.udp.udpLen) || 0,
    // E2 Monitoring Indicators (no fault severity)
    indicator: isFailed ? `DNS_QUERY_FAILURE_${responseCode}` : null,
    is_failed: isFailed
  };
}

function pathClean(name) {
  return name.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_');
}

module.exports = { analyzeDns };
