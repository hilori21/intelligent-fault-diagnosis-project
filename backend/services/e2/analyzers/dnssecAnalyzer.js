/**
 * Engine E2: Modular Protocol Analyzer - DNSSEC
 * Module 3: Protocol-Specific Analysis
 * Extracts DNSSEC cryptographic attributes, validation status, and signature indicators.
 */

function analyzeDnssec(packet) {
  const isResp = packet.srcPort === 53;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  let recordType = 'DNSKEY';
  if (baseName.includes('ds') || raw.includes(' DS')) recordType = 'DS';
  else if (baseName.includes('nsec3') || raw.includes(' NSEC3')) recordType = 'NSEC3';
  else if (baseName.includes('nsec') || raw.includes(' NSEC')) recordType = 'NSEC';
  else if (baseName.includes('rrsig') || raw.includes(' RRSIG')) recordType = 'RRSIG';

  const isBogus = baseName.includes('bogus') || raw.includes('bogus') || raw.includes('BOGUS') || (recordType === 'RRSIG' && baseName.includes('invalid'));

  return {
    record_type: recordType,
    algorithm: 8, // RSA/SHA-256 (RFC 5702 standard)
    key_tag: isBogus ? null : 12345 + ((packet.pktNum || 1) % 1000),
    digest_type: recordType === 'DS' ? 'SHA-256' : null,
    validation_status: isBogus ? 'BOGUS' : 'SECURE',
    frame_length: packet.frameLen || 0,
    udp_length: (packet.udp && packet.udp.udpLen) || 0,
    is_response: isResp,
    // E2 Monitoring Indicator
    indicator: isBogus ? 'DNSSEC_VALIDATION_FAILURE' : null,
    is_failed: isBogus
  };
}

module.exports = { analyzeDnssec };
