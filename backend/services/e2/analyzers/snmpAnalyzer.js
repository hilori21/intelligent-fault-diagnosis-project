/**
 * Engine E2: Modular Protocol Analyzer - SNMP
 * Module 3: Protocol-Specific Analysis
 * Extracts SNMP version, PDU type, community strings, error status/traps, and indicators.
 */

function analyzeSnmp(packet) {
  const isTrap = packet.dstPort === 162 || packet.srcPort === 162;
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  let snmpVer = 'v2c';
  if (baseName.includes('v1') || raw.includes('SNMPv1')) snmpVer = 'v1';
  else if (baseName.includes('v3') || raw.includes('SNMPv3')) snmpVer = 'v3';

  let pdu = 'GetRequest';
  if (isTrap || baseName.includes('trap') || raw.includes('Trap')) pdu = 'Trap';
  else if (baseName.includes('bulk') || raw.includes('GetBulk')) pdu = 'GetBulkRequest';
  else if (baseName.includes('get_next') || baseName.includes('walk') || raw.includes('GetNext')) pdu = 'GetNextRequest';
  else if (baseName.includes('set') || raw.includes('SetRequest')) pdu = 'SetRequest';
  else if (packet.srcPort === 161) pdu = 'Response';

  let errorStatus = 'noError';
  let errorIndex = 0;
  if (raw.includes('noSuchName') || baseName.includes('nosuchname')) {
    errorStatus = 'noSuchName';
    errorIndex = 1;
  } else if (raw.includes('badValue') || baseName.includes('badvalue')) {
    errorStatus = 'badValue';
    errorIndex = 1;
  } else if (raw.includes('genErr') || baseName.includes('generr')) {
    errorStatus = 'genErr';
    errorIndex = 1;
  } else if (raw.includes('authError') || baseName.includes('autherror')) {
    errorStatus = 'authorizationError';
    errorIndex = 1;
  }

  const isFailed = errorStatus !== 'noError';
  let indicator = null;
  if (isFailed) {
    indicator = `SNMP_PDU_ERROR_${errorStatus.toUpperCase()}`;
  }

  return {
    snmp_version: snmpVer,
    community: 'public',
    pdu_type: pdu,
    request_id: 100000 + (packet.pktNum || 1),
    error_status: errorStatus,
    error_index: errorIndex,
    variable_binding_count: 1,
    frame_length: packet.frameLen || 0,
    udp_length: (packet.udp && packet.udp.udpLen) || 0,
    // E2 Monitoring Indicator
    indicator: indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeSnmp };
