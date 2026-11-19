/**
 * Engine E2: Protocol Analyzers Exporter
 * Maps protocol names to their respective analyzers.
 */

const { analyzeDns } = require('./dnsAnalyzer');
const { analyzeDnssec } = require('./dnssecAnalyzer');
const { analyzeHttp } = require('./httpAnalyzer');
const { analyzeSmtp } = require('./smtpAnalyzer');
const { analyzeFtp } = require('./ftpAnalyzer');
const { analyzeDhcp } = require('./dhcpAnalyzer');
const { analyzeSnmp } = require('./snmpAnalyzer');

const analyzers = {
  DNS: analyzeDns,
  DNSSEC: analyzeDnssec,
  HTTP: analyzeHttp,
  SMTP: analyzeSmtp,
  FTP: analyzeFtp,
  DHCP: analyzeDhcp,
  SNMP: analyzeSnmp
};

/**
 * Dispatches a packet to the appropriate protocol analyzer.
 * @param {string} protocolName
 * @param {object} packet
 * @returns {object} Analysis result
 */
function analyzeProtocolPacket(protocolName, packet) {
  const p = (protocolName || '').toUpperCase();
  const analyzer = analyzers[p];
  if (!analyzer) {
    return {
      indicator: null,
      is_failed: false,
      frame_length: packet.frameLen || 0
    };
  }
  return analyzer(packet);
}

module.exports = {
  analyzers,
  analyzeProtocolPacket,
  analyzeDns,
  analyzeDnssec,
  analyzeHttp,
  analyzeSmtp,
  analyzeFtp,
  analyzeDhcp,
  analyzeSnmp
};
