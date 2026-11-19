/**
 * Engine E2: Protocol Monitoring Service
 * Orchestrates Modules 1 through 6:
 * 1. Parser & Input Validator
 * 2. Protocol Identification
 * 3. Protocol-Specific Analyzers (7 protocols)
 * 4. Real-time Metrics Calculation
 * 5. Monitoring Indicator Detection
 * 6. E1 Ingestion Forwarding
 *
 * CRITICAL ARCHITECTURAL BOUNDARY:
 * E2 -> E1 -> E4.
 * E2 strictly interacts with E1. E2 NEVER sends data directly to E4.
 */

const { parseLogFile } = require('./e2Parser');
const { analyzeProtocolPacket } = require('./analyzers');
const { calculateMetrics } = require('./e2MetricsEngine');
const { detectIndicators } = require('./e2IndicatorDetector');
const { storeInE1 } = require('./e2StorageClient');

class E2MonitoringService {
  /**
   * Complete monitoring pipeline for a log or PCAP file.
   * @param {string} filePath - Absolute path to log file or PCAP
   * @param {number} fileId - Registered file ID in E1
   * @param {object} [options] - Options (maxPackets, preferDirect, etc.)
   */
  async processFile(filePath, fileId, options = {}) {
    const startTime = Date.now();
    const maxPackets = options.maxPackets || 15;

    // 1 & 2: Parse and identify protocols
    const packets = parseLogFile(filePath, maxPackets);

    // 3: Run protocol-specific analyzers on all packets
    for (let i = 0; i < packets.length; i++) {
      const pkt = packets[i];
      pkt.analysis = analyzeProtocolPacket(pkt.protocol, pkt);
    }

    // 4: Calculate performance metrics
    const metricsSummary = calculateMetrics(packets, fileId);

    // 5: Detect monitoring indicators (factual observations, no fault classifications)
    const indicators = detectIndicators(packets, metricsSummary);

    // 6: Forward data to Engine E1 for persistence
    let storageResult = null;
    if (options.skipStorage !== true) {
      storageResult = await storeInE1(fileId, packets, metricsSummary, options);
    }

    const durationMs = Date.now() - startTime;

    return {
      fileId: Number(fileId),
      filePath,
      packetCount: packets.length,
      durationMs,
      metrics: {
        errorRate: metricsSummary.errorRate,
        packetCount: metricsSummary.packetCount,
        requestCount: metricsSummary.requestCount,
        responseCount: metricsSummary.responseCount,
        successCount: metricsSummary.successCount,
        failureCount: metricsSummary.failureCount,
        avgLatencyMs: metricsSummary.avgLatencyMs,
        maxLatencyMs: metricsSummary.maxLatencyMs,
        throughputBytesSec: metricsSummary.throughputBytesSec,
        protocolBreakdown: metricsSummary.protocolBreakdown
      },
      indicators,
      storageResult,
      status: 'MONITORED'
    };
  }

  /**
   * Analyzes an in-memory packet array without file I/O (for testing and stream processing).
   */
  analyzePackets(packets, fileId = 1) {
    for (let i = 0; i < packets.length; i++) {
      const pkt = packets[i];
      pkt.analysis = analyzeProtocolPacket(pkt.protocol, pkt);
    }
    const metrics = calculateMetrics(packets, fileId);
    const indicators = detectIndicators(packets, metrics);
    return {
      packets,
      metrics,
      indicators
    };
  }
}

const defaultMonitoringService = new E2MonitoringService();

module.exports = {
  E2MonitoringService,
  defaultMonitoringService
};
