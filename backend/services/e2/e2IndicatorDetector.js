/**
 * Engine E2: Monitoring Indicator Detector
 * Module 5: Objective Indicator Observation
 * Detects patterns such as repeated failures, error bursts, and latency spikes.
 *
 * CRITICAL ARCHITECTURAL BOUNDARY:
 * Strictly NO fault classification or fault severity levels (e.g., CRITICAL, HIGH).
 * E2 only records factual monitoring observations and supporting packet references.
 * Fault diagnosis and rule classification belong exclusively to Engine E4.
 */

function detectIndicators(packets, metricsSummary) {
  const indicators = [];
  if (!packets || packets.length === 0) return indicators;

  // 1. Group failures by protocol and detect protocol anomalies
  const protocolFailures = {};
  const consecutiveFailures = {};

  for (let i = 0; i < packets.length; i++) {
    const pkt = packets[i];
    const proto = pkt.protocol || 'UNKNOWN';
    const analysis = pkt.analysis || {};
    const isFailed = analysis.is_failed || false;
    const indicatorTag = analysis.indicator;

    if (!protocolFailures[proto]) protocolFailures[proto] = [];
    if (!consecutiveFailures[proto]) consecutiveFailures[proto] = 0;

    if (isFailed) {
      protocolFailures[proto].push(pkt.pktNum);
      consecutiveFailures[proto]++;

      // Immediate specific protocol anomaly indicator
      if (indicatorTag) {
        indicators.push({
          indicator_code: indicatorTag,
          protocol: proto,
          description: `Observed ${proto} anomaly: ${indicatorTag} in packet #${pkt.pktNum}`,
          observed_value: 1,
          threshold: 1,
          supporting_packets: [pkt.pktNum],
          detected_at: pkt.timestamp || new Date().toISOString()
        });
      }
    } else {
      consecutiveFailures[proto] = 0;
    }
  }

  // 2. Detect repeated protocol failures
  for (const [proto, failedPackets] of Object.entries(protocolFailures)) {
    if (failedPackets.length >= 2) {
      indicators.push({
        indicator_code: `${proto}_REPEATED_FAILURES`,
        protocol: proto,
        description: `Observed ${failedPackets.length} failures for protocol ${proto}`,
        observed_value: failedPackets.length,
        threshold: 2,
        supporting_packets: failedPackets,
        detected_at: new Date().toISOString()
      });
    }
  }

  // 3. Detect high error rate indicator
  if (metricsSummary && metricsSummary.errorRate > 15.0) {
    indicators.push({
      indicator_code: 'HIGH_ERROR_RATE_INDICATOR',
      protocol: 'GLOBAL',
      description: `Observed aggregate error rate of ${metricsSummary.errorRate}% exceeding 15% threshold`,
      observed_value: metricsSummary.errorRate,
      threshold: 15.0,
      supporting_packets: packets.filter(p => p.analysis && p.analysis.is_failed).map(p => p.pktNum),
      detected_at: new Date().toISOString()
    });
  }

  // 4. Detect latency indicator
  if (metricsSummary && metricsSummary.maxLatencyMs > 500) {
    indicators.push({
      indicator_code: 'LATENCY_THRESHOLD_EXCEEDED',
      protocol: 'GLOBAL',
      description: `Observed maximum transaction latency of ${metricsSummary.maxLatencyMs}ms exceeding 500ms threshold`,
      observed_value: metricsSummary.maxLatencyMs,
      threshold: 500,
      supporting_packets: [],
      detected_at: new Date().toISOString()
    });
  }

  return indicators;
}

module.exports = { detectIndicators };
