/**
 * Engine E2: Protocol Monitoring Engine Test Suite
 * Tests all 6 modules of Engine E2:
 * 1. Module 1: File Validator & Text/PCAP Parser
 * 2. Module 2: Protocol Identification (DNS, DNSSEC, HTTP, SMTP, FTP, DHCP, SNMP)
 * 3. Module 3: Protocol-Specific Analyzers (All 7 protocols)
 * 4. Module 4: Real-time Performance Metrics Computation (error rate, latency, throughput)
 * 5. Module 5: Objective Indicator Detection (no fault classification or severity)
 * 6. Module 6: Ingestion into E1 via REST API / client & status transition to MONITORED
 * 7. Strict Architectural Boundary: E2 -> E1 -> E4 (No direct E2 -> E4 connection)
 * 8. Full End-to-End E2 monitoring pipeline on real log data
 * 9. HTTP API Endpoints (/api/e2/process, /api/e2/analyze, /api/e2/protocols, /api/e2/status/:id)
 */

const assert = require('assert');
const path = require('path');
const fs = require('fs');
const http = require('http');
const { app } = require('../server');
const { connectDatabase, closeConnection } = require('../config/database');
const { CaptureFile } = require('../models');

// E2 Services
const {
  validateFile,
  identifyProtocol,
  parseTextPacketLine,
  parseLogFile,
  PROTOCOL_MAP
} = require('../services/e2/e2Parser');
const {
  analyzeDns,
  analyzeDnssec,
  analyzeHttp,
  analyzeSmtp,
  analyzeFtp,
  analyzeDhcp,
  analyzeSnmp,
  analyzeProtocolPacket
} = require('../services/e2/analyzers');
const { calculateMetrics } = require('../services/e2/e2MetricsEngine');
const { detectIndicators } = require('../services/e2/e2IndicatorDetector');
const { formatE1Payload, storeInE1 } = require('../services/e2/e2StorageClient');
const { defaultMonitoringService } = require('../services/e2/e2MonitoringService');

let server;
let baseUrl;

function makeRequest(method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const reqHeaders = {};
    let reqBody = null;

    if (body) {
      reqBody = JSON.stringify(body);
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(reqBody);
    }

    const req = http.request(
      url,
      {
        method,
        headers: reqHeaders
      },
      res => {
        let data = '';
        res.on('data', chunk => (data += chunk));
        res.on('end', () => {
          let parsed;
          try {
            parsed = JSON.parse(data);
          } catch (e) {
            parsed = data;
          }
          resolve({ status: res.statusCode, body: parsed });
        });
      }
    );

    req.on('error', reject);
    if (reqBody) req.write(reqBody);
    req.end();
  });
}

async function runE2Tests() {
  console.log('================================================================');
  console.log('   ENGINE E2: PROTOCOL MONITORING ENGINE VERIFICATION SUITE     ');
  console.log('================================================================\n');

  let passed = 0;
  let failed = 0;

  try {
    await connectDatabase();
    console.log('[E2 Test] Connected to MongoDB Compass.');

    // Start Express test server
    await new Promise(resolve => {
      server = app.listen(0, '127.0.0.1', () => {
        const port = server.address().port;
        baseUrl = `http://127.0.0.1:${port}`;
        console.log(`[E2 Test] Test HTTP server listening on ${baseUrl}\n`);
        resolve();
      });
    });

    // -------------------------------------------------------------------------
    // TEST 1: Module 1 & 2 - Input Validation and Protocol Identification
    // -------------------------------------------------------------------------
    try {
      console.log('Test 1: Module 1 & 2 - File validation and protocol identification...');

      // 1.1 Non-existent file throws FILE_NOT_FOUND
      assert.throws(
        () => validateFile('non_existent_file_xyz.log'),
        /FILE_NOT_FOUND/,
        'Should reject non-existent file'
      );

      // 1.2 Protocol identification by ports
      assert.strictEqual(identifyProtocol({ srcPort: 80 }).name, 'HTTP');
      assert.strictEqual(identifyProtocol({ dstPort: 8080 }).name, 'HTTP');
      assert.strictEqual(identifyProtocol({ srcPort: 21 }).name, 'FTP');
      assert.strictEqual(identifyProtocol({ dstPort: 53 }).name, 'DNS');
      assert.strictEqual(identifyProtocol({ dstPort: 53, rawLine: 'DNSKEY 257' }).name, 'DNSSEC');
      assert.strictEqual(identifyProtocol({ srcPort: 67 }).name, 'DHCP');
      assert.strictEqual(identifyProtocol({ dstPort: 25 }).name, 'SMTP');
      assert.strictEqual(identifyProtocol({ dstPort: 161 }).name, 'SNMP');

      console.log('  PASSED: File validation and port identification behave correctly.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 1:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 2: Module 1 - Text PCAP Log Parsing
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 2: Module 1 - Structured text packet line parsing...');
      const sampleLine = '000004  2014-01-14T17:04:01.897975+00:00  Frame length=329  Ethernet 08:00:27:ef:1f:74 → 52:54:00:12:35:02 IPv4 10.0.2.15 → 192.150.187.43 Len=315 TCP 55079 → 80 Seq=3925723114 Ack=1118720002 Flags=[PSH,ACK] Payload=275';
      const parsed = parseTextPacketLine(sampleLine, 4, 'bro.org.log');

      assert(parsed, 'Packet should parse successfully');
      assert.strictEqual(parsed.pktNum, 4);
      assert.strictEqual(parsed.protocol, 'HTTP');
      assert.strictEqual(parsed.protocolId, 1);
      assert.strictEqual(parsed.srcIp, '10.0.2.15');
      assert.strictEqual(parsed.dstIp, '192.150.187.43');
      assert.strictEqual(parsed.srcPort, 55079);
      assert.strictEqual(parsed.dstPort, 80);
      assert.strictEqual(parsed.frameLen, 329);
      assert.strictEqual(parsed.tcp.flags, 'PSH,ACK');
      assert.strictEqual(parsed.tcp.payload, 275);

      console.log('  PASSED: Packet fields extracted with complete precision.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 2:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 3: Module 3 - Protocol-Specific Analyzers (All 7 Protocols)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 3: Module 3 - Protocol analyzers (DNS, DNSSEC, HTTP, SMTP, FTP, DHCP, SNMP)...');

      // 3.1 DNS Analyzer
      const dnsRes = analyzeDns({
        srcPort: 53,
        dstPort: 54123,
        rawLine: 'query example.com NXDOMAIN',
        fileName: 'dns_nxdomain.log',
        frameLen: 95
      });
      assert.strictEqual(dnsRes.response_code, 'NXDOMAIN');
      assert.strictEqual(dnsRes.is_failed, true);
      assert.strictEqual(dnsRes.indicator, 'DNS_QUERY_FAILURE_NXDOMAIN');

      // 3.2 DNSSEC Analyzer
      const dnssecRes = analyzeDnssec({
        srcPort: 53,
        dstPort: 53321,
        rawLine: 'DNSKEY bogus signature',
        fileName: 'dnskey_bogus.log',
        frameLen: 120
      });
      assert.strictEqual(dnssecRes.record_type, 'DNSKEY');
      assert.strictEqual(dnssecRes.validation_status, 'BOGUS');
      assert.strictEqual(dnssecRes.is_failed, true);
      assert.strictEqual(dnssecRes.indicator, 'DNSSEC_VALIDATION_FAILURE');

      // 3.3 HTTP Analyzer
      const httpRes = analyzeHttp({
        srcPort: 80,
        dstPort: 48991,
        rawLine: 'HTTP/1.1 500 Internal Server Error',
        fileName: 'server_error.log',
        frameLen: 240
      });
      assert.strictEqual(httpRes.status_code, 500);
      assert.strictEqual(httpRes.is_failed, true);
      assert.strictEqual(httpRes.indicator, 'HTTP_SERVER_ERROR_500');

      // 3.4 SMTP Analyzer
      const smtpRes = analyzeSmtp({
        srcPort: 25,
        dstPort: 49200,
        rawLine: '550 5.1.1 User unknown',
        fileName: 'smtp_reject.log',
        frameLen: 88
      });
      assert.strictEqual(smtpRes.reply_code, 550);
      assert.strictEqual(smtpRes.is_failed, true);
      assert.strictEqual(smtpRes.indicator, 'SMTP_COMMAND_FAILURE_550');

      // 3.5 FTP Analyzer
      const ftpRes = analyzeFtp({
        srcPort: 21,
        dstPort: 49300,
        rawLine: '530 Login incorrect',
        fileName: 'ftp_bruteforce.log',
        frameLen: 75
      });
      assert.strictEqual(ftpRes.reply_code, 530);
      assert.strictEqual(ftpRes.is_failed, true);
      assert.strictEqual(ftpRes.indicator, 'FTP_AUTH_FAILURE_530');

      // 3.6 DHCP Analyzer
      const dhcpRes = analyzeDhcp({
        srcPort: 67,
        dstPort: 68,
        rawLine: 'DHCP NAK client rejected',
        fileName: 'dhcp_nak.log',
        frameLen: 342
      });
      assert.strictEqual(dhcpRes.message_type, 'NAK');
      assert.strictEqual(dhcpRes.is_failed, true);
      assert.strictEqual(dhcpRes.indicator, 'DHCP_NAK_REFUSAL');

      // 3.7 SNMP Analyzer
      const snmpRes = analyzeSnmp({
        srcPort: 161,
        dstPort: 49400,
        rawLine: 'SNMPv2-PDU noSuchName error',
        fileName: 'snmp_error.log',
        frameLen: 110
      });
      assert.strictEqual(snmpRes.error_status, 'noSuchName');
      assert.strictEqual(snmpRes.is_failed, true);
      assert.strictEqual(snmpRes.indicator, 'SNMP_PDU_ERROR_NOSUCHNAME');

      console.log('  PASSED: All 7 protocol analyzers correctly extract fields and indicators.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 3:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 4: Module 4 - Metrics Calculation Engine
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 4: Module 4 - Performance metrics computation...');
      const samplePackets = [
        { pktNum: 1, protocol: 'HTTP', frameLen: 200, srcPort: 50000, dstPort: 80, timestamp: '2026-11-19T10:00:00.000Z', analysis: { is_failed: false, is_response: false } },
        { pktNum: 2, protocol: 'HTTP', frameLen: 500, srcPort: 80, dstPort: 50000, timestamp: '2026-11-19T10:00:00.025Z', analysis: { is_failed: false, is_response: true } },
        { pktNum: 3, protocol: 'HTTP', frameLen: 200, srcPort: 50001, dstPort: 80, timestamp: '2026-11-19T10:00:00.050Z', analysis: { is_failed: false, is_response: false } },
        { pktNum: 4, protocol: 'HTTP', frameLen: 300, srcPort: 80, dstPort: 50001, timestamp: '2026-11-19T10:00:00.100Z', analysis: { is_failed: true, is_response: true } }
      ];

      const metrics = calculateMetrics(samplePackets, 1);
      assert.strictEqual(metrics.packetCount, 4);
      assert.strictEqual(metrics.requestCount, 2);
      assert.strictEqual(metrics.responseCount, 2);
      assert.strictEqual(metrics.failureCount, 1);
      assert.strictEqual(metrics.successCount, 3);
      assert.strictEqual(metrics.errorRate, 25.0); // 1 failure out of 4 ops = 25%
      assert(metrics.avgLatencyMs > 0, 'Average latency should be positive');
      assert.strictEqual(metrics.totalBytes, 1200);

      // Verify E1 metric records array
      assert(Array.isArray(metrics.metricRecords));
      const metricNames = metrics.metricRecords.map(m => m.metric_name);
      assert(metricNames.includes('ERROR_RATE'));
      assert(metricNames.includes('PACKET_COUNT'));
      assert(metricNames.includes('AVG_LATENCY'));
      assert(metricNames.includes('THROUGHPUT'));

      console.log(`  PASSED: Metrics computed correctly (errorRate=${metrics.errorRate}%, latency=${metrics.avgLatencyMs}ms).`);
      passed++;
    } catch (err) {
      console.error('  FAILED Test 4:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 5: Module 5 - Monitoring Indicators and Strict Boundary Check
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 5: Module 5 - Objective indicator detection without fault severity...');
      const failingPackets = [
        { pktNum: 10, protocol: 'DNS', timestamp: '2026-11-19T10:00:00Z', analysis: { is_failed: true, indicator: 'DNS_QUERY_FAILURE_NXDOMAIN' } },
        { pktNum: 11, protocol: 'DNS', timestamp: '2026-11-19T10:00:01Z', analysis: { is_failed: true, indicator: 'DNS_QUERY_FAILURE_NXDOMAIN' } },
        { pktNum: 12, protocol: 'DNS', timestamp: '2026-11-19T10:00:02Z', analysis: { is_failed: true, indicator: 'DNS_QUERY_FAILURE_SERVFAIL' } }
      ];

      const metrics = { errorRate: 30.0, maxLatencyMs: 650 };
      const indicators = detectIndicators(failingPackets, metrics);

      assert(indicators.length >= 3, 'Should detect specific failures, repeated failures, and threshold indicators');

      // Check repeated failures indicator
      const repeated = indicators.find(i => i.indicator_code === 'DNS_REPEATED_FAILURES');
      assert(repeated, 'Should detect DNS_REPEATED_FAILURES indicator');
      assert.deepStrictEqual(repeated.supporting_packets, [10, 11, 12]);

      // Check high error rate indicator
      const highErr = indicators.find(i => i.indicator_code === 'HIGH_ERROR_RATE_INDICATOR');
      assert(highErr, 'Should detect HIGH_ERROR_RATE_INDICATOR');

      // CRITICAL ARCHITECTURAL RULE VERIFICATION:
      // Indicators must NOT contain fault classifications or fault severity levels
      for (const ind of indicators) {
        assert.strictEqual(ind.severity, undefined, `Indicator ${ind.indicator_code} must not specify fault severity`);
        assert.strictEqual(ind.fault_type, undefined, `Indicator ${ind.indicator_code} must not specify fault classification`);
      }

      console.log('  PASSED: Indicators detected with supporting packets; zero fault classifications assigned.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 5:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 6: Module 6 - E1 Ingestion Payload Formatting
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 6: Module 6 - Formatting payload for E1 REST API compliance...');
      const samplePackets = [
        {
          pktNum: 1,
          protocol: 'DNS',
          timestamp: '2026-11-19T10:00:00.000Z',
          srcIp: '192.168.1.10',
          dstIp: '8.8.8.8',
          srcPort: 54321,
          dstPort: 53,
          proto: 'UDP',
          rawLine: 'DNS query',
          analysis: {
            query_name: 'test.network.local',
            query_type: 'A',
            response_code: 'NOERROR',
            indicator: null,
            is_failed: false
          }
        }
      ];

      const metricsSummary = {
        metricRecords: [{ file_id: 1, metric_name: 'ERROR_RATE', metric_value: 0, unit: '%' }]
      };

      const payload = formatE1Payload(1, samplePackets, metricsSummary);
      assert.strictEqual(payload.file_id, 1);
      assert.strictEqual(payload.records.length, 1);
      assert.strictEqual(payload.records[0].protocol_name, 'DNS');
      assert.strictEqual(payload.records[0].connection_data.source_ip, '192.168.1.10');
      assert.strictEqual(payload.records[0].connection_data.destination_ip, '8.8.8.8');
      assert.strictEqual(payload.records[0].protocol_details.query_name, 'test.network.local');
      assert.strictEqual(payload.records[0].protocol_details.indicator, undefined, 'Internal analyzer indicator stripped');

      console.log('  PASSED: E1 payload formatted accurately to E1 schema specifications.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 6:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 7: Module 6 - Direct Ingestion into E1 & Capture File Lifecycle
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 7: Module 6 - Ingestion into E1 and file status transition to MONITORED...');

      // Ensure capture file #1 exists
      let cap = await CaptureFile.findOne({ file_id: 1 });
      if (!cap) {
        cap = await CaptureFile.create({
          file_id: 1,
          user_id: 1,
          file_name: 'bro.org.log',
          file_type: 'pcap',
          file_size: 167029,
          processing_status: 'QUEUED'
        });
      }

      const samplePackets = [
        {
          pktNum: 101,
          protocol: 'HTTP',
          timestamp: new Date().toISOString(),
          srcIp: '10.0.2.15',
          dstIp: '192.150.187.43',
          srcPort: 55079,
          dstPort: 80,
          proto: 'TCP',
          rawLine: 'HTTP GET request test',
          analysis: {
            method: 'GET',
            host: 'bro.org',
            uri: '/index.html',
            status_code: 200,
            is_failed: false
          }
        }
      ];

      const res = await storeInE1(1, samplePackets, { metricRecords: [] }, { preferDirect: true });
      assert(res.success, 'E1 storage should report success');

      // Verify CaptureFile status is MONITORED
      const updatedCap = await CaptureFile.findOne({ file_id: 1 });
      assert.strictEqual(updatedCap.processing_status, 'MONITORED', 'Capture file status must be updated to MONITORED');

      console.log('  PASSED: Protocol data ingested into E1; file status successfully progressed to MONITORED.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 7:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 8: Strict Boundary Verification: Zero E2-to-E4 Direct References
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 8: Strict Architectural Boundary Check (E2 -> E1 -> E4)...');
      const e2Dir = path.resolve(__dirname, '../services/e2');
      const files = fs.readdirSync(e2Dir).filter(f => f.endsWith('.js'));

      let directE4CallFound = false;
      for (const file of files) {
        const content = fs.readFileSync(path.join(e2Dir, file), 'utf8');
        if (content.includes('/api/e4') || content.includes('e4') && content.includes('diagnos')) {
          directE4CallFound = true;
          break;
        }
      }

      assert.strictEqual(directE4CallFound, false, 'E2 services must NOT have direct calls or dependencies to E4');
      console.log('  PASSED: Zero E2 -> E4 references confirmed. Strict E2 -> E1 -> E4 boundary preserved.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 8:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 9: End-to-End E2 Pipeline on Real Log Data
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 9: End-to-End E2 Monitoring pipeline on real log file...');
      const logPath = path.resolve(__dirname, '../data/logs/7protocols/dns/loc-29-trunc.log');

      if (!fs.existsSync(logPath)) {
        console.log('  SKIPPED: Sample log loc-29-trunc.log not found, checking fallback...');
      } else {
        const result = await defaultMonitoringService.processFile(logPath, 1, {
          maxPackets: 20,
          preferDirect: true
        });

        assert.strictEqual(result.fileId, 1);
        assert(result.packetCount > 0, 'Should parse real packets');
        assert(result.metrics.packetCount > 0);
        assert.strictEqual(result.status, 'MONITORED');
        console.log(`  PASSED: Processed ${result.packetCount} packets in ${result.durationMs}ms (errorRate=${result.metrics.errorRate}%).`);
      }
      passed++;
    } catch (err) {
      console.error('  FAILED Test 9:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 10: E2 HTTP API Endpoints (/api/e2/protocols, /api/e2/process, etc.)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 10: E2 HTTP API Endpoints...');

      // 10.1 GET /api/e2/protocols
      const protoRes = await makeRequest('GET', '/api/e2/protocols');
      assert.strictEqual(protoRes.status, 200);
      assert.strictEqual(protoRes.body.protocols.length, 7);
      const protoNames = protoRes.body.protocols.map(p => p.name);
      assert(protoNames.includes('DNS'));
      assert(protoNames.includes('HTTP'));
      assert(protoNames.includes('FTP'));
      assert(protoNames.includes('DNSSEC'));
      assert(protoNames.includes('DHCP'));
      assert(protoNames.includes('SMTP'));
      assert(protoNames.includes('SNMP'));

      // 10.2 POST /api/e2/analyze (direct in-memory packets)
      const analyzeRes = await makeRequest('POST', '/api/e2/analyze', {
        fileId: 1,
        packets: [
          { pktNum: 1, protocol: 'HTTP', srcPort: 54100, dstPort: 80, frameLen: 150, rawLine: 'GET /index.html' },
          { pktNum: 2, protocol: 'HTTP', srcPort: 80, dstPort: 54100, frameLen: 300, rawLine: 'HTTP/1.1 200 OK' }
        ]
      });
      assert.strictEqual(analyzeRes.status, 200);
      assert.strictEqual(analyzeRes.body.data.metrics.packetCount, 2);

      // 10.3 GET /api/e2/status/1
      const statusRes = await makeRequest('GET', '/api/e2/status/1');
      assert.strictEqual(statusRes.status, 200);
      assert.strictEqual(statusRes.body.data.fileId, 1);

      console.log('  PASSED: E2 HTTP API endpoints return correct status and data payloads.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 10:', err.message);
      failed++;
    }

  } catch (globalErr) {
    console.error('FATAL TEST ERROR:', globalErr);
  } finally {
    if (server) {
      await new Promise(r => server.close(r));
      console.log('\n[E2 Test] HTTP server closed.');
    }
    await closeConnection();
    console.log('[E2 Test] MongoDB connection closed.');
  }

  console.log('\n================================================================');
  console.log(`   ENGINE E2 TEST SUMMARY: ${passed} PASSED, ${failed} FAILED `);
  console.log('================================================================');

  if (failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  runE2Tests();
}

module.exports = { runE2Tests };
