/**
 * Engine E4: Protocol Fault Analysis Engine Test Suite
 * Tests all 6 algorithms and end-to-end integration:
 * 1. Algorithm A: Linear Search (Sequential rule matching)
 * 2. Algorithm B: Rule-Based Detection Engine (Expression evaluation)
 * 3. Algorithm C: HashMap (O(1) Rule indexing & diagnosis deduplication)
 * 4. Algorithm D: Merge Sort (O(n log n) divide-and-conquer severity prioritization)
 * 5. Algorithm E: Sliding Window Deque (Burst & anomaly frequency detection)
 * 6. Algorithm F: If-Else / Decision Tree Classification (Standardized root-cause mapping)
 * 7. Strict Architectural Boundary: E2 -> E1 -> E4 (No direct E4 -> E2 or E4 -> E5 calls)
 * 8. End-to-End Diagnosis Pipeline & file status transition to DIAGNOSED
 * 9. E4 HTTP API Endpoints (/api/e4/diagnose, /api/e4/diagnoses/:fileId, /api/e4/rules)
 */

const assert = require('assert');
const path = require('path');
const fs = require('fs');
const http = require('http');
const { app } = require('../server');
const { connectDatabase, closeConnection } = require('../config/database');
const {
  CaptureFile,
  LogRecord,
  ConnectionDetail,
  FaultDiagnosis,
  DiagnosisEvidence,
  FaultRule,
  getNextSequence
} = require('../models');

// E4 Algorithms
const {
  linearSearchAll,
  linearSearchFirst,
  linearSearchRulesByProtocol,
  evaluateRuleCondition,
  RuleHashMap,
  DiagnosisDeduplicationMap,
  mergeSort,
  SlidingWindowAnomalyDetector,
  classifyFault
} = require('../services/e4/algorithms');

const { defaultFaultAnalysisService } = require('../services/e4/e4FaultAnalysisService');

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

async function runE4Tests() {
  console.log('================================================================');
  console.log('   ENGINE E4: PROTOCOL FAULT ANALYSIS ENGINE VERIFICATION SUITE ');
  console.log('================================================================\n');

  let passed = 0;
  let failed = 0;

  try {
    await connectDatabase();
    console.log('[E4 Test] Connected to MongoDB Compass.');

    // Start Express test server
    await new Promise(resolve => {
      server = app.listen(0, '127.0.0.1', () => {
        const port = server.address().port;
        baseUrl = `http://127.0.0.1:${port}`;
        console.log(`[E4 Test] Test HTTP server listening on ${baseUrl}\n`);
        resolve();
      });
    });

    // -------------------------------------------------------------------------
    // TEST 1: Algorithm A - Linear Search
    // -------------------------------------------------------------------------
    try {
      console.log('Test 1: Algorithm A - Linear Search (Sequential Rule Matching)...');
      const testRules = [
        { rule_id: 1, protocol: 'HTTP', rule_name: 'HTTP 5xx Server Error' },
        { rule_id: 2, protocol: 'DNS', rule_name: 'DNS Resolution Failure' },
        { rule_id: 3, protocol: 'FTP', rule_name: 'FTP Auth Failure' },
        { rule_id: 4, protocol: 'HTTP', rule_name: 'HTTP Slow Response' }
      ];

      const httpRules = linearSearchRulesByProtocol(testRules, 'HTTP');
      assert.strictEqual(httpRules.length, 2);
      assert.strictEqual(httpRules[0].rule_id, 1);
      assert.strictEqual(httpRules[1].rule_id, 4);

      const firstDns = linearSearchFirst(testRules, r => r.protocol === 'DNS');
      assert.strictEqual(firstDns.rule_id, 2);

      const nonExistent = linearSearchFirst(testRules, r => r.protocol === 'BGP');
      assert.strictEqual(nonExistent, null);

      console.log('  PASSED: Algorithm A linear search correctly retrieves sequential matches.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 1:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 2: Algorithm B - Rule-Based Detection Engine
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 2: Algorithm B - Rule-Based Detection Engine (Expression Evaluator)...');

      // 2.1 IN Operator test
      const dnsContext = { details: { response_code: 'NXDOMAIN', is_response: true, answer_count: 0 } };
      const condIn = "response_code IN ('NXDOMAIN', 'SERVFAIL') OR (is_response = true AND answer_count = 0)";
      assert.strictEqual(evaluateRuleCondition(condIn, dnsContext), true);

      // 2.2 Comparison operators
      const httpContextPass = { details: { status_code: 502 } };
      const httpContextFail = { details: { status_code: 200 } };
      const condHttp = 'status_code >= 500 AND status_code < 600';
      assert.strictEqual(evaluateRuleCondition(condHttp, httpContextPass), true);
      assert.strictEqual(evaluateRuleCondition(condHttp, httpContextFail), false);

      // 2.3 Equality and Inequality operators
      const ftpContext = { details: { reply_code: 530 } };
      assert.strictEqual(evaluateRuleCondition('reply_code = 530', ftpContext), true);
      assert.strictEqual(evaluateRuleCondition('reply_code != 200', ftpContext), true);

      // 2.4 IS NULL and Compound logic
      const dhcpContext = { details: { message_type: 'NAK', assigned_ip: null } };
      const condDhcp = "message_type = 'NAK' OR (message_type = 'DISCOVER' AND assigned_ip IS NULL)";
      assert.strictEqual(evaluateRuleCondition(condDhcp, dhcpContext), true);

      console.log('  PASSED: Algorithm B correctly evaluates IN, comparisons, equality, null, and AND/OR.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 2:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 3: Algorithm C - HashMap (Fast Rule Lookup & Deduplication)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 3: Algorithm C - HashMap (O(1) Rule Indexing & Diagnosis Deduplication)...');

      // 3.1 RuleHashMap test
      const ruleMap = new RuleHashMap();
      ruleMap.indexRules([
        { rule_id: 10, protocol: 'HTTP', protocol_id: 1, rule_name: 'Rule HTTP' },
        { rule_id: 20, protocol: 'DNS', protocol_id: 3, rule_name: 'Rule DNS' }
      ]);
      assert.strictEqual(ruleMap.size, 2);
      assert.strictEqual(ruleMap.getRuleById(10).rule_name, 'Rule HTTP');
      assert.strictEqual(ruleMap.getRulesByProtocol('DNS')[0].rule_id, 20);
      assert.strictEqual(ruleMap.getRulesByProtocol(1)[0].rule_id, 10);

      // 3.2 DiagnosisDeduplicationMap test
      const dedupMap = new DiagnosisDeduplicationMap();
      const diag1 = {
        fault_name: 'DNS_SERVER_DOWN',
        protocol_id: 3,
        source_ip: '10.0.0.1',
        destination_ip: '8.8.8.8',
        severity: 'HIGH'
      };
      dedupMap.addOrMerge(diag1, 101);
      dedupMap.addOrMerge(diag1, 102);
      dedupMap.addOrMerge(diag1, 103);

      const consolidated = dedupMap.toArray();
      assert.strictEqual(consolidated.length, 1, 'Should consolidate repeated occurrences into 1 diagnosis');
      assert.strictEqual(consolidated[0].occurrence_count, 3);
      assert.deepStrictEqual(consolidated[0].evidence_log_ids, [101, 102, 103]);

      console.log('  PASSED: Algorithm C HashMap delivers O(1) rule indexing and diagnosis deduplication.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 3:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 4: Algorithm D - Merge Sort (Diagnosis Prioritization)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 4: Algorithm D - Merge Sort (O(n log n) Diagnosis Prioritization)...');
      const unsortedDiagnoses = [
        { fault_name: 'INFO_ALERT', severity: 'INFO', occurrence_count: 1 },
        { fault_name: 'LOW_ALERT', severity: 'LOW', occurrence_count: 5 },
        { fault_name: 'CRITICAL_FAULT', severity: 'CRITICAL', occurrence_count: 2 },
        { fault_name: 'HIGH_FAULT', severity: 'HIGH', occurrence_count: 10 },
        { fault_name: 'MEDIUM_FAULT', severity: 'MEDIUM', occurrence_count: 1 }
      ];

      const sorted = mergeSort(unsortedDiagnoses);
      assert.strictEqual(sorted.length, 5);
      assert.strictEqual(sorted[0].severity, 'CRITICAL', 'CRITICAL must be ranked #1');
      assert.strictEqual(sorted[1].severity, 'HIGH', 'HIGH must be ranked #2');
      assert.strictEqual(sorted[2].severity, 'MEDIUM', 'MEDIUM must be ranked #3');
      assert.strictEqual(sorted[3].severity, 'LOW', 'LOW must be ranked #4');
      assert.strictEqual(sorted[4].severity, 'INFO', 'INFO must be ranked #5');

      // Tie-breaker verification (same severity, higher evidence/occurrences first)
      const tieList = [
        { fault_name: 'HIGH_LOW_COUNT', severity: 'HIGH', occurrence_count: 2 },
        { fault_name: 'HIGH_HIGH_COUNT', severity: 'HIGH', occurrence_count: 50 }
      ];
      const tieSorted = mergeSort(tieList);
      assert.strictEqual(tieSorted[0].fault_name, 'HIGH_HIGH_COUNT');

      console.log('  PASSED: Algorithm D Merge Sort accurately prioritizes diagnoses by severity and evidence.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 4:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 5: Algorithm E - Sliding Window Deque (Burst & Anomaly Detection)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 5: Algorithm E - Sliding Window Deque (Burst & Anomaly Detection)...');
      const detector = new SlidingWindowAnomalyDetector(3000, 3); // 3000ms window, 3 errors = burst

      const baseTime = new Date('2026-11-19T10:00:00.000Z').getTime();

      // Event 1 at 0ms
      const burst1 = detector.addEvent({ timestamp: new Date(baseTime).toISOString(), logId: 1, isError: true });
      assert.strictEqual(burst1, null, '1 error should not trigger burst');

      // Event 2 at 1000ms
      const burst2 = detector.addEvent({ timestamp: new Date(baseTime + 1000).toISOString(), logId: 2, isError: true });
      assert.strictEqual(burst2, null, '2 errors should not trigger burst');

      // Event 3 at 2000ms (3 errors within 2000ms <= 3000ms window -> BURST!)
      const burst3 = detector.addEvent({ timestamp: new Date(baseTime + 2000).toISOString(), logId: 3, isError: true });
      assert(burst3, '3 errors within 3000ms MUST trigger burst');
      assert.strictEqual(burst3.anomaly_type, 'ERROR_BURST');
      assert.strictEqual(burst3.count_in_window, 3);
      assert.deepStrictEqual(burst3.supporting_log_ids, [1, 2, 3]);

      // Event 4 at 10000ms (window has slid forward; events 1,2,3 should be evicted)
      const burst4 = detector.addEvent({ timestamp: new Date(baseTime + 10000).toISOString(), logId: 4, isError: true });
      assert.strictEqual(burst4, null, 'Expired window events evicted; count reset to 1');

      console.log('  PASSED: Algorithm E Sliding Window Deque correctly detects anomaly bursts and evicts in O(1).');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 5:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 6: Algorithm F - If-Else Decision Tree Classifier
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 6: Algorithm F - If-Else / Decision Tree Classification...');

      // 6.1 DNS Classification
      const dnsClass = classifyFault('DNS', { rule_id: 1 }, { details: { response_code: 'SERVFAIL' } }, true);
      assert.strictEqual(dnsClass.fault_name, 'DNS_SERVER_DOWN');
      assert.strictEqual(dnsClass.severity, 'CRITICAL');
      assert(dnsClass.root_cause.length > 0);
      assert(dnsClass.recommended_action.length > 0);

      // 6.2 HTTP Classification
      const httpClass = classifyFault('HTTP', { rule_id: 2 }, { details: { status_code: 500 } }, false);
      assert.strictEqual(httpClass.fault_name, 'HTTP_SERVER_ERROR');
      assert.strictEqual(httpClass.severity, 'HIGH');

      // 6.3 FTP Classification
      const ftpClass = classifyFault('FTP', { rule_id: 4 }, { details: { reply_code: 530 } }, false);
      assert.strictEqual(ftpClass.fault_name, 'FTP_AUTHENTICATION_FAILURE');

      // 6.4 DHCP Classification
      const dhcpClass = classifyFault('DHCP', { rule_id: 3 }, { details: { message_type: 'NAK' } }, false);
      assert.strictEqual(dhcpClass.fault_name, 'DHCP_SCOPE_EXHAUSTION');
      assert.strictEqual(dhcpClass.severity, 'CRITICAL');

      console.log('  PASSED: Algorithm F maps protocol anomalies to canonical fault types with actions.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 6:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 7: Strict Architectural Boundary Check (E2 -> E1 -> E4)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 7: Strict Architectural Boundary Check (E4 retrieves only from E1)...');
      const e4Dir = path.resolve(__dirname, '../services/e4');
      const files = fs.readdirSync(e4Dir).filter(f => f.endsWith('.js'));

      let directE2orE5CallFound = false;
      for (const file of files) {
        const content = fs.readFileSync(path.join(e4Dir, file), 'utf8');
        if (content.includes('/api/e2') || content.includes('/api/e5')) {
          directE2orE5CallFound = true;
          break;
        }
      }

      assert.strictEqual(directE2orE5CallFound, false, 'E4 services must NOT have direct calls to E2 or E5');
      console.log('  PASSED: Zero E4 -> E2/E5 references confirmed. Strict E2 -> E1 -> E4 boundary preserved.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 7:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 8: Full End-to-End E4 Diagnosis Pipeline & Status Transition
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 8: Full End-to-End E4 Diagnosis Pipeline on File #1...');

      // Ensure capture file #1 exists
      let cap = await CaptureFile.findOne({ file_id: 1 });
      if (!cap) {
        cap = await CaptureFile.create({
          file_id: 1,
          user_id: 1,
          file_name: 'test_diagnosis.pcap',
          file_type: 'pcap',
          file_size: 1024,
          processing_status: 'MONITORED'
        });
      }

      const result = await defaultFaultAnalysisService.diagnoseFile(1, { preferDirect: true });
      assert.strictEqual(result.fileId, 1);
      assert.strictEqual(result.status, 'DIAGNOSED');
      assert(result.durationMs >= 0);

      // Verify CaptureFile processing_status is DIAGNOSED
      const updatedCap = await CaptureFile.findOne({ file_id: 1 });
      assert.strictEqual(updatedCap.processing_status, 'DIAGNOSED', 'CaptureFile status must advance to DIAGNOSED');

      // 8b. Inject a real fault record and verify fault diagnosis + evidence linkage
      const { LogIngestionService } = require('../services');
      const ingestedFault = await LogIngestionService.ingestCompleteLogEntry({
        file_id: 1,
        protocol_name: 'DNS',
        timestamp: new Date(),
        event_type: 'DNS_QUERY',
        log_data: 'DNS NXDOMAIN query failure',
        connection_data: { source_ip: '10.0.0.99', destination_ip: '8.8.8.8', source_port: 53123, destination_port: 53, protocol_type: 'UDP' },
        protocol_details: { query_name: 'nonexistent.wirednet.local', response_code: 'NXDOMAIN', is_response: true, answer_count: 0 }
      });

      const faultResult = await defaultFaultAnalysisService.diagnoseFile(1, { preferDirect: true });
      assert(faultResult.diagnosesCount >= 1, 'Should detect at least 1 diagnosis for NXDOMAIN');
      const dnsDiag = faultResult.diagnoses.find(d => d.fault_name.includes('DNS'));
      assert(dnsDiag, 'Should find DNS fault diagnosis');
      assert(dnsDiag.evidence_log_ids.includes(ingestedFault.log_id), 'Should link supporting evidence log ID');

      console.log(`  PASSED: E4 successfully diagnosed faults (${faultResult.diagnosesCount} generated), linked evidence, and set status to DIAGNOSED.`);
      passed++;
    } catch (err) {
      console.error('  FAILED Test 8:', err.message);
      failed++;
    }

    // -------------------------------------------------------------------------
    // TEST 9: E4 HTTP API Endpoints (/api/e4/diagnose, /api/e4/rules, etc.)
    // -------------------------------------------------------------------------
    try {
      console.log('\nTest 9: E4 HTTP API Endpoints...');

      // 9.1 GET /api/e4/rules
      const rulesRes = await makeRequest('GET', '/api/e4/rules');
      assert.strictEqual(rulesRes.status, 200);
      assert(rulesRes.body.data.count >= 7, 'Should retrieve at least 7 baseline rules');

      // 9.2 POST /api/e4/diagnose
      const diagRes = await makeRequest('POST', '/api/e4/diagnose', {
        file_id: 1,
        options: { preferDirect: true }
      });
      assert.strictEqual(diagRes.status, 200);
      assert.strictEqual(diagRes.body.status, 'DIAGNOSED');
      assert.strictEqual(diagRes.body.data.fileId, 1);

      // 9.3 GET /api/e4/diagnoses/1
      const queryRes = await makeRequest('GET', '/api/e4/diagnoses/1');
      assert.strictEqual(queryRes.status, 200);
      assert.strictEqual(queryRes.body.data.fileId, 1);

      console.log('  PASSED: E4 HTTP API endpoints operate correctly.');
      passed++;
    } catch (err) {
      console.error('  FAILED Test 9:', err.message);
      failed++;
    }

  } catch (globalErr) {
    console.error('FATAL TEST ERROR:', globalErr);
  } finally {
    if (server) {
      await new Promise(r => server.close(r));
      console.log('\n[E4 Test] HTTP server closed.');
    }
    await closeConnection();
    console.log('[E4 Test] MongoDB connection closed.');
  }

  console.log('\n================================================================');
  console.log(`   ENGINE E4 TEST SUMMARY: ${passed} PASSED, ${failed} FAILED `);
  console.log('================================================================');

  if (failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  runE4Tests();
}

module.exports = { runE4Tests };
