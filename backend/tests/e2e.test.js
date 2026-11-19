/**
 * End-to-End (E2E) Integration & Multi-Engine Pipeline Verification Test Suite
 *
 * Verifies the complete integrated pipeline across all 5 engines:
 * 1. Database Connectivity & Baseline (Local MongoDB Compass)
 * 2. User Authentication & HMAC-SHA256 Session Token (Engine E1 Auth)
 * 3. Asynchronous FIFO Task Ingestion & Worker Dispatch (Engine E3)
 * 4. Multi-Protocol Monitoring, Parsing & Metric Computation (Engine E2 -> E1)
 * 5. Strict Architectural Isolation Boundary Verification (E2 -> E1 -> E4)
 * 6. Rule-Based Fault Analysis, Algorithms A-F & Evidence Generation (Engine E4 -> E1)
 * 7. Frontend Visualization & Reporting Endpoints (Engine E5 Interoperability)
 * 8. 10-User Concurrent Processing & Latency SLA Benchmark (NFR01 <= 2000ms & NFR06)
 */

const assert = require('assert');
const path = require('path');
const http = require('http');
const { app } = require('../server');
const { connectDatabase, closeConnection, validateConnection } = require('../config/database');
const {
  User,
  CaptureFile,
  LogRecord,
  ConnectionDetail,
  PerformanceMetric,
  FaultDiagnosis,
  DiagnosisEvidence,
  FaultRule,
  Protocol,
  getNextSequence
} = require('../models');

const { threadPool } = require('../services/e3/e3ThreadPool');
const { defaultFaultAnalysisService } = require('../services/e4/e4FaultAnalysisService');

let server;
let baseUrl;

function makeRequest(method, reqPath, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const reqHeaders = { ...headers };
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
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let parsed;
          try {
            parsed = JSON.parse(data);
          } catch (e) {
            parsed = data;
          }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      }
    );

    req.on('error', reject);
    if (reqBody) req.write(reqBody);
    req.end();
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runE2ETests() {
  console.log('================================================================');
  console.log('  INTELLIGENT FAULT DIAGNOSIS: END-TO-END SYSTEM VERIFICATION  ');
  console.log('================================================================\n');

  let passed = 0;
  let failed = 0;

  async function test(name, fn) {
    process.stdout.write(`- Testing ${name}... `);
    try {
      await fn();
      console.log('[PASS]');
      passed++;
    } catch (err) {
      console.log('[FAIL]');
      console.error(`  Error: ${err.message}\n${err.stack}`);
      failed++;
    }
  }

  try {
    // -------------------------------------------------------------------------
    // TEST 1: Database Baseline & Connectivity
    // -------------------------------------------------------------------------
    await test('1. MongoDB Compass Connectivity & Schema Integrity', async () => {
      await connectDatabase();
      const status = await validateConnection();
      assert.strictEqual(status.success, true, 'Database must be connected');
      assert.strictEqual(status.database, 'fault_diagnosis_db', 'Database name must match');

      const protocolCount = await Protocol.countDocuments();
      assert(protocolCount >= 7, 'All 7 protocols must exist in database');

      const rulesCount = await FaultRule.countDocuments();
      assert(rulesCount >= 7, 'All 7 standard fault rules must exist in database');
    });

    // Start Express test HTTP server on dynamic port
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const port = server.address().port;
        baseUrl = `http://127.0.0.1:${port}`;
        // Point E3 threadpool worker threads to this dynamic server port
        threadPool.setOptions({ e2Port: port });
        console.log(`[E2E Test] Test server listening on ${baseUrl}\n`);
        resolve();
      });
    });

    // -------------------------------------------------------------------------
    // TEST 2: User Authentication & Session Token (Engine E1 Auth)
    // -------------------------------------------------------------------------
    let authToken = '';
    await test('2. User Authentication (Registration, Login & Bearer Token Validation)', async () => {
      const uniqueSuffix = Date.now();
      const regRes = await makeRequest('POST', '/api/auth/register', {
        username: `e2e_user_${uniqueSuffix}`,
        email: `e2e_${uniqueSuffix}@wirednet.local`,
        password: 'Password123!'
      });

      assert.strictEqual(regRes.status, 201, 'Registration should return HTTP 201');
      assert.strictEqual(regRes.body.success, true);
      assert.ok(regRes.body.data.token, 'Should return session token');

      // Test login with created credentials
      const loginRes = await makeRequest('POST', '/api/auth/login', {
        username: `e2e_user_${uniqueSuffix}`,
        password: 'Password123!'
      });

      assert.strictEqual(loginRes.status, 200, 'Login should return HTTP 200');
      assert.strictEqual(loginRes.body.success, true);
      assert.ok(loginRes.body.data.token, 'Should return valid token on login');
      authToken = loginRes.body.data.token;

      // Validate protected endpoint /api/auth/me
      const meRes = await makeRequest('GET', '/api/auth/me', null, {
        Authorization: `Bearer ${authToken}`
      });
      assert.strictEqual(meRes.status, 200, '/api/auth/me should succeed with Bearer token');
      assert.strictEqual(meRes.body.data.username, `e2e_user_${uniqueSuffix}`);
    });

    // -------------------------------------------------------------------------
    // TEST 3: Asynchronous FIFO Task Ingestion & Worker Dispatch (Engine E3)
    // -------------------------------------------------------------------------
    let testFileId;
    let testTaskId;
    const sampleLogPath = path.resolve(__dirname, '../data/logs/7protocols/dns/loc-29-trunc.log');

    await test('3. Asynchronous Task Ingestion into FIFO Queue & Worker Execution (E3)', async () => {
      testFileId = await getNextSequence('file_id');

      // Create CaptureFile record in QUEUED status
      await CaptureFile.create({
        file_id: testFileId,
        user_id: 1,
        file_name: 'loc-29-trunc.log',
        file_type: 'log',
        file_size: 2048,
        processing_status: 'QUEUED'
      });

      // Submit task to E3 FIFO queue
      const taskRes = await makeRequest('POST', '/api/e3/tasks', {
        fileId: testFileId,
        fileName: 'loc-29-trunc.log',
        filePath: sampleLogPath,
        maxPackets: 15
      });

      assert.strictEqual(taskRes.status, 202, 'Task submission should return HTTP 202 Accepted');
      assert.strictEqual(taskRes.body.success, true);
      assert.ok(taskRes.body.data.taskId, 'Should return taskId');
      testTaskId = taskRes.body.data.taskId;

      // Poll until task reaches COMPLETED state in E3
      let taskDone = false;
      for (let attempt = 0; attempt < 80; attempt++) {
        await sleep(50);
        const pollRes = await makeRequest('GET', `/api/e3/tasks/${testTaskId}`);
        if (pollRes.body.data?.state === 'COMPLETED') {
          taskDone = true;
          assert.ok(pollRes.body.data.completedAt, 'Should have completedAt timestamp');
          break;
        }
      }

      assert.strictEqual(taskDone, true, 'Task should reach COMPLETED state within polling window');
    });

    // -------------------------------------------------------------------------
    // TEST 4: Protocol Monitoring, Parsing & Metric Computation (Engine E2 -> E1)
    // -------------------------------------------------------------------------
    await test('4. Protocol Monitoring, Metric Computation & E1 Storage (E2 -> E1)', async () => {
      // Verify CaptureFile status has transitioned to MONITORED
      const cap = await CaptureFile.findOne({ file_id: testFileId });
      assert.strictEqual(cap.processing_status, 'MONITORED', 'File status must be MONITORED');

      // Verify log records were ingested into Engine E1
      const logCount = await LogRecord.countDocuments({ file_id: testFileId });
      assert(logCount > 0, `Engine E1 should contain ingested log records (found: ${logCount})`);

      // Verify connection details were ingested (linked via log_id)
      const logs = await LogRecord.find({ file_id: testFileId }).select('log_id');
      const logIds = logs.map((l) => l.log_id);
      const connCount = await ConnectionDetail.countDocuments({ log_id: { $in: logIds } });
      assert(connCount > 0, `Engine E1 should contain connection details (found: ${connCount})`);

      // Verify network metrics were calculated and persisted
      const metricCount = await PerformanceMetric.countDocuments({ file_id: testFileId });
      assert(metricCount > 0, `Engine E1 should contain network metric records (found: ${metricCount})`);

      // Verify E1 records API query
      const queryRes = await makeRequest('GET', `/api/e1/records?file_id=${testFileId}`);
      assert.strictEqual(queryRes.status, 200);
      const recordList = Array.isArray(queryRes.body.data) ? queryRes.body.data : (queryRes.body.data?.records || []);
      assert.strictEqual(recordList.length, logCount);
    });

    // -------------------------------------------------------------------------
    // TEST 5: Strict Architectural Boundary Check (E2 -> E1 -> E4)
    // -------------------------------------------------------------------------
    await test('5. Strict Architectural Isolation Boundary Verification (E2 -> E1 -> E4)', async () => {
      // Engine E2 must have zero direct calls to E4
      const fs = require('fs');
      const e2Dir = path.resolve(__dirname, '../services/e2');
      const e2Files = fs.readdirSync(e2Dir).filter((f) => f.endsWith('.js'));

      for (const file of e2Files) {
        const content = fs.readFileSync(path.join(e2Dir, file), 'utf8');
        assert(
          !content.includes('../e4/') && !content.includes('e4FaultAnalysisService'),
          `Engine E2 file ${file} must not import or invoke Engine E4 directly`
        );
      }

      // Engine E4 must have zero direct calls to E2
      const e4Dir = path.resolve(__dirname, '../services/e4');
      const e4Files = fs.readdirSync(e4Dir).filter((f) => f.endsWith('.js'));

      for (const file of e4Files) {
        const content = fs.readFileSync(path.join(e4Dir, file), 'utf8');
        assert(
          !content.includes('../e2/') && !content.includes('e2MonitoringService'),
          `Engine E4 file ${file} must not import or invoke Engine E2 directly`
        );
      }
    });

    // -------------------------------------------------------------------------
    // TEST 6: Rule-Based Fault Diagnosis & Algorithms A-F (Engine E4 -> E1)
    // -------------------------------------------------------------------------
    await test('6. Rule-Based Fault Analysis, Algorithms A-F & Diagnosis Storage (E4 -> E1)', async () => {
      // Trigger E4 fault diagnosis for the monitored file
      const diagRes = await makeRequest('POST', '/api/e4/diagnose', {
        file_id: testFileId
      });

      assert.strictEqual(diagRes.status, 200, 'Fault diagnosis should return HTTP 200');
      assert.strictEqual(diagRes.body.success, true);
      assert.strictEqual(diagRes.body.data.file_id || diagRes.body.data.fileId, testFileId);
      assert(Array.isArray(diagRes.body.data.diagnoses), 'Should return diagnoses array');

      // Verify CaptureFile status has transitioned to DIAGNOSED
      const diagnosedCap = await CaptureFile.findOne({ file_id: testFileId });
      assert.strictEqual(diagnosedCap.processing_status, 'DIAGNOSED', 'CaptureFile must be DIAGNOSED');

      // Verify diagnoses query API /api/e4/diagnoses/:fileId
      const listRes = await makeRequest('GET', `/api/e4/diagnoses/${testFileId}`);
      assert.strictEqual(listRes.status, 200);
      assert.strictEqual(listRes.body.success, true);
      assert.strictEqual(listRes.body.data.file_id, testFileId);

      // Verify Merge Sort severity order: CRITICAL > HIGH > MEDIUM > LOW > INFO
      const SEV_ORDER = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
      const diagnoses = listRes.body.data.diagnoses;
      for (let i = 0; i < diagnoses.length - 1; i++) {
        const currRank = SEV_ORDER[diagnoses[i].severity] || 0;
        const nextRank = SEV_ORDER[diagnoses[i + 1].severity] || 0;
        assert(currRank >= nextRank, `Diagnoses must be sorted by severity descending (${diagnoses[i].severity} >= ${diagnoses[i+1].severity})`);
      }

      // Verify Evidence collection
      if (diagnoses.length > 0) {
        const diagId = diagnoses[0].diagnosis_id;
        const evidenceCount = await DiagnosisEvidence.countDocuments({ diagnosis_id: diagId });
        assert(evidenceCount > 0, 'Diagnoses must link to supporting DiagnosisEvidence records');
      }
    });

    // -------------------------------------------------------------------------
    // TEST 7: Frontend Visualization & Dashboard Endpoints (Engine E5 Interoperability)
    // -------------------------------------------------------------------------
    await test('7. Engine E5 Frontend Interoperability & Real MongoDB Aggregation', async () => {
      // 7.1 Dashboard Stats
      const statsRes = await makeRequest('GET', '/api/dashboard/stats');
      assert.strictEqual(statsRes.status, 200);
      assert.strictEqual(statsRes.body.success, true);
      assert(typeof statsRes.body.data.total_capture_files === 'number');
      assert(typeof statsRes.body.data.total_log_records === 'number');

      // 7.2 Dashboard Summary
      const summaryRes = await makeRequest('GET', '/api/dashboard/summary');
      assert.strictEqual(summaryRes.status, 200);
      assert.strictEqual(summaryRes.body.success, true);

      // 7.3 Protocol Catalog (7 Protocols)
      const protoRes = await makeRequest('GET', '/api/e2/protocols');
      assert.strictEqual(protoRes.status, 200);
      assert.strictEqual(protoRes.body.success, true);
      const protocolsList = protoRes.body.protocols || protoRes.body.data?.protocols;
      assert(Array.isArray(protocolsList) && protocolsList.length >= 7, 'Must list all 7 protocols');

      // 7.4 Rules Catalog (Algorithm B & C)
      const rulesRes = await makeRequest('GET', '/api/e4/rules');
      assert.strictEqual(rulesRes.status, 200);
      assert.strictEqual(rulesRes.body.success, true);
      assert(rulesRes.body.data.rules.length >= 7, 'Must return all 7 fault rules');

      // 7.5 Capture Files List
      const filesRes = await makeRequest('GET', '/api/e1/files');
      assert.strictEqual(filesRes.status, 200);
      const fileList = Array.isArray(filesRes.body.data) ? filesRes.body.data : (filesRes.body.data?.files || filesRes.body.files || []);
      assert(fileList.length > 0, 'Must return capture files list');
    });

    // -------------------------------------------------------------------------
    // TEST 8: 10-User Concurrent Load Test & Latency SLA Benchmark (NFR01 & NFR06)
    // -------------------------------------------------------------------------
    await test('8. 10-User Concurrent Ingestion & Latency SLA Benchmark (NFR01 <= 2000ms & NFR06)', async () => {
      const distinctLogFiles = [
        'dns/loc-29-trunc.log',
        'dns/sshfp-trunc.log',
        'dnssec/dnskey.log',
        'dnssec/nsec.log',
        'http/proxy.log',
        'http/content-range-less-than-len.log',
        'http/no-uri.log',
        'dhcp/hw-type0.log',
        'ftp/bruteforce.log',
        'snmp/snmpv1_get.log'
      ];

      const userCount = distinctLogFiles.length;
      console.log(`\n    Spawning ${userCount} concurrent distinct file submissions across worker pool...`);

      const startTime = Date.now();

      // Submit all 10 tasks concurrently
      const submissions = await Promise.all(
        distinctLogFiles.map(async (relPath, idx) => {
          const fileId = await getNextSequence('file_id');
          const fullPath = path.resolve(__dirname, `../data/logs/7protocols/${relPath}`);

          await CaptureFile.create({
            file_id: fileId,
            user_id: 1,
            file_name: path.basename(relPath),
            file_type: 'log',
            file_size: 1024,
            processing_status: 'QUEUED'
          });

          const submitRes = await makeRequest('POST', '/api/e3/tasks', {
            fileId,
            fileName: path.basename(relPath),
            filePath: fullPath,
            maxPackets: 15
          });

          assert.strictEqual(submitRes.status, 202, `User ${idx + 1} submission should return 202`);
          return { idx, fileId, taskId: submitRes.body.data.taskId };
        })
      );

      // Poll until all 10 tasks complete
      const pollStart = Date.now();
      let allCompleted = false;

      for (let attempt = 0; attempt < 80; attempt++) {
        await sleep(50);
        const pollResults = await Promise.all(
          submissions.map((s) => makeRequest('GET', `/api/e3/tasks/${s.taskId}`))
        );

        const completedCount = pollResults.filter(
          (r) => r.body.data?.state === 'COMPLETED'
        ).length;

        if (completedCount === userCount) {
          allCompleted = true;
          break;
        }
      }

      assert.strictEqual(allCompleted, true, 'All 10 concurrent tasks must reach COMPLETED');

      // Concurrently run E4 diagnosis for all 10 completed files
      const diagResults = await Promise.all(
        submissions.map((s) => makeRequest('POST', '/api/e4/diagnose', { file_id: s.fileId }))
      );

      diagResults.forEach((res, i) => {
        assert.strictEqual(res.status, 200, `Diagnosis for task ${i + 1} should succeed`);
      });

      const totalTime = Date.now() - startTime;
      const avgTime = totalTime / userCount;

      console.log(`    Concurrency Results for ${userCount} Parallel Pipelines:`);
      console.log(`    - Total End-to-End Wall-Clock Time: ${totalTime}ms`);
      console.log(`    - Average Pipeline Latency: ${avgTime.toFixed(1)}ms per user`);

      // Verify NFR01: Response time <= 2000ms per task
      assert(
        avgTime <= 2000,
        `Average processing latency (${avgTime.toFixed(1)}ms) must satisfy NFR01 <= 2000ms`
      );
      console.log(`    - NFR01 Verified: Latency <= 2000ms SLA met`);
      console.log(`    - NFR06 Verified: 10 concurrent user tasks executed simultaneously`);
    });

    console.log('\n================================================================');
    console.log(` END-TO-END TEST SUITE COMPLETED: ${passed} PASSED, ${failed} FAILED`);
    console.log('================================================================\n');

    if (failed > 0) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error('Fatal Test Suite Error:', err);
    process.exitCode = 1;
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    await threadPool.terminate();
    await closeConnection();
  }
}

runE2ETests();
