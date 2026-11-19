/**
 * Engine E4: Protocol Fault Analysis Service
 * Orchestrates Algorithms A through F to diagnose network faults:
 *
 * Pipeline:
 * 1. Data Retrieval: Reads logs, connection tuples, and metrics from Engine E1.
 * 2. Algorithm C (HashMap): Indexes active fault rules by protocol in O(1).
 * 3. Algorithm A (Linear Search): Scans rules matching target protocol.
 * 4. Algorithm B (Rule Engine): Evaluates rule conditions against packet/connection/detail attributes.
 * 5. Algorithm E (Sliding Window Deque): Detects rapid anomaly bursts within moving time window.
 * 6. Algorithm F (Decision Tree Classifier): Maps matched rules and bursts to canonical fault classifications.
 * 7. Algorithm C (Deduplication Map): Consolidates duplicate findings and accumulates evidence log IDs.
 * 8. Algorithm D (Merge Sort): Prioritizes all diagnoses by severity (CRITICAL > HIGH > MEDIUM > LOW).
 * 9. Persistence: Sends prioritized diagnoses and linked evidence to Engine E1, advancing status to DIAGNOSED.
 *
 * CRITICAL ARCHITECTURAL BOUNDARY:
 * E4 retrieves data only from E1 and stores diagnoses only into E1.
 * E4 NEVER interacts with E2 or E5 directly.
 */

const http = require('http');
const {
  LogRecord,
  ConnectionDetail,
  Protocol,
  FaultRule,
  CaptureFile,
  FaultDiagnosis,
  DiagnosisEvidence,
  getNextSequence
} = require('../../models');
const ProtocolDetailRepository = require('../../repositories/ProtocolDetailRepository');

const {
  linearSearchRulesByProtocol,
  evaluateRuleCondition,
  RuleHashMap,
  DiagnosisDeduplicationMap,
  mergeSort,
  SlidingWindowAnomalyDetector,
  classifyFault
} = require('./algorithms');

const DEFAULT_E1_PORT = process.env.PORT || 5000;

class E4FaultAnalysisService {
  constructor() {
    this.ruleHashMap = new RuleHashMap();
    this.slidingWindow = new SlidingWindowAnomalyDetector(5000, 3);
  }

  /**
   * Retrieves active fault rules from E1 and indexes them in O(1) RuleHashMap.
   */
  async loadAndIndexRules() {
    const rules = await FaultRule.find({}).lean();
    this.ruleHashMap.indexRules(rules);
    return rules;
  }

  /**
   * Loads complete context (log record + connection detail + protocol detail) for a file from E1.
   */
  async loadFileContexts(fileId) {
    const logs = await LogRecord.find({ file_id: Number(fileId) }).sort({ timestamp: 1 }).lean();
    if (logs.length === 0) return [];

    // Protocol lookup map
    const protocols = await Protocol.find({}).lean();
    const protoMap = new Map();
    for (const p of protocols) {
      protoMap.set(p.protocol_id, p.protocol_name.toUpperCase());
    }

    const contexts = [];
    for (const log of logs) {
      const protoName = protoMap.get(log.protocol_id) || 'HTTP';
      const conn = await ConnectionDetail.findOne({ log_id: log.log_id }).lean();
      const detail = await ProtocolDetailRepository.findByLogId(protoName, log.log_id);

      contexts.push({
        log_id: log.log_id,
        file_id: log.file_id,
        protocol: protoName,
        protocol_id: log.protocol_id,
        timestamp: log.timestamp,
        log_data: log.log_data,
        connection: conn || {},
        details: detail || {}
      });
    }

    return contexts;
  }

  /**
   * Runs the complete 6-algorithm fault diagnosis pipeline on a file.
   * @param {number} fileId - Capture file ID in E1
   * @param {object} [options] - Configuration options
   */
  async diagnoseFile(fileId, options = {}) {
    const startTime = Date.now();
    const resolvedFileId = Number(fileId);

    // 1. Data Retrieval from E1
    await this.loadAndIndexRules();
    const contexts = await this.loadFileContexts(resolvedFileId);

    // Reset sliding window detector for this analysis session
    this.slidingWindow.reset();
    const deduplicationMap = new DiagnosisDeduplicationMap();

    // 2-6. Algorithmic Evaluation over all packet contexts
    for (const ctx of contexts) {
      const proto = ctx.protocol;

      // Algorithm C: Instant O(1) protocol rules lookup
      let rules = this.ruleHashMap.getRulesByProtocol(proto);

      // Algorithm A: Linear search fallback / verification
      if (!rules || rules.length === 0) {
        const allRules = Array.from(this.ruleHashMap._rulesById.values());
        rules = linearSearchRulesByProtocol(allRules, proto);
      }

      let packetMatchedAnyRule = false;

      // Algorithm B: Evaluate condition expressions for each rule
      for (const rule of rules) {
        const isMatched = evaluateRuleCondition(rule.condition || rule.trigger_condition, ctx);
        if (isMatched) {
          packetMatchedAnyRule = true;

          // Algorithm E: Feed error into sliding window deque to detect burst frequency
          const burstAnomaly = this.slidingWindow.addEvent({
            timestamp: ctx.timestamp,
            logId: ctx.log_id,
            isError: true,
            protocol: proto
          });

          // Algorithm F: If-Else / Decision Tree classification
          const diagnosis = classifyFault(proto, rule, ctx, Boolean(burstAnomaly));
          diagnosis.file_id = resolvedFileId;
          diagnosis.protocol_id = ctx.protocol_id;
          diagnosis.protocol_name = proto;
          diagnosis.source_ip = ctx.connection.source_ip;
          diagnosis.destination_ip = ctx.connection.destination_ip;
          diagnosis.diagnosis_time = ctx.timestamp || new Date();

          // Algorithm C: Deduplicate & aggregate evidence in O(1)
          deduplicationMap.addOrMerge(diagnosis, ctx.log_id);
        }
      }
    }

    // Extract deduplicated diagnoses
    const rawDiagnoses = deduplicationMap.toArray();

    // Algorithm D: Merge Sort prioritization by severity (CRITICAL > HIGH > MEDIUM > LOW)
    const prioritizedDiagnoses = mergeSort(rawDiagnoses);

    // 7. Data Persistence into Engine E1
    let persistenceResult = null;
    if (options.skipPersistence !== true && prioritizedDiagnoses.length > 0) {
      persistenceResult = await this.persistDiagnosesInE1(resolvedFileId, prioritizedDiagnoses, options);
    } else if (options.skipPersistence !== true) {
      // Even with 0 diagnoses, update status to DIAGNOSED per lifecycle
      await CaptureFile.updateOne(
        { file_id: resolvedFileId },
        { $set: { processing_status: 'DIAGNOSED' } }
      );
    }

    const durationMs = Date.now() - startTime;

    return {
      fileId: resolvedFileId,
      recordCount: contexts.length,
      diagnosesCount: prioritizedDiagnoses.length,
      diagnoses: prioritizedDiagnoses,
      persistenceResult,
      status: 'DIAGNOSED',
      durationMs
    };
  }

  /**
   * Persists diagnoses and linked evidence into Engine E1 via HTTP or direct DB fallback.
   */
  async persistDiagnosesInE1(fileId, diagnoses, options = {}) {
    const payload = {
      file_id: fileId,
      diagnoses: diagnoses.map(d => ({
        rule_id: d.rule_id,
        fault_name: d.fault_name,
        protocol_name: d.protocol_name || d.protocol || '',
        source_ip: d.source_ip || '',
        destination_ip: d.destination_ip || '',
        remediation: d.recommended_action || d.remediation || '',
        confidence_score: d.confidence_score !== undefined ? d.confidence_score : null,
        severity: d.severity,
        description: d.description,
        diagnosis_reason: d.root_cause || d.diagnosis_reason,
        diagnosis_time: d.diagnosis_time,
        status: 'ACTIVE',
        evidence_log_ids: d.evidence_log_ids,
        evidence_description: `Flagged under ${d.fault_name} (${d.root_cause || d.description})`
      }))
    };

    if (options.preferDirect) {
      return await this.persistDirect(payload);
    }

    try {
      return await this.persistViaHttp(payload, options);
    } catch (httpErr) {
      if (options.allowDirectFallback !== false) {
        return await this.persistDirect(payload);
      }
      throw httpErr;
    }
  }

  async persistViaHttp(payload, options = {}) {
    const port = options.port || DEFAULT_E1_PORT;
    const postData = JSON.stringify(payload);

    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/api/e1/ingest/diagnosis',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(postData)
          },
          timeout: 5000
        },
        res => {
          let body = '';
          res.on('data', chunk => (body += chunk));
          res.on('end', () => {
            try {
              const parsed = JSON.parse(body);
              if (res.statusCode >= 200 && res.statusCode < 300) {
                resolve(parsed);
              } else {
                reject(new Error(`E1 HTTP ${res.statusCode}: ${parsed.error?.message || body}`));
              }
            } catch (e) {
              reject(new Error(`Failed to parse E1 diagnosis response: ${body}`));
            }
          });
        }
      );

      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('E1 diagnosis HTTP request timed out'));
      });

      req.write(postData);
      req.end();
    });
  }

  async persistDirect(payload) {
    const fileId = payload.file_id;
    const items = payload.diagnoses || [];
    const created = [];

    // Deduplicate: Cleanly remove prior diagnoses & evidence for this file before storing new run
    if (fileId) {
      const numFileId = Number(fileId);
      const logs = await LogRecord.find({ file_id: numFileId }).select('log_id').lean();
      const logIds = logs.map(l => l.log_id);
      const existingEvidences = await DiagnosisEvidence.find({ log_id: { $in: logIds } }).select('diagnosis_id').lean();
      const existingByFile = await FaultDiagnosis.find({ file_id: numFileId }).select('diagnosis_id').lean();
      const existingDiagIds = [
        ...new Set([
          ...existingEvidences.map(e => e.diagnosis_id),
          ...existingByFile.map(d => d.diagnosis_id)
        ])
      ];
      if (existingDiagIds.length > 0) {
        await DiagnosisEvidence.deleteMany({ diagnosis_id: { $in: existingDiagIds } });
        await FaultDiagnosis.deleteMany({ diagnosis_id: { $in: existingDiagIds } });
      }
    }

    for (const item of items) {
      const diagnosisId = await getNextSequence('diagnosis_id');
      const diagDoc = await FaultDiagnosis.create({
        diagnosis_id: diagnosisId,
        file_id: fileId ? Number(fileId) : (item.file_id ? Number(item.file_id) : null),
        rule_id: item.rule_id || 1,
        protocol_name: item.protocol_name || item.protocol || '',
        fault_name: item.fault_name,
        description: item.description || item.diagnosis_reason || '',
        severity: item.severity,
        source_ip: item.source_ip || '',
        destination_ip: item.destination_ip || '',
        remediation: item.remediation || item.recommended_action || '',
        confidence_score: item.confidence_score !== undefined ? item.confidence_score : null,
        diagnosis_time: item.diagnosis_time ? new Date(item.diagnosis_time) : new Date(),
        status: item.status || 'ACTIVE'
      });

      const evidenceLogIds = item.evidence_log_ids || [];
      for (const logId of evidenceLogIds) {
        const evidenceId = await getNextSequence('evidence_id');
        await DiagnosisEvidence.create({
          evidence_id: evidenceId,
          diagnosis_id: diagnosisId,
          log_id: Number(logId),
          evidence_description: item.evidence_description || `Log #${logId} flagged under ${item.fault_name}`
        });
      }

      created.push(diagDoc.toObject());
    }

    if (fileId) {
      await CaptureFile.updateOne(
        { file_id: Number(fileId) },
        { $set: { processing_status: 'DIAGNOSED' } }
      );
    }

    return {
      success: true,
      diagnoses_count: created.length,
      status: 'DIAGNOSED'
    };
  }
}

const defaultFaultAnalysisService = new E4FaultAnalysisService();

module.exports = {
  E4FaultAnalysisService,
  defaultFaultAnalysisService
};
