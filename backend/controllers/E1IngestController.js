/**
 * Engine E1: Ingestion Controller
 * Module 1: Data Ingestion
 * Receives attributes, connection details, and metrics from E2.
 * Receives classification, severity, reason, and evidence from E4.
 * Validates before storing and returns insertion status and storage acknowledgement.
 */
const {
  CaptureFile,
  Protocol,
  FaultDiagnosis,
  DiagnosisEvidence,
  LogRecord,
  getNextSequence
} = require('../models');
const { LogIngestionService } = require('../services');

const VALID_PROTOCOLS = ['HTTP', 'FTP', 'DNS', 'DNSSEC', 'DHCP', 'SMTP', 'SNMP'];
const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

const E1IngestController = {
  /**
   * Ingest protocol monitoring data from Engine E2
   * POST /api/e1/ingest/protocol-data
   */
  async ingestProtocolData(req, res, next) {
    try {
      const payload = req.body;
      const fileId = payload.file_id || payload.capture_file_id;

      if (!fileId) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'MISSING_FILE_ID',
            message: 'A valid file_id (or capture_file_id) is required for ingestion.'
          }
        });
      }

      // Check if file exists
      const file = await CaptureFile.findOne({ file_id: Number(fileId) });
      if (!file) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `Capture file with ID ${fileId} was not found in storage.`
          }
        });
      }

      // Support either a single entry or a batch of records
      const entries = Array.isArray(payload.records) ? payload.records : [payload];
      if (entries.length === 0 || (entries.length === 1 && !entries[0].protocol_name && !entries[0].protocol)) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'EMPTY_PAYLOAD',
            message: 'No valid protocol records provided in payload.'
          }
        });
      }

      let ingestedCount = 0;
      const errors = [];

      for (let i = 0; i < entries.length; i++) {
        const item = entries[i];
        const protoName = (item.protocol_name || item.protocol || '').toUpperCase();

        if (!VALID_PROTOCOLS.includes(protoName)) {
          errors.push({ index: i, error: `Unsupported protocol: '${protoName}'` });
          continue;
        }

        if (!item.connection_data || !item.connection_data.source_ip || !item.connection_data.destination_ip) {
          errors.push({ index: i, error: 'Missing required connection attributes (source_ip, destination_ip).' });
          continue;
        }

        try {
          await LogIngestionService.ingestCompleteLogEntry({
            file_id: file.file_id,
            protocol_name: protoName,
            timestamp: item.timestamp ? new Date(item.timestamp) : new Date(),
            event_type: item.event_type || `${protoName}_EVENT`,
            log_data: item.log_data || `${protoName} transaction`,
            connection_data: item.connection_data,
            protocol_details: item.protocol_details || {},
            metrics: Array.isArray(item.metrics) ? item.metrics : []
          });
          ingestedCount++;
        } catch (itemErr) {
          errors.push({ index: i, error: itemErr.message });
        }
      }

      // Update file status to MONITORED per Section 3.2 lifecycle
      await CaptureFile.updateOne(
        { file_id: file.file_id },
        { $set: { processing_status: 'MONITORED' } }
      );

      return res.status(200).json({
        success: true,
        message: 'Protocol data ingested successfully.',
        data: {
          file_id: file.file_id,
          ingested_count: ingestedCount,
          error_count: errors.length,
          errors: errors.length > 0 ? errors : undefined,
          status: 'MONITORED'
        }
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Ingest fault diagnosis results from Engine E4
   * POST /api/e1/ingest/diagnosis
   */
  async ingestDiagnosis(req, res, next) {
    try {
      const payload = req.body;
      const fileId = payload.file_id || payload.capture_file_id;

      const items = Array.isArray(payload.diagnoses) ? payload.diagnoses : [payload];
      if (items.length === 0 || (items.length === 1 && !items[0].fault_name)) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'EMPTY_PAYLOAD',
            message: 'No fault diagnosis records provided.'
          }
        });
      }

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

      const createdDiagnoses = [];
      const errors = [];

      for (let i = 0; i < items.length; i++) {
        const item = items[i];

        if (!item.fault_name) {
          errors.push({ index: i, error: 'fault_name is required' });
          continue;
        }

        const severity = (item.severity || 'MEDIUM').toUpperCase();
        if (!VALID_SEVERITIES.includes(severity)) {
          errors.push({ index: i, error: `Invalid severity: '${severity}'. Must be one of ${VALID_SEVERITIES.join(', ')}` });
          continue;
        }

        const diagnosisId = await getNextSequence('diagnosis_id');

        const diagDoc = await FaultDiagnosis.create({
          diagnosis_id: diagnosisId,
          file_id: fileId ? Number(fileId) : (item.file_id ? Number(item.file_id) : null),
          rule_id: item.rule_id || 1,
          protocol_name: item.protocol_name || item.protocol || '',
          fault_name: item.fault_name,
          description: item.description || item.diagnosis_reason || '',
          severity: severity,
          source_ip: item.source_ip || '',
          destination_ip: item.destination_ip || '',
          remediation: item.remediation || item.recommended_action || '',
          confidence_score: item.confidence_score !== undefined ? item.confidence_score : null,
          diagnosis_time: item.diagnosis_time ? new Date(item.diagnosis_time) : new Date(),
          status: item.status || 'ACTIVE'
        });

        // Store supporting evidence records referencing real log records
        const evidenceLogIds = Array.isArray(item.evidence_log_ids)
          ? item.evidence_log_ids
          : item.log_id
          ? [item.log_id]
          : [];

        for (const logId of evidenceLogIds) {
          const evidenceId = await getNextSequence('evidence_id');
          await DiagnosisEvidence.create({
            evidence_id: evidenceId,
            diagnosis_id: diagnosisId,
            log_id: Number(logId),
            evidence_description: item.evidence_description || `Log record #${logId} flagged under ${item.fault_name}`
          });
        }

        createdDiagnoses.push({
          diagnosis_id: diagnosisId,
          fault_name: diagDoc.fault_name,
          severity: diagDoc.severity,
          evidence_count: evidenceLogIds.length
        });
      }

      // If capture_file_id provided, update status to DIAGNOSED per Section 3.2 lifecycle
      if (fileId) {
        await CaptureFile.updateOne(
          { file_id: Number(fileId) },
          { $set: { processing_status: 'DIAGNOSED' } }
        );
      }

      return res.status(200).json({
        success: true,
        message: 'Diagnosis results and evidence stored successfully.',
        data: {
          file_id: fileId ? Number(fileId) : undefined,
          diagnoses_count: createdDiagnoses.length,
          diagnoses: createdDiagnoses,
          errors: errors.length > 0 ? errors : undefined,
          status: fileId ? 'DIAGNOSED' : undefined
        }
      });
    } catch (error) {
      next(error);
    }
  }
};

module.exports = E1IngestController;
