/**
 * Engine E4: Fault Diagnosis Controller
 * Endpoints:
 * - POST /api/e4/diagnose: Run the 6-algorithm diagnosis pipeline for a file
 * - GET  /api/e4/diagnoses/:fileId: Retrieve sorted diagnoses with evidence for a file
 * - GET  /api/e4/rules: Retrieve active fault rules
 */

const { defaultFaultAnalysisService } = require('../services/e4/e4FaultAnalysisService');
const { FaultDiagnosis, DiagnosisEvidence, FaultRule, CaptureFile, LogRecord } = require('../models');

const E4FaultController = {
  /**
   * Run fault diagnosis on a capture file
   * POST /api/e4/diagnose
   */
  async runDiagnosis(req, res, next) {
    try {
      const fileId = req.body.file_id || req.body.fileId;
      if (!fileId) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'MISSING_FILE_ID',
            message: 'file_id is required to perform fault diagnosis.'
          }
        });
      }

      // Check capture file exists
      const file = await CaptureFile.findOne({ file_id: Number(fileId) });
      if (!file) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `Capture file #${fileId} was not found.`
          }
        });
      }

      const options = {
        preferDirect: req.body.options?.preferDirect || false,
        skipPersistence: req.body.options?.skipPersistence || false,
        port: (req.socket && req.socket.localPort) || process.env.PORT || 5000,
        allowDirectFallback: true
      };

      const result = await defaultFaultAnalysisService.diagnoseFile(Number(fileId), options);

      return res.status(200).json({
        success: true,
        status: 'DIAGNOSED',
        message: 'Engine E4 successfully analyzed protocol faults.',
        data: {
          file_id: result.fileId,
          ...result
        }
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: error.code || 'E4_DIAGNOSIS_ERROR',
          message: error.message
        }
      });
    }
  },

  /**
   * Retrieve diagnoses for a file with evidence
   * GET /api/e4/diagnoses/:fileId
   */
  async getDiagnosesByFile(req, res, next) {
    try {
      const fileId = Number(req.params.fileId);

      // Find log records belonging to this file to match evidence
      const logs = await LogRecord.find({ file_id: fileId }).select('log_id').lean();
      const logIds = logs.map(l => l.log_id);

      // Find all evidences referencing those logs
      const evidences = await DiagnosisEvidence.find({ log_id: { $in: logIds } }).lean();
      const diagIds = [...new Set(evidences.map(e => e.diagnosis_id))];

      const diagnoses = await FaultDiagnosis.find({
        $or: [
          { file_id: fileId },
          { diagnosis_id: { $in: diagIds } }
        ]
      }).sort({ diagnosis_time: -1 }).lean();

      // Deduplicate in case any matched both
      const uniqueDiagMap = new Map();
      for (const d of diagnoses) {
        if (!uniqueDiagMap.has(d.diagnosis_id)) {
          uniqueDiagMap.set(d.diagnosis_id, d);
        }
      }

      // Attach evidence list to each diagnosis
      const populated = Array.from(uniqueDiagMap.values()).map(d => ({
        ...d,
        evidences: evidences.filter(e => e.diagnosis_id === d.diagnosis_id)
      }));

      return res.status(200).json({
        success: true,
        data: {
          fileId,
          file_id: fileId,
          total_diagnoses: populated.length,
          diagnoses: populated
        }
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: 'DIAGNOSIS_QUERY_ERROR',
          message: error.message
        }
      });
    }
  },

  /**
   * Retrieve active fault detection rules
   * GET /api/e4/rules
   */
  async getRules(req, res, next) {
    try {
      const protocol = req.query.protocol;
      const query = {};
      if (protocol) query.protocol = protocol.toUpperCase();

      const rules = await FaultRule.find(query).lean();
      return res.status(200).json({
        success: true,
        data: {
          count: rules.length,
          rules
        }
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: 'RULES_QUERY_ERROR',
          message: error.message
        }
      });
    }
  }
};

module.exports = E4FaultController;
