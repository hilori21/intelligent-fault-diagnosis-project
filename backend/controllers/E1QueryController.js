/**
 * Engine E1: Query Controller
 * Module 3: Query Processing
 * Serves search requests from E5 and retrieval requests from E4.
 * Filters by protocol, time range, source IP, and destination IP.
 * Returns matching log records, metrics, applicable fault rules, and diagnosis results.
 * Fully supports server-side pagination.
 */
const {
  LogRecord,
  ConnectionDetail,
  Protocol,
  PerformanceMetric,
  FaultRule,
  FaultDiagnosis,
  DiagnosisEvidence,
  CaptureFile
} = require('../models');

const E1QueryController = {
  /**
   * Search and filter log records
   * GET /api/e1/records
   */
  async getRecords(req, res, next) {
    try {
      const {
        protocol,
        protocol_name,
        from,
        to,
        srcIp,
        source_ip,
        dstIp,
        destination_ip,
        file_id,
        capture_file_id,
        page = 1,
        limit = 20
      } = req.query;

      const pageNum = Math.max(1, parseInt(page, 10) || 1);
      const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
      const skip = (pageNum - 1) * limitNum;

      const query = {};

      // Filter by Capture File
      const targetFileId = file_id || capture_file_id;
      if (targetFileId) {
        query.file_id = Number(targetFileId);
      }

      // Filter by Protocol Name
      const targetProtocol = protocol || protocol_name;
      if (targetProtocol) {
        const protoDoc = await Protocol.findOne({
          protocol_name: { $regex: new RegExp(`^${targetProtocol}$`, 'i') }
        });
        if (protoDoc) {
          query.protocol_id = protoDoc.protocol_id;
        } else {
          return res.status(200).json({
            success: true,
            total: 0,
            page: pageNum,
            limit: limitNum,
            totalPages: 0,
            data: []
          });
        }
      }

      // Filter by Timestamp Range
      if (from || to) {
        query.timestamp = {};
        if (from) query.timestamp.$gte = new Date(from);
        if (to) query.timestamp.$lte = new Date(to);
      }

      // Filter by Source or Destination IP via ConnectionDetail
      const ipFilterSrc = srcIp || source_ip;
      const ipFilterDst = dstIp || destination_ip;

      if (ipFilterSrc || ipFilterDst) {
        const connQuery = {};
        if (ipFilterSrc) connQuery.source_ip = ipFilterSrc;
        if (ipFilterDst) connQuery.destination_ip = ipFilterDst;

        const matchingConns = await ConnectionDetail.find(connQuery).select('log_id').lean();
        const matchingLogIds = matchingConns.map((c) => c.log_id);

        if (matchingLogIds.length === 0) {
          return res.status(200).json({
            success: true,
            total: 0,
            page: pageNum,
            limit: limitNum,
            totalPages: 0,
            data: []
          });
        }
        query.log_id = { $in: matchingLogIds };
      }

      const total = await LogRecord.countDocuments(query);
      const records = await LogRecord.find(query)
        .sort({ timestamp: -1 })
        .skip(skip)
        .limit(limitNum)
        .lean();

      // Populate Connection Details and Protocol Names
      const protoDocs = await Protocol.find().lean();
      const protoMap = {};
      protoDocs.forEach((p) => {
        protoMap[p.protocol_id] = p.protocol_name;
      });

      const logIds = records.map((r) => r.log_id);
      const connections = await ConnectionDetail.find({ log_id: { $in: logIds } }).lean();
      const connMap = {};
      connections.forEach((c) => {
        connMap[c.log_id] = c;
      });

      const populated = records.map((r) => ({
        ...r,
        protocol_name: protoMap[r.protocol_id] || 'UNKNOWN',
        connection_detail: connMap[r.log_id] || null
      }));

      return res.status(200).json({
        success: true,
        total,
        page: pageNum,
        limit: limitNum,
        totalPages: Math.ceil(total / limitNum),
        data: populated
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve performance metrics
   * GET /api/e1/metrics
   */
  async getMetrics(req, res, next) {
    try {
      const { file_id, capture_file_id, metric_name, limit = 100 } = req.query;
      const query = {};

      const targetFileId = file_id || capture_file_id;
      if (targetFileId) query.file_id = Number(targetFileId);
      if (metric_name) query.metric_name = metric_name;

      const metrics = await PerformanceMetric.find(query)
        .sort({ calculated_time: -1 })
        .limit(parseInt(limit, 10) || 100)
        .lean();

      return res.status(200).json({
        success: true,
        count: metrics.length,
        data: metrics
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve active fault detection rules for Engine E4
   * GET /api/e1/rules
   */
  async getRules(req, res, next) {
    try {
      const { protocol, priority } = req.query;
      const query = {};

      if (priority) {
        query.priority = priority.toUpperCase();
      }

      if (protocol) {
        const protoDoc = await Protocol.findOne({
          protocol_name: { $regex: new RegExp(`^${protocol}$`, 'i') }
        });
        if (protoDoc) {
          query.protocol_id = protoDoc.protocol_id;
        } else {
          return res.status(200).json({ success: true, count: 0, data: [] });
        }
      }

      const rules = await FaultRule.find(query).lean();
      const protoDocs = await Protocol.find().lean();
      const protoMap = {};
      protoDocs.forEach((p) => {
        protoMap[p.protocol_id] = p.protocol_name;
      });

      const populated = rules.map((r) => ({
        ...r,
        protocol: protoMap[r.protocol_id] || 'ALL'
      }));

      return res.status(200).json({
        success: true,
        count: populated.length,
        data: populated
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve fault diagnoses and evidence
   * GET /api/e1/diagnoses
   */
  async getDiagnoses(req, res, next) {
    try {
      const { severity, status, page = 1, limit = 20 } = req.query;
      const pageNum = Math.max(1, parseInt(page, 10) || 1);
      const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
      const skip = (pageNum - 1) * limitNum;

      const query = {};
      if (severity) query.severity = severity.toUpperCase();
      if (status) query.status = status.toUpperCase();

      const total = await FaultDiagnosis.countDocuments(query);
      const diagnoses = await FaultDiagnosis.find(query)
        .sort({ diagnosis_time: -1 })
        .skip(skip)
        .limit(limitNum)
        .lean();

      // Populate evidence for each diagnosis
      const diagIds = diagnoses.map((d) => d.diagnosis_id);
      const evidences = await DiagnosisEvidence.find({ diagnosis_id: { $in: diagIds } }).lean();

      const evidenceMap = {};
      evidences.forEach((ev) => {
        if (!evidenceMap[ev.diagnosis_id]) evidenceMap[ev.diagnosis_id] = [];
        evidenceMap[ev.diagnosis_id].push(ev);
      });

      const populated = diagnoses.map((d) => ({
        ...d,
        evidence_list: evidenceMap[d.diagnosis_id] || []
      }));

      return res.status(200).json({
        success: true,
        total,
        page: pageNum,
        limit: limitNum,
        totalPages: Math.ceil(total / limitNum),
        data: populated
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve capture files list and lifecycle status
   * GET /api/e1/files
   */
  async getFiles(req, res, next) {
    try {
      const files = await CaptureFile.find()
        .sort({ upload_time: -1 })
        .lean();

      return res.status(200).json({
        success: true,
        count: files.length,
        data: files
      });
    } catch (error) {
      next(error);
    }
  }
};

module.exports = E1QueryController;
