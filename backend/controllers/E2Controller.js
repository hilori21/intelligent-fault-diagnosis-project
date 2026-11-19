/**
 * Engine E2: Controller
 * Handles HTTP requests for Protocol Monitoring:
 * - POST /api/e2/process: Process a task from E3 or direct client
 * - POST /api/e2/analyze: Direct packet analysis endpoint
 * - GET  /api/e2/protocols: Supported protocols list
 * - GET  /api/e2/status/:fileId: Monitoring status for a file
 */

const path = require('path');
const { defaultMonitoringService } = require('../services/e2/e2MonitoringService');
const { CaptureFile } = require('../models');

const E2Controller = {
  /**
   * Process log file forwarded by E3 worker or client
   * POST /api/e2/process
   */
  async processFile(req, res, next) {
    try {
      const { taskId, filePath, fileName, taskDetails, options } = req.body;

      const targetPath = filePath || (taskDetails && taskDetails.filePath);
      if (!targetPath) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'MISSING_FILE_PATH',
            message: 'No log file path provided to Engine E2.'
          }
        });
      }

      // Determine fileId
      let fileId = (taskDetails && taskDetails.fileId) || req.body.fileId || req.body.file_id;
      if (!fileId) {
        const resolvedName = fileName || path.basename(targetPath);
        const existing = await CaptureFile.findOne({ file_name: resolvedName });
        fileId = existing ? existing.file_id : 1;
      }

      const monitorOptions = {
        preferDirect: options?.preferDirect || false,
        allowDirectFallback: true,
        port: (req.socket && req.socket.localPort) || process.env.PORT || 5000,
        skipStorage: options?.skipStorage || false,
        maxPackets: options?.maxPackets || 15
      };

      const result = await defaultMonitoringService.processFile(targetPath, fileId, monitorOptions);

      return res.status(200).json({
        success: true,
        status: 'MONITORED',
        message: 'Engine E2 successfully analyzed and monitored log records.',
        data: {
          taskId: taskId || null,
          fileId: result.fileId,
          filePath: result.filePath,
          packetCount: result.packetCount,
          durationMs: result.durationMs,
          metrics: result.metrics,
          indicators: result.indicators,
          storageResult: result.storageResult
        }
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: error.code || 'E2_PROCESSING_ERROR',
          message: error.message
        }
      });
    }
  },

  /**
   * Direct in-memory packets analysis endpoint
   * POST /api/e2/analyze
   */
  analyzePackets(req, res) {
    try {
      const { packets, fileId } = req.body;
      if (!Array.isArray(packets) || packets.length === 0) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_PACKETS',
            message: 'packets must be a non-empty array'
          }
        });
      }

      const result = defaultMonitoringService.analyzePackets(packets, fileId || 1);
      return res.status(200).json({
        success: true,
        data: result
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: 'ANALYSIS_ERROR',
          message: error.message
        }
      });
    }
  },

  /**
   * Supported protocols (Endpoint 9)
   * GET /api/e2/protocols
   */
  getProtocols(req, res) {
    const protocols = [
      { id: 1, name: 'HTTP', defaultPort: 80, transport: 'TCP' },
      { id: 2, name: 'FTP', defaultPort: 21, transport: 'TCP' },
      { id: 3, name: 'DNS', defaultPort: 53, transport: 'UDP' },
      { id: 4, name: 'DNSSEC', defaultPort: 53, transport: 'UDP' },
      { id: 5, name: 'DHCP', defaultPort: 67, transport: 'UDP' },
      { id: 6, name: 'SMTP', defaultPort: 25, transport: 'TCP' },
      { id: 7, name: 'SNMP', defaultPort: 161, transport: 'UDP' }
    ];
    return res.status(200).json({
      success: true,
      protocols,
      data: { protocols }
    });
  },

  /**
   * Get monitoring status for a file
   * GET /api/e2/status/:fileId
   */
  async getStatus(req, res) {
    try {
      const fileId = Number(req.params.fileId);
      const file = await CaptureFile.findOne({ file_id: fileId });
      if (!file) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `Capture file #${fileId} not found.`
          }
        });
      }

      return res.status(200).json({
        success: true,
        data: {
          fileId: file.file_id,
          fileName: file.file_name,
          status: file.processing_status,
          uploadedAt: file.upload_time
        }
      });
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: {
          code: 'STATUS_QUERY_ERROR',
          message: error.message
        }
      });
    }
  }
};

module.exports = E2Controller;
