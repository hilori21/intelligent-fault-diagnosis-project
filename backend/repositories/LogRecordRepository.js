const BaseRepository = require('./BaseRepository');
const { LogRecord, ConnectionDetail, Protocol, PerformanceMetric, getNextSequence } = require('../models');
const ProtocolDetailRepository = require('./ProtocolDetailRepository');

class LogRecordRepository extends BaseRepository {
  constructor() {
    super(LogRecord);
  }

  /**
   * Operation 3: Insert protocol log records.
   */
  async insertLogRecord(logData) {
    const log_id = await getNextSequence('log_id');
    const doc = new LogRecord({
      log_id,
      file_id: logData.file_id,
      protocol_id: logData.protocol_id,
      timestamp: logData.timestamp || new Date(),
      event_type: logData.event_type || 'PACKET_EVENT',
      log_data: logData.log_data || logData.raw_record || ''
    });
    await doc.save();
    return doc.toObject();
  }

  /**
   * Operation 4: Retrieve protocol log records.
   */
  async getLogRecordById(log_id, loadDetails = true) {
    const log = await this.findOne({ log_id });
    if (!log || !loadDetails) return log;

    // Load connection details
    log.connection_detail = await ConnectionDetail.findOne({ log_id }).lean();

    // Load protocol info
    log.protocol = await Protocol.findOne({ protocol_id: log.protocol_id }).lean();

    // Load protocol-specific details
    if (log.protocol) {
      log.protocol_detail = await ProtocolDetailRepository.findByLogId(log.protocol.protocol_name, log_id);
    }

    // Load metrics
    log.performance_metrics = await PerformanceMetric.find({ log_id }).lean();

    return log;
  }

  async listLogs(filters = {}, limit = 50, offset = 0) {
    const query = {};
    if (filters.file_id) query.file_id = filters.file_id;
    if (filters.protocol_id) query.protocol_id = filters.protocol_id;
    if (filters.start_time || filters.end_time) {
      query.timestamp = {};
      if (filters.start_time) query.timestamp.$gte = new Date(filters.start_time);
      if (filters.end_time) query.timestamp.$lte = new Date(filters.end_time);
    }
    return this.find(query, { timestamp: -1 }, offset, limit);
  }

  /**
   * Operation 11 & 12: Search and filter logs with compound criteria.
   */
  async searchAndFilterLogs(params = {}) {
    const { protocol_name, source_ip, destination_ip, start_time, end_time, limit = 50, offset = 0 } = params;

    let protocolId = null;
    if (protocol_name) {
      const proto = await Protocol.findOne({ protocol_name: protocol_name.toUpperCase() }).lean();
      if (!proto) return [];
      protocolId = proto.protocol_id;
    }

    const matchStage = {};
    if (protocolId) matchStage.protocol_id = protocolId;
    if (start_time || end_time) {
      matchStage.timestamp = {};
      if (start_time) matchStage.timestamp.$gte = new Date(start_time);
      if (end_time) matchStage.timestamp.$lte = new Date(end_time);
    }

    const pipeline = [
      { $match: matchStage },
      {
        $lookup: {
          from: 'connection_details',
          localField: 'log_id',
          foreignField: 'log_id',
          as: 'connection_detail'
        }
      },
      {
        $unwind: {
          path: '$connection_detail',
          preserveNullAndEmptyArrays: true
        }
      }
    ];

    if (source_ip) {
      pipeline.push({ $match: { 'connection_detail.source_ip': source_ip } });
    }
    if (destination_ip) {
      pipeline.push({ $match: { 'connection_detail.destination_ip': destination_ip } });
    }

    pipeline.push(
      { $sort: { timestamp: -1 } },
      { $skip: offset },
      { $limit: limit },
      {
        $lookup: {
          from: 'protocols',
          localField: 'protocol_id',
          foreignField: 'protocol_id',
          as: 'protocol'
        }
      },
      {
        $unwind: {
          path: '$protocol',
          preserveNullAndEmptyArrays: true
        }
      }
    );

    return this.model.aggregate(pipeline);
  }
}

module.exports = new LogRecordRepository();
