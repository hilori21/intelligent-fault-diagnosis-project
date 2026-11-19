const {
  LogRecordRepository,
  ConnectionDetailRepository,
  ProtocolDetailRepository,
  MetricRepository,
  ProtocolRepository
} = require('../repositories');
const { NotFoundException, ValidationException } = require('../exceptions');

class LogIngestionService {
  /**
   * Invoked by E2 (Protocol Monitoring Engine):
   * Ingests parsed protocol logs, connection tuple, protocol-specific details, and metrics.
   */
  async ingestCompleteLogEntry(entryData) {
    const {
      file_id,
      protocol_name,
      timestamp,
      event_type,
      log_data,
      raw_record,
      connection_data,
      protocol_details,
      metrics
    } = entryData;

    if (!file_id || !protocol_name) {
      throw new ValidationException('file_id and protocol_name are required for log ingestion');
    }

    const proto = await ProtocolRepository.findByName(protocol_name);
    if (!proto) {
      throw new NotFoundException(`Protocol '${protocol_name}' is not supported or registered`);
    }

    // 1. Insert master log record
    const log = await LogRecordRepository.insertLogRecord({
      file_id,
      protocol_id: proto.protocol_id,
      timestamp: timestamp ? new Date(timestamp) : new Date(),
      event_type: event_type || 'PACKET_EVENT',
      log_data: log_data || raw_record || ''
    });

    // 2. Insert 1:0..1 connection details
    let conn = null;
    if (connection_data) {
      conn = await ConnectionDetailRepository.insertConnectionDetail({
        log_id: log.log_id,
        source_ip: connection_data.source_ip,
        source_port: connection_data.source_port,
        destination_ip: connection_data.destination_ip,
        destination_port: connection_data.destination_port,
        transport_protocol: connection_data.transport_protocol || 'TCP'
      });
    }

    // 3. Insert protocol-specific details
    let details = null;
    if (protocol_details) {
      details = await ProtocolDetailRepository.insertProtocolDetail(
        protocol_name,
        log.log_id,
        protocol_details
      );
    }

    // 4. Insert metrics
    const insertedMetrics = [];
    if (Array.isArray(metrics)) {
      for (const m of metrics) {
        const metric = await MetricRepository.insertMetric({
          log_id: log.log_id,
          file_id,
          metric_name: m.metric_name || m.name,
          metric_value: m.metric_value !== undefined ? m.metric_value : m.value,
          unit: m.unit || m.metric_unit || '',
          calculated_time: m.calculated_time || m.calculated_at || new Date()
        });
        insertedMetrics.push(metric);
      }
    }

    return {
      success: true,
      log_id: log.log_id,
      file_id,
      protocol: protocol_name.toUpperCase(),
      timestamp: log.timestamp,
      connection: conn,
      details,
      metrics_count: insertedMetrics.length
    };
  }
}

module.exports = new LogIngestionService();
