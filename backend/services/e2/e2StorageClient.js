/**
 * Engine E2: Storage Client for Engine E1 Ingestion
 * Module 6: E1 Ingestion Forwarder
 * Formats parsed protocol packets, connection attributes, and performance metrics,
 * then dispatches them to Engine E1's REST API: POST /api/e1/ingest/protocol-data.
 *
 * CRITICAL ARCHITECTURAL BOUNDARY:
 * E2 strictly communicates with E1. E2 NEVER communicates with E4.
 */

const http = require('http');
const LogIngestionService = require('../LogIngestionService');
const { CaptureFile } = require('../../models');

const DEFAULT_E1_PORT = process.env.PORT || 5000;
const DEFAULT_E1_HOST = '127.0.0.1';

/**
 * Transforms parsed E2 packets and metrics into the E1 ingestion schema.
 */
function formatE1Payload(fileId, packets, metricsSummary) {
  const records = packets.map(pkt => {
    const proto = (pkt.protocol || 'HTTP').toUpperCase();
    const analysis = pkt.analysis || {};

    // Remove internal analyzer markers before sending detail record
    const details = { ...analysis };
    delete details.indicator;
    delete details.is_failed;

    return {
      protocol_name: proto,
      timestamp: pkt.timestamp ? new Date(pkt.timestamp) : new Date(),
      event_type: `${proto}_TRANSACTION`,
      log_data: pkt.rawLine || `${proto} packet #${pkt.pktNum}`,
      connection_data: {
        source_ip: pkt.srcIp || '0.0.0.0',
        destination_ip: pkt.dstIp || '0.0.0.0',
        source_port: pkt.srcPort || 0,
        destination_port: pkt.dstPort || 0,
        protocol_type: pkt.proto || (proto === 'DNS' || proto === 'SNMP' || proto === 'DHCP' ? 'UDP' : 'TCP')
      },
      protocol_details: details,
      metrics: []
    };
  });

  // Attach metrics summary to the first record or as top-level metrics
  if (records.length > 0 && metricsSummary && Array.isArray(metricsSummary.metricRecords)) {
    records[0].metrics = metricsSummary.metricRecords;
  }

  return {
    file_id: Number(fileId),
    records
  };
}

/**
 * Dispatches payload to E1 via HTTP POST with automatic retries.
 */
async function sendToE1Http(payload, options = {}) {
  const port = options.port || DEFAULT_E1_PORT;
  const host = options.host || DEFAULT_E1_HOST;
  const maxRetries = options.maxRetries || 3;
  const postData = JSON.stringify(payload);

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const response = await new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname: host,
            port: port,
            path: '/api/e1/ingest/protocol-data',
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
                reject(new Error(`Failed to parse E1 response: ${body}`));
              }
            });
          }
        );

        req.on('error', reject);
        req.on('timeout', () => {
          req.destroy();
          reject(new Error('E1 HTTP request timed out'));
        });

        req.write(postData);
        req.end();
      });

      return response;
    } catch (err) {
      if (attempt === maxRetries) {
        throw err;
      }
      // Exponential backoff: 50ms, 100ms...
      await new Promise(r => setTimeout(r, 50 * Math.pow(2, attempt - 1)));
    }
  }
}

/**
 * Direct in-process E1 ingestion fallback (e.g. for standalone unit testing without HTTP server running)
 */
async function sendToE1Direct(payload) {
  const fileId = payload.file_id;
  const records = payload.records || [];
  let ingestedCount = 0;

  for (const item of records) {
    await LogIngestionService.ingestCompleteLogEntry({
      file_id: fileId,
      protocol_name: item.protocol_name,
      timestamp: item.timestamp,
      event_type: item.event_type,
      log_data: item.log_data,
      connection_data: item.connection_data,
      protocol_details: item.protocol_details,
      metrics: item.metrics || []
    });
    ingestedCount++;
  }

  // Update capture file status to MONITORED
  await CaptureFile.updateOne(
    { file_id: fileId },
    { $set: { processing_status: 'MONITORED' } }
  );

  return {
    success: true,
    data: {
      file_id: fileId,
      ingested_count: ingestedCount,
      status: 'MONITORED'
    }
  };
}

/**
 * Universal store function that attempts HTTP first, and optionally falls back to direct if requested.
 */
async function storeInE1(fileId, packets, metricsSummary, options = {}) {
  const payload = formatE1Payload(fileId, packets, metricsSummary);

  if (options.preferDirect) {
    return await sendToE1Direct(payload);
  }

  try {
    return await sendToE1Http(payload, options);
  } catch (httpErr) {
    if (options.allowDirectFallback !== false) {
      return await sendToE1Direct(payload);
    }
    throw httpErr;
  }
}

module.exports = {
  formatE1Payload,
  sendToE1Http,
  sendToE1Direct,
  storeInE1
};
