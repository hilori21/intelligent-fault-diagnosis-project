const { CaptureFile, LogRecord, FaultDiagnosis, FaultRule, Protocol, DiagnosisEvidence } = require('../models');

class DashboardRepository {
  /**
   * Operation 14: Retrieve dashboard-related database information.
   */
  async getDashboardSummary() {
    const total_capture_files = await CaptureFile.countDocuments();
    const total_log_records = await LogRecord.countDocuments();

    // Group files by status
    const fileStatusAgg = await CaptureFile.aggregate([
      { $group: { _id: '$processing_status', count: { $sum: 1 } } }
    ]);
    const capture_files_by_status = {};
    for (const item of fileStatusAgg) {
      if (item._id) capture_files_by_status[item._id] = item.count;
    }

    // Protocol distribution
    const protoAgg = await LogRecord.aggregate([
      { $group: { _id: '$protocol_id', count: { $sum: 1 } } }
    ]);
    const protocol_distribution = {};
    for (const p of protoAgg) {
      const proto = await Protocol.findOne({ protocol_id: p._id }).lean();
      const name = proto ? proto.protocol_name : `Proto_${p._id}`;
      protocol_distribution[name] = p.count;
    }

    // Fault diagnoses by severity - ensure all 4 severities default to 0
    const sevAgg = await FaultDiagnosis.aggregate([
      { $group: { _id: '$severity', count: { $sum: 1 } } }
    ]);
    const faults_by_severity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const s of sevAgg) {
      if (s._id && faults_by_severity[s._id] !== undefined) {
        faults_by_severity[s._id] = s.count;
      }
    }

    // Distinct abnormal log records referenced in diagnosis evidence
    const distinctAbnormalLogs = await DiagnosisEvidence.distinct('log_id');
    const abnormal_log_records = distinctAbnormalLogs.length;
    const normal_log_records = Math.max(0, total_log_records - abnormal_log_records);
    const fault_rate = total_log_records > 0
      ? Number(((abnormal_log_records / total_log_records) * 100).toFixed(2))
      : 0;

    // Active faults
    const active_faults_count = await FaultDiagnosis.countDocuments({
      status: { $in: ['ACTIVE', 'DETECTED'] }
    });

    // Recent 5 alerts
    const recentAlertsRaw = await FaultDiagnosis.find()
      .sort({ diagnosis_time: -1 })
      .limit(5)
      .lean();

    const recent_alerts = [];
    for (const d of recentAlertsRaw) {
      const rule = await FaultRule.findOne({ rule_id: d.rule_id }).lean();
      recent_alerts.push({
        diagnosis_id: d.diagnosis_id,
        category: d.fault_name || d.fault_category,
        severity: d.severity,
        reason: d.description || d.diagnosis_reason,
        status: d.status,
        time: d.diagnosis_time ? d.diagnosis_time.toISOString() : null,
        rule: rule ? (rule.rule_name || rule.alert_name) : null
      });
    }

    return {
      total_capture_files,
      total_log_records,
      normal_log_records,
      abnormal_log_records,
      fault_rate,
      capture_files_by_status,
      protocol_distribution,
      faults_by_severity,
      active_faults_count,
      recent_alerts
    };
  }
}

module.exports = new DashboardRepository();
