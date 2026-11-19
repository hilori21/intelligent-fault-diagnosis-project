import React, { useState, useEffect } from "react";
import { dashboardAPI, diagnosisAPI } from "../services/api";

function Reports() {
  const [stats, setStats] = useState({
    totalLogs: 0,
    normalEvents: 0,
    abnormalEvents: 0,
    detectedFaults: 0,
    activeAlerts: 0,
    filesCount: 0
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    dashboardAPI.getStats()
      .then(data => setStats(data))
      .catch(err => console.error("Failed to load report stats:", err))
      .finally(() => setLoading(false));
  }, []);

  const reportItems = [
    { name: "Total Network Logs Ingested", value: stats.totalLogs, icon: "📋" },
    { name: "Normal Events (Nominal)", value: stats.normalEvents, icon: "🟢" },
    { name: "Abnormal Events (Flagged)", value: stats.abnormalEvents, icon: "⚠️" },
    { name: "Diagnosed Faults (Engine E4)", value: stats.detectedFaults, icon: "🔍" },
    { name: "Active Alert Rules", value: stats.activeAlerts || 7, icon: "🔔" },
  ];

  const handleExportJSON = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(stats, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `network_diagnosis_report_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  return (
    <section className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h3 style={{ margin: 0 }}>Network Diagnostic Reports & Analytics</h3>
          <p className="panel-subtitle" style={{ margin: "4px 0 0 0" }}>
            Aggregated system metrics from MongoDB Compass across all 7 monitored protocols
          </p>
        </div>

        <button
          type="button"
          className="filter-btn"
          onClick={handleExportJSON}
          style={{ padding: "8px 14px", background: "#1e293b", border: "1px solid #38bdf8", color: "#38bdf8" }}
        >
          📥 Export Diagnostic Report (JSON)
        </button>
      </div>

      <div className="report-grid">
        {reportItems.map((report) => (
          <div className="report-card" key={report.name}>
            <p style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span>{report.name}</span>
              <span>{report.icon}</span>
            </p>
            <h2>{loading ? "..." : report.value.toLocaleString()}</h2>
          </div>
        ))}
      </div>

      <div className="report-summary" style={{ marginTop: "24px" }}>
        <h3>Diagnostic System Integrity</h3>
        <p>
          Data processed through the strict pipeline: <strong>Engine E3 (FIFO Concurrency)</strong> → <strong>Engine E2 (Protocol Monitoring)</strong> → <strong>Engine E1 (MongoDB Ingestion)</strong> → <strong>Engine E4 (DSA Fault Diagnosis)</strong>.
        </p>
        <p>
          All protocol logs adhere to strict non-destructive persistence in MongoDB database <code>fault_diagnosis_db</code>. Fault diagnoses are prioritized using <strong>Algorithm D (Merge Sort)</strong> and verified with linked packet evidence.
        </p>
      </div>
    </section>
  );
}

export default Reports;
