import React, { useState, useEffect } from "react";
import { diagnosisAPI, monitoringAPI } from "../services/api";

function Alerts({ activeFileId }) {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [files, setFiles] = useState([]);
  const [selectedFileId, setSelectedFileId] = useState(activeFileId || 1);

  const loadAlerts = async (targetId) => {
    if (!targetId) {
      setAlerts([]);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const res = await diagnosisAPI.getDiagnoses(targetId);
      const diags = res.data?.diagnoses || [];
      if (diags.length > 0) {
        const mapped = diags.map((d, i) => ({
          id: d.diagnosis_id || i + 1,
          title: `${d.severity} Alert: ${d.fault_name}`,
          message: d.description || d.diagnosis_reason,
          severity: d.severity,
          time: d.diagnosis_time ? new Date(d.diagnosis_time).toLocaleString() : new Date().toLocaleString(),
          action: d.remediation || d.recommended_action || "Investigate supporting packets in Log Explorer.",
          protocol: d.protocol_name || "",
          sourceIp: d.source_ip || "",
          destinationIp: d.destination_ip || ""
        }));
        setAlerts(mapped);
      } else {
        // Strictly no fake alerts: show empty state when no faults exist
        setAlerts([]);
      }
    } catch (err) {
      console.error("Failed to load alerts:", err);
      setAlerts([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    monitoringAPI.getFiles()
      .then(res => {
        const fileList = Array.isArray(res.data) ? res.data : (res.data?.files || []);
        setFiles(fileList);
        if (fileList.length > 0) {
          const targetId = activeFileId || fileList[0].file_id;
          setSelectedFileId(targetId);
          loadAlerts(targetId);
        } else {
          setSelectedFileId(null);
          setAlerts([]);
          setLoading(false);
        }
      })
      .catch(() => {
        if (activeFileId) {
          loadAlerts(activeFileId);
        } else {
          setAlerts([]);
          setLoading(false);
        }
      });
  }, [activeFileId]);

  return (
    <section className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h3 style={{ margin: 0 }}>Active Network Alerts & Diagnostic Triggers</h3>
          <p className="panel-subtitle" style={{ margin: "4px 0 0 0" }}>
            Real-time priority alerts generated from Engine E4 diagnosis and Engine E1 storage
          </p>
        </div>

        {files.length > 0 && (
          <select
            value={selectedFileId || ""}
            onChange={(e) => {
              const id = Number(e.target.value);
              setSelectedFileId(id);
              loadAlerts(id);
            }}
            style={{
              padding: "8px 12px",
              background: "#1e293b",
              color: "#f8fafc",
              border: "1px solid #334155",
              borderRadius: "6px",
              fontSize: "13px"
            }}
          >
            {files.map(f => (
              <option key={f.file_id} value={f.file_id}>
                File #{f.file_id}: {f.file_name} ({f.processing_status})
              </option>
            ))}
          </select>
        )}
      </div>

      {loading ? (
        <p style={{ color: "#94a3b8" }}>Loading active alerts...</p>
      ) : alerts.length === 0 ? (
        <div style={{ padding: "20px", background: "#0f172a", borderRadius: "8px", color: "#94a3b8" }}>
          No active alerts. All network protocol metrics are within nominal operational thresholds.
        </div>
      ) : (
        <div className="alerts-list">
          {alerts.map((alert) => (
            <div className="alert-card" key={alert.id} style={{ marginBottom: "12px", borderLeft: `4px solid ${
              alert.severity === "CRITICAL" ? "#ef4444" :
              alert.severity === "HIGH" ? "#f97316" :
              alert.severity === "MEDIUM" ? "#eab308" : "#3b82f6"
            }` }}>
              <div className="alert-heading">
                <h4>{alert.title}</h4>
                <span className={`tag ${alert.severity?.toLowerCase()}-tag`}>
                  {alert.severity}
                </span>
              </div>

              <p style={{ color: "#e2e8f0", margin: "6px 0" }}>{alert.message}</p>

              {alert.action && (
                <p style={{ color: "#38bdf8", fontSize: "12px", margin: "4px 0" }}>
                  <strong>Remediation:</strong> {alert.action}
                </p>
              )}

              <small style={{ color: "#94a3b8" }}>Detected: {alert.time}</small>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export default Alerts;
