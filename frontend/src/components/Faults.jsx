import React, { useState, useEffect } from "react";
import { diagnosisAPI, monitoringAPI } from "../services/api";

function Faults({ activeFileId }) {
  const [diagnoses, setDiagnoses] = useState([]);
  const [files, setFiles] = useState([]);
  const [selectedFileId, setSelectedFileId] = useState(activeFileId || 1);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [selectedDiagnosis, setSelectedDiagnosis] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const loadDiagnoses = async (fileId) => {
    if (!fileId) {
      setDiagnoses([]);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      setError("");
      const res = await diagnosisAPI.getDiagnoses(fileId);
      const items = res.data?.diagnoses || [];
      // Sort faults by severity: CRITICAL > HIGH > MEDIUM > LOW
      const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
      items.sort((a, b) => (SEVERITY_ORDER[b.severity?.toUpperCase()] || 0) - (SEVERITY_ORDER[a.severity?.toUpperCase()] || 0));
      setDiagnoses(items);
    } catch (err) {
      console.error("Failed to load diagnoses:", err);
      setError("No prior diagnoses found for this file. Click 'Run Engine E4 Diagnosis' below.");
      setDiagnoses([]);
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
          loadDiagnoses(targetId);
        } else {
          setSelectedFileId(null);
          setDiagnoses([]);
          setLoading(false);
        }
      })
      .catch(() => {
        if (activeFileId) {
          loadDiagnoses(activeFileId);
        } else {
          setDiagnoses([]);
          setLoading(false);
        }
      });
  }, [activeFileId]);

  const handleRunDiagnosis = async () => {
    try {
      setRunning(true);
      setError("");
      setMessage(`Running Engine E4 (Algorithms A-F) on Capture File #${selectedFileId}...`);
      const res = await diagnosisAPI.runDiagnosis(selectedFileId);
      setMessage(`Diagnosis complete! ${res.data?.diagnosesCount || 0} fault(s) prioritized by Algorithm D (Merge Sort).`);
      await loadDiagnoses(selectedFileId);
    } catch (err) {
      setError(err.message || "Failed to execute fault diagnosis.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h3 style={{ margin: 0 }}>Protocol Fault Analysis Engine (Engine E4)</h3>
          <p className="panel-subtitle" style={{ margin: "4px 0 0 0" }}>
            Deterministic rule-based diagnosis prioritized by Algorithm D (Merge Sort)
          </p>
        </div>

        <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
          {files.length > 0 && (
            <select
              value={selectedFileId}
              onChange={(e) => {
                const id = Number(e.target.value);
                setSelectedFileId(id);
                loadDiagnoses(id);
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

          <button
            type="button"
            className="filter-btn active"
            onClick={handleRunDiagnosis}
            disabled={running}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            {running ? "Analyzing (Algorithms A-F)..." : "⚡ Run Engine E4 Diagnosis"}
          </button>
        </div>
      </div>

      {message && <div style={{ padding: "10px 14px", background: "#064e3b", color: "#6ee7b7", borderRadius: "6px", marginBottom: "14px", fontSize: "13px" }}>{message}</div>}
      {error && <div style={{ padding: "10px 14px", background: "#450a0a", color: "#fca5a5", borderRadius: "6px", marginBottom: "14px", fontSize: "13px" }}>{error}</div>}

      {/* Diagnoses Table */}
      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Rank</th>
              <th>Severity</th>
              <th>Detected Fault Name</th>
              <th>Protocol</th>
              <th>Endpoints (Src → Dst)</th>
              <th>Root Cause Description</th>
              <th>Evidence</th>
              <th>Time</th>
              <th>Action</th>
            </tr>
          </thead>

          <tbody>
            {loading ? (
              <tr>
                <td colSpan="9" style={{ textAlign: "center", padding: "24px", color: "#94a3b8" }}>
                  Querying diagnoses from MongoDB Compass (Engine E1)...
                </td>
              </tr>
            ) : diagnoses.length === 0 ? (
              <tr>
                <td colSpan="9" style={{ textAlign: "center", padding: "24px", color: "#94a3b8" }}>
                  {selectedFileId ? `No active faults diagnosed for File #${selectedFileId}. Click ⚡ Run Engine E4 Diagnosis above.` : "No capture files processed yet. Please upload a log file via Upload / Process Log."}
                </td>
              </tr>
            ) : (
              diagnoses.map((d, index) => {
                const sev = (d.severity || "MEDIUM").toUpperCase();
                const tagClass =
                  sev === "CRITICAL" ? "critical-tag" :
                  sev === "HIGH" ? "high-tag" :
                  sev === "MEDIUM" ? "medium-tag" : "low-tag";

                const evCount = d.evidences?.length || d.evidence_log_ids?.length || 1;
                const endpoints = d.source_ip && d.destination_ip ? `${d.source_ip} → ${d.destination_ip}` : "N/A";
                const diagTime = d.diagnosis_time ? new Date(d.diagnosis_time).toLocaleTimeString() : "N/A";

                return (
                  <tr key={d.diagnosis_id || index} style={{ cursor: "pointer" }} onClick={() => setSelectedDiagnosis(d)}>
                    <td>
                      <span style={{ fontWeight: "bold", color: "#94a3b8" }}>#{index + 1}</span>
                    </td>
                    <td>
                      <span className={`tag ${tagClass}`} style={{ fontWeight: "bold" }}>
                        {sev}
                      </span>
                    </td>
                    <td>
                      <strong style={{ color: "#f8fafc" }}>{d.fault_name}</strong>
                    </td>
                    <td>
                      <span className="tag" style={{ background: "#334155", color: "#e2e8f0" }}>
                        {d.protocol_name || d.protocol || "HTTP"}
                      </span>
                    </td>
                    <td>
                      <span style={{ color: "#94a3b8", fontSize: "12px", fontFamily: "monospace" }}>
                        {endpoints}
                      </span>
                    </td>
                    <td>
                      <span style={{ color: "#cbd5e1", fontSize: "13px" }}>
                        {d.description || d.diagnosis_reason || "Rule condition matched."}
                      </span>
                    </td>
                    <td>
                      <span className="tag medium-tag">
                        📋 {evCount} evidence(s)
                      </span>
                    </td>
                    <td>
                      <span style={{ color: "#94a3b8", fontSize: "12px" }}>
                        {diagTime}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="filter-btn"
                        style={{ padding: "4px 8px", fontSize: "12px" }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedDiagnosis(d);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Diagnosis Detail & Evidence Modal / Drawer */}
      {selectedDiagnosis && (
        <div style={{
          marginTop: "20px",
          padding: "18px",
          background: "#0f172a",
          borderRadius: "8px",
          border: "1px solid #38bdf8",
          boxShadow: "0 4px 20px rgba(0,0,0,0.5)"
        }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "12px" }}>
            <div>
              <span className={`tag ${selectedDiagnosis.severity?.toLowerCase()}-tag`} style={{ marginRight: "8px" }}>
                {selectedDiagnosis.severity}
              </span>
              <h4 style={{ display: "inline", margin: 0, color: "#f8fafc" }}>
                {selectedDiagnosis.fault_name}
              </h4>
            </div>
            <button
              type="button"
              onClick={() => setSelectedDiagnosis(null)}
              style={{ background: "transparent", border: "none", color: "#94a3b8", fontSize: "18px", cursor: "pointer" }}
            >
              ✕
            </button>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "10px", margin: "10px 0", background: "#1e293b", padding: "10px 14px", borderRadius: "6px", fontSize: "13px" }}>
            <div><strong>Protocol: </strong>{selectedDiagnosis.protocol_name || selectedDiagnosis.protocol || "N/A"}</div>
            <div><strong>Endpoints: </strong>{selectedDiagnosis.source_ip && selectedDiagnosis.destination_ip ? `${selectedDiagnosis.source_ip} → ${selectedDiagnosis.destination_ip}` : "N/A"}</div>
            <div><strong>Detected: </strong>{selectedDiagnosis.diagnosis_time ? new Date(selectedDiagnosis.diagnosis_time).toLocaleString() : "N/A"}</div>
          </div>

          <p style={{ color: "#e2e8f0", fontSize: "14px", margin: "6px 0 8px 0" }}>
            <strong>Root Cause: </strong>{selectedDiagnosis.description || selectedDiagnosis.diagnosis_reason}
          </p>

          {(selectedDiagnosis.remediation || selectedDiagnosis.recommended_action) && (
            <p style={{ color: "#38bdf8", fontSize: "13px", margin: "6px 0 12px 0" }}>
              <strong>Remediation: </strong>{selectedDiagnosis.remediation || selectedDiagnosis.recommended_action}
            </p>
          )}

          <h5 style={{ margin: "14px 0 6px 0", color: "#38bdf8" }}>Linked Packet Evidence (Engine E1 Foreign Reference):</h5>
          <div style={{ background: "#1e293b", padding: "10px 14px", borderRadius: "6px" }}>
            {selectedDiagnosis.evidences && selectedDiagnosis.evidences.length > 0 ? (
              <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "13px", color: "#cbd5e1" }}>
                {selectedDiagnosis.evidences.map((ev, i) => (
                  <li key={i} style={{ marginBottom: "4px" }}>
                    <strong>Log #{ev.log_id}: </strong>{ev.evidence_description}
                  </li>
                ))}
              </ul>
            ) : selectedDiagnosis.evidence_log_ids && selectedDiagnosis.evidence_log_ids.length > 0 ? (
              <p style={{ margin: 0, fontSize: "13px", color: "#cbd5e1" }}>
                Supporting Log IDs: {selectedDiagnosis.evidence_log_ids.join(", ")}
              </p>
            ) : (
              <p style={{ margin: 0, fontSize: "13px", color: "#94a3b8" }}>
                General diagnostic evidence linked via Rule #{selectedDiagnosis.rule_id || 1}.
              </p>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

export default Faults;
