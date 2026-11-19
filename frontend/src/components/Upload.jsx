import React, { useState, useEffect } from "react";
import { taskAPI, diagnosisAPI } from "../services/api";

const PRESET_FILES = [
  { name: "HTTP Capture (bro.org.log)", path: "data/logs/7protocols/http/bro.org.log" },
  { name: "DNS Query Truncated (loc-29-trunc.log)", path: "data/logs/7protocols/dns/loc-29-trunc.log" },
  { name: "FTP Bruteforce (bruteforce.log)", path: "data/logs/7protocols/ftp/bruteforce.log" },
  { name: "DHCP Hardware Type (hw-type0.log)", path: "data/logs/7protocols/dhcp/hw-type0.log" },
  { name: "SMTP Message Multi-Addr (smtp-multi-addr.log)", path: "data/logs/7protocols/smtp/smtp-multi-addr.log" },
  { name: "SNMP Telemetry (snmpv1_get.log)", path: "data/logs/7protocols/snmp/snmpv1_get.log" },
  { name: "DNSSEC Validation (dnskey.log)", path: "data/logs/7protocols/dnssec/dnskey.log" }
];

function Upload({ onTaskComplete }) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [selectedPreset, setSelectedPreset] = useState(PRESET_FILES[0].path);
  const [uploadMode, setUploadMode] = useState("preset"); // 'preset' | 'file'
  const [submitting, setSubmitting] = useState(false);
  const [activeTask, setActiveTask] = useState(null);
  const [taskState, setTaskState] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [queueStatus, setQueueStatus] = useState(null);

  // Poll active task status
  useEffect(() => {
    if (!activeTask?.taskId) return;

    const interval = setInterval(async () => {
      try {
        const res = await taskAPI.getTask(activeTask.taskId);
        const data = res.data;
        setTaskState(data);

        if (data.state === "COMPLETED") {
          clearInterval(interval);
          setSubmitting(false);
          setMessage(`Task #${activeTask.taskId} completed successfully! Data monitored & saved to MongoDB.`);

          // Trigger E4 diagnosis automatically
          try {
            const targetFileId = data.fileId || data.captureFileId || activeTask.fileId || activeTask.captureFileId || 1;
            setMessage(`Task completed. Running Engine E4 fault diagnosis on File #${targetFileId}...`);
            const diagRes = await diagnosisAPI.runDiagnosis(targetFileId);
            setMessage(`Diagnosis complete! ${diagRes.data?.diagnosesCount || 0} fault(s) detected and prioritized by Merge Sort.`);
            if (typeof onTaskComplete === "function") {
              onTaskComplete(targetFileId);
            }
          } catch (diagErr) {
            console.error("Diagnosis error:", diagErr);
            if (typeof onTaskComplete === "function") {
              onTaskComplete(data.fileId || activeTask.fileId || 1);
            }
          }
        } else if (data.state === "FAILED") {
          clearInterval(interval);
          setSubmitting(false);
          setError(`Task execution failed: ${data.error?.message || "Unknown error"}`);
        }
      } catch (err) {
        console.error("Polling error:", err);
      }
    }, 500);

    return () => clearInterval(interval);
  }, [activeTask]);

  // Load queue stats
  useEffect(() => {
    taskAPI.getQueueStatus()
      .then(res => setQueueStatus(res.data))
      .catch(() => {});
  }, [activeTask]);

  function handleFileChange(event) {
    const file = event.target.files[0];
    if (!file) return;

    setSelectedFile(file);
    setMessage(`File '${file.name}' (${(file.size / 1024).toFixed(1)} KB) selected.`);
    setError("");
  }

  async function handleStartProcessing() {
    setError("");
    setMessage("");
    setSubmitting(true);

    try {
      let payload;
      if (uploadMode === "preset") {
        const preset = PRESET_FILES.find(p => p.path === selectedPreset);
        payload = {
          fileName: preset.name,
          filePath: selectedPreset,
          fileSize: 204800
        };
      } else {
        if (!selectedFile) {
          setError("Please select a PCAP or log file first.");
          setSubmitting(false);
          return;
        }
        // Read file content as text directly from browser
        const fileContent = await selectedFile.text();
        payload = {
          fileName: selectedFile.name,
          fileContent,
          fileSize: selectedFile.size
        };
      }

      const res = await taskAPI.submitTask(payload);
      setActiveTask(res.data);
      setTaskState({ state: res.data.state || "QUEUED", taskId: res.data.taskId });
      setMessage(`Task queued successfully with Task ID: #${res.data.taskId}`);
    } catch (err) {
      setError(err.message || "Failed to submit task to Engine E3.");
      setSubmitting(false);
    }
  }

  return (
    <section className="panel upload-panel">
      <h3>Concurrent Log Processing & Upload (Engine E3)</h3>
      <p className="panel-subtitle">
        Submit capture files to Engine E3's FIFO Ready Queue. Worker threads will process, monitor, and diagnose faults.
      </p>

      {/* Mode Switcher */}
      <div style={{ display: "flex", gap: "12px", marginBottom: "20px" }}>
        <button
          className={`filter-btn ${uploadMode === "preset" ? "active" : ""}`}
          onClick={() => setUploadMode("preset")}
          type="button"
        >
          Use Baseline Protocol Samples
        </button>
        <button
          className={`filter-btn ${uploadMode === "file" ? "active" : ""}`}
          onClick={() => setUploadMode("file")}
          type="button"
        >
          Upload Custom PCAP / Log
        </button>
      </div>

      {uploadMode === "preset" ? (
        <div style={{ background: "#1e293b", padding: "16px", borderRadius: "8px", marginBottom: "20px" }}>
          <label style={{ display: "block", marginBottom: "8px", fontWeight: "600", color: "#e2e8f0" }}>
            Select Verified Wired Network Protocol Capture:
          </label>
          <select
            value={selectedPreset}
            onChange={(e) => setSelectedPreset(e.target.value)}
            disabled={submitting}
            style={{
              width: "100%",
              padding: "10px",
              background: "#0f172a",
              color: "#f8fafc",
              border: "1px solid #334155",
              borderRadius: "6px",
              fontSize: "14px"
            }}
          >
            {PRESET_FILES.map((p) => (
              <option key={p.path} value={p.path}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
      ) : (
        <div className="upload-area">
          <div className="upload-icon">📁</div>
          <h3>Select PCAP / PCAPNG or Log File</h3>
          <p>Supported formats: .pcap, .pcapng, .log</p>
          <input
            type="file"
            accept=".pcap,.pcapng,.log"
            onChange={handleFileChange}
            disabled={submitting}
          />
        </div>
      )}

      {selectedFile && uploadMode === "file" && (
        <div className="selected-file" style={{ marginBottom: "16px" }}>
          <strong>Selected file:</strong>
          <p>{selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)</p>
        </div>
      )}

      {/* Submit Button */}
      <button
        type="button"
        className="login-button"
        onClick={handleStartProcessing}
        disabled={submitting}
        style={{ marginTop: "12px", maxWidth: "320px" }}
      >
        {submitting ? "Processing in Worker Pool..." : "Dispatch to Engine E3 Queue →"}
      </button>

      {/* Live Pipeline State */}
      {taskState && (
        <div style={{ marginTop: "24px", padding: "16px", background: "#0f172a", borderRadius: "8px", border: "1px solid #334155" }}>
          <h4 style={{ margin: "0 0 12px 0", color: "#38bdf8" }}>
            Task #{taskState.taskId} Lifecycle Tracking
          </h4>
          <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
            <span style={{
              padding: "4px 12px",
              borderRadius: "20px",
              fontWeight: "bold",
              fontSize: "13px",
              background:
                taskState.state === "COMPLETED" ? "#16a34a" :
                taskState.state === "RUNNING" ? "#0284c7" :
                taskState.state === "READY" ? "#eab308" :
                taskState.state === "FAILED" ? "#dc2626" : "#64748b",
              color: "#fff"
            }}>
              {taskState.state}
            </span>
            <span style={{ color: "#94a3b8", fontSize: "14px" }}>
              {taskState.state === "NEW" && "Task accepted and waiting for Mutex enqueue..."}
              {taskState.state === "READY" && "In FIFO Ready Queue, waiting for available worker thread..."}
              {taskState.state === "RUNNING" && "Worker thread active: running Engine E2 protocol analyzers..."}
              {taskState.state === "COMPLETED" && "Processing finished! Records monitored & diagnosed."}
              {taskState.state === "FAILED" && "Task encountered an error during execution."}
            </span>
          </div>
        </div>
      )}

      {message && <p className="upload-message" style={{ color: "#4ade80", marginTop: "16px" }}>{message}</p>}
      {error && <p className="upload-message" style={{ color: "#f87171", marginTop: "16px" }}>{error}</p>}

      {/* Queue Telemetry */}
      {queueStatus && (
        <div style={{ marginTop: "24px", paddingTop: "16px", borderTop: "1px solid #334155", color: "#94a3b8", fontSize: "13px" }}>
          <strong>Engine E3 Telemetry:</strong> FIFO Queue Depth: {queueStatus.queueLength || 0} / Capacity: {queueStatus.queueCapacity || 50} | Mutex: Synchronized | Workers: 4 Fixed OS Threads
        </div>
      )}
    </section>
  );
}

export default Upload;
