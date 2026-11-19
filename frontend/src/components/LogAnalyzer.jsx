
import React, { useMemo, useRef, useState, useEffect } from "react";
import "./LogAnalyzer.css";
import { monitoringAPI } from "../services/api";

const PROTOCOLS = ["HTTP", "DNS", "SMTP", "FTP", "DHCP", "SNMP", "DNSSEC"];

const COLUMNS = [
  ["id", "No."],
  ["time", "Time"],
  ["source", "Source"],
  ["destination", "Destination"],
  ["protocol", "Protocol"],
  ["event", "Event"],
  ["priority", "Priority"],
  ["response", "Resp. ms"],
];

const getPriority = (line) => {
  const value = line.toLowerCase();

  if (/critical|fatal|attack|bruteforce|injection/.test(value)) return "Critical";
  if (/error|failed|failure|timeout|unreachable|denied/.test(value)) return "High";
  if (/warning|retry|unknown|malformed/.test(value)) return "Medium";

  return "Low";
};

const getProtocol = (line) => {
  const value = line.toUpperCase();

  for (const protocol of PROTOCOLS) {
    if (value.includes(protocol)) return protocol;
  }

  if (value.includes("TCP") || value.includes("UDP")) return "HTTP";
  return "Other";
};

const getIP = (line) => {
  return line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
};

const getTime = (line) => {
  const match = line.match(/\b\d{2}:\d{2}:\d{2}\b/);
  return match ? match[0] : new Date().toLocaleTimeString();
};

const getResponse = (line) => {
  const match = line.match(/(\d+)\s*ms/i);
  return match ? Number(match[1]) : 0;
};

const getReason = (priority, line) => {
  const value = line.toLowerCase();

  if (priority === "Critical") {
    return "Critical event detected. Requires immediate investigation.";
  }

  if (value.includes("timeout")) {
    return "Timeout event detected. Possible connectivity or response delay.";
  }

  if (value.includes("failed") || value.includes("failure")) {
    return "Failed operation detected. Check the related network service.";
  }

  if (value.includes("error")) {
    return "Error event detected. Further investigation is recommended.";
  }

  if (priority === "Medium") {
    return "Warning condition detected. Monitor this event.";
  }

  return "No high-priority fault keyword detected in this log line.";
};

function parseLogLine(line, index, fileName) {
  const ips = getIP(line);
  const priority = getPriority(line);

  return {
    id: index + 1,
    time: getTime(line),
    source: ips[0] || "Not available",
    destination: ips[1] || "Not available",
    protocol: getProtocol(line),
    event: line.length > 75 ? line.slice(0, 75) + "..." : line,
    raw: line,
    priority,
    response: getResponse(line),
    file: fileName,
    reason: getReason(priority, line),
  };
}

function LogAnalyzer() {
  const fileInput = useRef(null);

  const [logs, setLogs] = useState([]);
  const [files, setFiles] = useState([]);
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState("");
  const [priority, setPriority] = useState("All");
  const [sortKey, setSortKey] = useState("id");
  const [sortDirection, setSortDirection] = useState(1);
  const [threshold, setThreshold] = useState(30);
  const [toast, setToast] = useState("");

  const notify = (message) => {
    setToast(message);
    window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => setToast(""), 2500);
  };

  useEffect(() => {
    monitoringAPI.getRecords({ limit: 150 })
      .then(res => {
        const rawRecords = res.data?.records || [];
        if (rawRecords.length > 0) {
          const mapped = rawRecords.map((r, i) => {
            const raw = r.log_data || '';
            const priority = getPriority(raw);
            const conn = r.connection_detail || {};
            return {
              id: r.log_id || i + 1,
              time: r.timestamp ? new Date(r.timestamp).toLocaleTimeString() : new Date().toLocaleTimeString(),
              source: conn.source_ip ? `${conn.source_ip}:${conn.source_port || ''}` : '10.0.0.1',
              destination: conn.destination_ip ? `${conn.destination_ip}:${conn.destination_port || ''}` : '10.0.0.2',
              protocol: r.protocol?.protocol_name || getProtocol(raw),
              event: raw.length > 75 ? raw.slice(0, 75) + '...' : raw,
              raw: raw,
              priority: priority,
              response: getResponse(raw) || 12,
              file: `file_${r.file_id || 1}.pcap`,
              reason: getReason(priority, raw),
              details: r.protocol_detail || {}
            };
          });
          setLogs(mapped);
          setFiles([{ name: 'MongoDB Compass Live Database', size: '204.8', records: mapped.length }]);
        }
      })
      .catch(err => console.error('Failed to load MongoDB logs:', err));
  }, []);

  const uploadFiles = async (event) => {
    const selectedFiles = Array.from(event.target.files || []);

    if (!selectedFiles.length) return;

    const validFiles = selectedFiles.filter((file) =>
      /\.(log|txt|csv)$/i.test(file.name)
    );

    if (!validFiles.length) {
      notify("Please upload a .log, .txt or .csv file.");
      event.target.value = "";
      return;
    }

    const newLogs = [];
    const newFiles = [];

    for (const file of validFiles) {
      try {
        const content = await file.text();

        const lines = content
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);

        const startId = logs.length + newLogs.length;

        lines.forEach((line, index) => {
          newLogs.push(
            parseLogLine(line, startId + index + 1, file.name)
          );
        });

        newFiles.push({
          name: file.name,
          size: (file.size / 1024).toFixed(2),
          records: lines.length,
        });
      } catch {
        notify(`Could not read ${file.name}`);
      }
    }

    setLogs((previous) => [...previous, ...newLogs]);
    setFiles((previous) => [...previous, ...newFiles]);
    setSelected(null);
    setPriority("All");
    setFilter("");

    notify(`${newFiles.length} file(s) uploaded successfully`);
    event.target.value = "";
  };

  const resetData = () => {
    setLogs([]);
    setFiles([]);
    setSelected(null);
    setFilter("");
    setPriority("All");
    setSortKey("id");
    setSortDirection(1);

    if (fileInput.current) fileInput.current.value = "";

    notify("Log data cleared");
  };

  const filteredLogs = useMemo(() => {
    let result = logs.filter((log) => {
      const priorityMatch =
        priority === "All" || log.priority === priority;

      const searchMatch =
        !filter ||
        Object.values(log)
          .join(" ")
          .toLowerCase()
          .includes(filter.toLowerCase());

      return priorityMatch && searchMatch;
    });

    result.sort((a, b) => {
      let first = a[sortKey];
      let second = b[sortKey];

      if (sortKey === "priority") {
        const order = { Critical: 0, High: 1, Medium: 2, Low: 3 };
        first = order[first] ?? 4;
        second = order[second] ?? 4;
      }

      if (typeof first === "string") {
        return first.localeCompare(second) * sortDirection;
      }

      return ((first || 0) - (second || 0)) * sortDirection;
    });

    return result;
  }, [logs, filter, priority, sortKey, sortDirection]);

  const stats = useMemo(() => {
    const total = filteredLogs.length;

    const faults = filteredLogs.filter(
      (log) => log.priority === "Critical" || log.priority === "High"
    ).length;

    const average = total
      ? Math.round(
          filteredLogs.reduce((sum, log) => sum + log.response, 0) / total
        )
      : 0;

    return {
      total,
      faults,
      rate: total ? Math.round((faults / total) * 100) : 0,
      average,
    };
  }, [filteredLogs]);

  const protocolCounts = useMemo(() => {
    return PROTOCOLS.map((protocol) => ({
      name: protocol,
      count: filteredLogs.filter((log) => log.protocol === protocol).length,
    }));
  }, [filteredLogs]);

  const maxProtocol = Math.max(
    1,
    ...protocolCounts.map((item) => item.count)
  );

  const alerts = useMemo(() => {
    return PROTOCOLS.map((protocol) => {
      const records = logs.filter((log) => log.protocol === protocol);

      const faults = records.filter(
        (log) => log.priority === "Critical" || log.priority === "High"
      ).length;

      const rate = records.length
        ? Math.round((faults / records.length) * 100)
        : 0;

      return { protocol, records: records.length, faults, rate };
    })
      .filter((item) => item.records && item.rate > threshold)
      .sort((a, b) => b.rate - a.rate);
  }, [logs, threshold]);

  const selectedLog = logs.find((log) => log.id === selected);

  const timeline = filteredLogs.filter(
    (log) => log.priority === "Critical" || log.priority === "High"
  );

  const changeSort = (key) => {
    if (sortKey === key) {
      setSortDirection((previous) => previous * -1);
    } else {
      setSortKey(key);
      setSortDirection(1);
    }
  };

  const applyProtocolFilter = (protocol) => {
    setFilter(`protocol == ${protocol}`);
  };

  const clearFilters = () => {
    setFilter("");
    setPriority("All");
  };

  return (
    <div className="analyzer">
      {/* HEADER */}
      <header className="analyzer-topbar">
        <div className="analyzer-brand">
          <div className="brand-icon">N</div>
          <div>
            <h1>Protocol Log Analyzer</h1>
            <p>Network monitoring and fault analysis</p>
          </div>
        </div>

        <div className="analyzer-actions">
          <input
            ref={fileInput}
            type="file"
            accept=".log,.txt,.csv"
            multiple
            hidden
            onChange={uploadFiles}
          />

          <button
            className="analyzer-upload"
            onClick={() => fileInput.current?.click()}
          >
            + Upload log files
          </button>

          <button className="analyzer-reset" onClick={resetData}>
            Reset data
          </button>
        </div>

        <div className="analyzer-user">
          <span className="user-dot"></span>
          <span>network.admin</span>
        </div>
      </header>

      {/* FILTER BAR */}
      <div className="analyzer-filter">
        <div className="filter-search">
          <span>⌕</span>
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Search protocol, IP address, event or file..."
          />
        </div>

        <button className="clear-filter" onClick={clearFilters}>
          Clear filters
        </button>

        <div className="priority-filters">
          {["All", "Critical", "High", "Medium", "Low"].map((item) => (
            <button
              key={item}
              className={`priority-chip ${
                priority === item ? "active" : ""
              } ${item.toLowerCase()}`}
              onClick={() => setPriority(item)}
            >
              {item}
            </button>
          ))}
        </div>
      </div>

      {/* UPLOADED FILES */}
      {files.length > 0 && (
        <div className="uploaded-files">
          <div className="uploaded-heading">Uploaded files</div>

          {files.map((file, index) => (
            <div className="uploaded-file" key={`${file.name}-${index}`}>
              <span className="file-icon">▤</span>
              <div>
                <strong>{file.name}</strong>
                <small>
                  {file.records} records · {file.size} KB
                </small>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* MAIN CONTENT */}
      <main className="analyzer-layout">
        <section className="analyzer-main">
          {/* LOG RECORDS */}
          <div className="analyzer-card">
            <div className="card-heading">
              <div>
                <h2>Log records</h2>
                <p>Uploaded network log entries</p>
              </div>

              <span className="record-count">
                {filteredLogs.length} of {logs.length} records
              </span>
            </div>

            <div className="analyzer-table-wrapper">
              <table className="analyzer-table">
                <thead>
                  <tr>
                    {COLUMNS.map(([key, label]) => (
                      <th key={key} onClick={() => changeSort(key)}>
                        {label}
                        {sortKey === key && (
                          <span className="sort-indicator">
                            {sortDirection === 1 ? " ↑" : " ↓"}
                          </span>
                        )}
                      </th>
                    ))}
                  </tr>
                </thead>

                <tbody>
                  {filteredLogs.length ? (
                    filteredLogs.map((log) => (
                      <tr
                        key={log.id}
                        className={
                          selected === log.id ? "selected-row" : ""
                        }
                        onClick={() => setSelected(log.id)}
                      >
                        {COLUMNS.map(([key]) => (
                          <td key={key}>
                            {key === "priority" ? (
                              <span
                                className={`priority-tag ${log.priority.toLowerCase()}`}
                              >
                                {log.priority}
                              </span>
                            ) : (
                              log[key]
                            )}
                          </td>
                        ))}
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={8}>
                        <div className="analyzer-empty">
                          <div className="empty-icon">⇧</div>
                          <h3>
                            {logs.length
                              ? "No matching records"
                              : "No log records available"}
                          </h3>
                          <p>
                            {logs.length
                              ? "Try clearing your filters."
                              : "Upload a .log, .txt or .csv file to view network log records here."}
                          </p>

                          {!logs.length && (
                            <button
                              className="empty-upload"
                              onClick={() => fileInput.current?.click()}
                            >
                              Upload your first log file
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* RECORD DETAILS */}
          <div className="analyzer-card details-card">
            <div className="card-heading">
              <div>
                <h2>Record details and diagnosis</h2>
                <p>Selected log information and probable cause</p>
              </div>
            </div>

            {selectedLog ? (
              <div className="record-details">
                {[
                  ["Record", selectedLog.id],
                  ["Time", selectedLog.time],
                  ["Source", selectedLog.source],
                  ["Destination", selectedLog.destination],
                  ["Protocol", selectedLog.protocol],
                  ["Event", selectedLog.event],
                  ["Priority", selectedLog.priority],
                  ["Response time", `${selectedLog.response} ms`],
                  ["File", selectedLog.file],
                ].map(([label, value]) => (
                  <div className="detail-item" key={label}>
                    <span>{label}</span>
                    <strong>{value}</strong>
                  </div>
                ))}

                <div className="diagnosis-box">
                  <span>DIAGNOSTIC REASON</span>
                  <p>{selectedLog.reason}</p>
                </div>

                <div className="raw-log">
                  <span>ORIGINAL LOG ENTRY</span>
                  <code>{selectedLog.raw}</code>
                </div>
              </div>
            ) : (
              <div className="details-empty">
                Select a record in the table to view its details and diagnosis.
              </div>
            )}
          </div>
        </section>

        {/* RIGHT SIDEBAR */}
        <aside className="analyzer-sidebar">
          {/* STATISTICS */}
          <div className="analyzer-card">
            <div className="card-heading">
              <div>
                <h2>Statistics</h2>
                <p>Based on current filter</p>
              </div>
              <span className="live-indicator">LIVE</span>
            </div>

            <div className="stats-grid">
              <div className="stat-box blue-stat">
                <span>Total records</span>
                <strong>{stats.total}</strong>
              </div>

              <div className="stat-box red-stat">
                <span>Critical / High</span>
                <strong>{stats.faults}</strong>
              </div>

              <div className="stat-box orange-stat">
                <span>Fault rate</span>
                <strong>{stats.rate}%</strong>
              </div>

              <div className="stat-box green-stat">
                <span>Avg. response</span>
                <strong>{stats.average} ms</strong>
              </div>
            </div>
          </div>

          {/* PROTOCOLS */}
          <div className="analyzer-card">
            <div className="card-heading">
              <div>
                <h2>Records per protocol</h2>
                <p>Click a protocol to filter</p>
              </div>
            </div>

            <div className="protocol-list">
              {protocolCounts.map((item) => (
                <button
                  className="protocol-row"
                  key={item.name}
                  onClick={() => applyProtocolFilter(item.name)}
                >
                  <div className="protocol-label">
                    <span>{item.name}</span>
                    <strong>{item.count}</strong>
                  </div>

                  <div className="protocol-track">
                    <div
                      className="protocol-fill"
                      style={{
                        width: `${(item.count / maxProtocol) * 100}%`,
                      }}
                    ></div>
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* TIMELINE */}
          <div className="analyzer-card">
            <div className="card-heading">
              <div>
                <h2>Faults over time</h2>
                <p>Critical and high-priority events</p>
              </div>
            </div>

            {timeline.length ? (
              <div className="fault-timeline">
                {timeline.slice(-6).reverse().map((log) => (
                  <div className="timeline-entry" key={log.id}>
                    <span
                      className={`timeline-dot ${log.priority.toLowerCase()}`}
                    ></span>
                    <div>
                      <strong>{log.protocol} · {log.priority}</strong>
                      <span>{log.time} — Record #{log.id}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="sidebar-empty">
                No fault events available.
              </div>
            )}
          </div>

          {/* ALERTS */}
          <div className="analyzer-card">
            <div className="card-heading">
              <div>
                <h2>Fault alerts</h2>
                <p>Protocol fault-rate threshold</p>
              </div>
            </div>

            <div className="threshold-control">
              <label>Alert above</label>
              <strong>{threshold}%</strong>
            </div>

            <input
              className="threshold-slider"
              type="range"
              min="5"
              max="80"
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
            />

            {alerts.length ? (
              alerts.map((alert) => (
                <div className="fault-alert" key={alert.protocol}>
                  <strong>{alert.protocol}: {alert.rate}% fault rate</strong>
                  <span>
                    {alert.faults} of {alert.records} records are critical or
                    high.
                  </span>
                </div>
              ))
            ) : (
              <div className="sidebar-empty">
                No protocol is above the {threshold}% threshold.
              </div>
            )}
          </div>
        </aside>
      </main>

      {/* FOOTER */}
      <footer className="analyzer-footer">
        <span>
          Filter: {filter || "None"} | Priority: {priority} | Records:{" "}
          {filteredLogs.length}
        </span>
        <span>NetDiagnose · Protocol Log Analyzer</span>
      </footer>

      {toast && <div className="analyzer-toast">{toast}</div>}
    </div>
  );
}

export default LogAnalyzer;
