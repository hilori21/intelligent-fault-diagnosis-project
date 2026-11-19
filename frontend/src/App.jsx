import React, { useState, useEffect } from "react";
import "./App.css";
import Login from "./components/Login";
import Upload from "./components/Upload";
import Logs from "./components/Logs";
import Protocols from "./components/Protocols";
import Faults from "./components/Faults";
import Alerts from "./components/Alerts";
import Reports from "./components/Reports";
import { authAPI, dashboardAPI, diagnosisAPI, monitoringAPI } from "./services/api";

function App() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [isLoggedIn, setIsLoggedIn] = useState(authAPI.isLoggedIn());
  const [diagnosedFileId, setDiagnosedFileId] = useState(null);
  const [statsData, setStatsData] = useState({
    totalLogs: 0,
    normalEvents: 0,
    abnormalEvents: 0,
    detectedFaults: 0,
    activeAlerts: 0,
    faultRate: 0
  });
  const [severityCounts, setSeverityCounts] = useState({
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  });
  const [protocolShares, setProtocolShares] = useState([
    ["HTTP", 0],
    ["DNS", 0],
    ["DNSSEC", 0],
    ["SMTP", 0],
    ["FTP", 0],
    ["DHCP", 0],
    ["SNMP", 0],
  ]);

  const menuItems = [
    "Dashboard",
    "Upload",
    "Logs",
    "Protocols",
    "Faults",
    "Alerts",
    "Reports",
    "Settings",
  ];

  // Refresh live statistics from MongoDB backend
  const refreshStats = async () => {
    try {
      const stats = await dashboardAPI.getStats();
      if (stats) {
        setStatsData((prev) => ({ ...prev, ...stats }));

        if (stats.faultsBySeverity) {
          setSeverityCounts({
            CRITICAL: stats.faultsBySeverity.CRITICAL ?? 0,
            HIGH: stats.faultsBySeverity.HIGH ?? 0,
            MEDIUM: stats.faultsBySeverity.MEDIUM ?? 0,
            LOW: stats.faultsBySeverity.LOW ?? 0
          });
        }

        const protoDist = stats.protocolDistribution || {};
        const totalP = Object.values(protoDist).reduce((a, b) => a + b, 0);
        const shares = ["HTTP", "DNS", "DNSSEC", "SMTP", "FTP", "DHCP", "SNMP"].map((name) => {
          const count = protoDist[name] || 0;
          return [name, totalP > 0 ? Math.round((count / totalP) * 100) : 0];
        });
        setProtocolShares(shares);
      }
    } catch (err) {
      console.error("Dashboard stats refresh error:", err);
    }
  };

  useEffect(() => {
    if (isLoggedIn) {
      refreshStats();
    }
  }, [isLoggedIn, activePage]);

  if (!isLoggedIn) {
    return <Login onLogin={() => { setIsLoggedIn(true); refreshStats(); }} />;
  }

  const stats = [
    { title: "Total Logs", value: (statsData?.totalLogs ?? 0).toLocaleString(), icon: "📋" },
    { title: "Normal Events", value: (statsData?.normalEvents ?? 0).toLocaleString(), icon: "🟢" },
    { title: "Abnormal Events", value: (statsData?.abnormalEvents ?? 0).toLocaleString(), icon: "⚠️" },
    { title: "Detected Faults", value: (statsData?.detectedFaults ?? 0).toString(), icon: "🔍" },
    { title: "Active Alerts", value: (statsData?.activeAlerts ?? 0).toString(), icon: "🔔" },
    { title: "Fault Rate", value: `${statsData?.faultRate ?? 0}%`, icon: "📈" },
  ];

  function renderPage() {
    switch (activePage) {
      case "Upload":
        return (
          <Upload
            onTaskComplete={(newFileId) => {
              setDiagnosedFileId(newFileId);
              refreshStats();
              setActivePage("Faults");
            }}
          />
        );

      case "Logs":
        return <Logs />;

      case "Protocols":
        return <Protocols />;

      case "Faults":
        return <Faults activeFileId={diagnosedFileId} />;

      case "Alerts":
        return <Alerts activeFileId={diagnosedFileId} />;

      case "Reports":
        return <Reports />;

      case "Settings":
        return (
          <section className="panel">
            <h3>System Settings & Storage Engine</h3>
            <p className="panel-subtitle">
              Intelligent Fault Diagnosis Engine Configuration
            </p>
            <div style={{ background: "#0f172a", padding: "16px", borderRadius: "8px", border: "1px solid #334155" }}>
              <p><strong>Database:</strong> MongoDB Compass Local (<code>mongodb://127.0.0.1:27017/fault_diagnosis_db</code>)</p>
              <p><strong>Backend API:</strong> Node.js / Express on <code>http://127.0.0.1:5000</code></p>
              <p><strong>Worker Pool:</strong> 4 OS Threads via Node.js <code>worker_threads</code></p>
              <p><strong>Active Algorithms:</strong> Linear Search, Rule Engine, HashMap, Merge Sort, Sliding Window Deque, Decision Tree Classifier</p>
              <button
                type="button"
                className="filter-btn"
                onClick={() => {
                  authAPI.logout();
                  setIsLoggedIn(false);
                }}
                style={{ marginTop: "12px", background: "#b91c1c", color: "#fff" }}
              >
                Sign Out / Switch User
              </button>
            </div>
          </section>
        );

      default:
        return (
          <>
            <section className="welcome">
              <div>
                <h2>Live Network Diagnostics Overview</h2>
                <p>
                  Real-time monitoring across 7 wired network protocols. Diagnoses prioritized using Algorithm D (Merge Sort).
                </p>
              </div>

              <div style={{ display: "flex", gap: "10px" }}>
                <button
                  className="upload-button"
                  onClick={() => setActivePage("Upload")}
                >
                  + Upload / Process Log
                </button>
                <button
                  className="filter-btn"
                  onClick={refreshStats}
                  style={{ background: "#1e293b", border: "1px solid #334155", color: "#f8fafc" }}
                >
                  🔄 Refresh
                </button>
              </div>
            </section>

            <section className="stats-grid">
              {stats.map((stat) => (
                <div className="stat-card" key={stat.title}>
                  <div className="stat-top">
                    <span>{stat.title}</span>
                    <span className="stat-icon">{stat.icon}</span>
                  </div>

                  <h2>{stat.value}</h2>
                  <p>Live MongoDB Telemetry</p>
                </div>
              ))}
            </section>

            <section className="content-grid">
              <div className="panel">
                <h3>Protocol Distribution (7 Protocols)</h3>
                <p className="panel-subtitle">
                  Relative packet activity across monitored protocols
                </p>

                {protocolShares.map(([name, value]) => (
                  <div className="protocol-row" key={name}>
                    <div className="protocol-label">
                      <span>{name}</span>
                      <span>{value}%</span>
                    </div>

                    <div className="progress-track">
                      <div
                        className="progress-fill"
                        style={{ width: `${value}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>

              <div className="panel">
                <h3>Diagnosed Fault Severity</h3>
                <p className="panel-subtitle">
                  Ranked by Algorithm D (Merge Sort)
                </p>

                {[
                  ["Critical", severityCounts.CRITICAL ?? 0, "critical"],
                  ["High", severityCounts.HIGH ?? 0, "high"],
                  ["Medium", severityCounts.MEDIUM ?? 0, "medium"],
                  ["Low", severityCounts.LOW ?? 0, "low"],
                ].map(([name, value, color]) => (
                  <div className="severity-item" key={name}>
                    <span className={`severity-dot ${color}`} />
                    {name}
                    <strong>{value.toString().padStart(2, "0")}</strong>
                  </div>
                ))}

                <button
                  type="button"
                  className="filter-btn active"
                  style={{ width: "100%", marginTop: "20px", textAlign: "center" }}
                  onClick={() => setActivePage("Faults")}
                >
                  View Prioritized Faults →
                </button>
              </div>
            </section>
          </>
        );
    }
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span>🌐</span>
          <div>
            <h2>NetDiagnose</h2>
            <p>Wired Network Analysis</p>
          </div>
        </div>

        <p className="menu-heading">MAIN MENU</p>

        <nav>
          {menuItems.map((item) => (
            <button
              key={item}
              className={
                activePage === item
                  ? "nav-item active"
                  : "nav-item"
              }
              onClick={() => setActivePage(item)}
            >
              {item === "Dashboard" && "▦"}
              {item === "Upload" && "📁"}
              {item === "Logs" && "▤"}
              {item === "Protocols" && "◎"}
              {item === "Faults" && "⚠"}
              {item === "Alerts" && "♢"}
              {item === "Reports" && "▥"}
              {item === "Settings" && "⚙"}

              <span>{item}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className="status-dot" style={{ background: "#22c55e" }} />
          MongoDB Compass Live
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <h1>{activePage}</h1>
            <p>
              Intelligent Fault Diagnosis in Wired Networks (Node.js & MongoDB)
            </p>
          </div>

          <div className="profile" style={{ cursor: "pointer" }} onClick={() => setActivePage("Settings")}>
            <span style={{ color: "#4ade80" }}>● Backend Online (Port 5000)</span>
            <div className="avatar">A</div>
          </div>
        </header>

        {renderPage()}

        <footer>
          Intelligent Fault Diagnosis in Wired Networks | Multi-Engine Architecture
          <span>React 19 & Node.js Engine E5</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
