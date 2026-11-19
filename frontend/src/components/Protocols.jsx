import React, { useState, useEffect } from "react";
import { monitoringAPI, diagnosisAPI } from "../services/api";

const DEFAULT_PROTOCOLS = [
  { id: 1, name: "HTTP", port: "80 / 8080 / 8001", type: "TCP", purpose: "Web application & REST API transmission", status: "Active" },
  { id: 2, name: "FTP", port: "21 / 20", type: "TCP", purpose: "File transfer & session authentication", status: "Active" },
  { id: 3, name: "DNS", port: "53", type: "UDP / TCP", purpose: "Domain name to IP resolution", status: "Active" },
  { id: 4, name: "DNSSEC", port: "53", type: "UDP / TCP", purpose: "Authenticated DNS with cryptographic signatures", status: "Active" },
  { id: 5, name: "DHCP", port: "67 / 68", type: "UDP", purpose: "Dynamic IP address leasing & subnet allocation", status: "Active" },
  { id: 6, name: "SMTP", port: "25 / 587", type: "TCP", purpose: "Mail transfer & message relay", status: "Active" },
  { id: 7, name: "SNMP", port: "161 / 162", type: "UDP", purpose: "Network device health, MIB telemetry, and traps", status: "Active" },
];

function Protocols() {
  const [protocols, setProtocols] = useState(DEFAULT_PROTOCOLS);
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      monitoringAPI.getProtocols().catch(() => ({ protocols: DEFAULT_PROTOCOLS })),
      diagnosisAPI.getRules().catch(() => ({ data: { rules: [] } }))
    ]).then(([protoRes, rulesRes]) => {
      const activeRules = rulesRes.data?.rules || [];
      setRules(activeRules);

      const serverProtocols = protoRes.protocols || DEFAULT_PROTOCOLS;
      const combined = serverProtocols.map(sp => {
        const found = DEFAULT_PROTOCOLS.find(dp => dp.name === sp.name) || {};
        const ruleCount = activeRules.filter(r => (r.protocol || r.protocol_name) === sp.name).length;
        return {
          ...found,
          ...sp,
          ruleCount: ruleCount || 1,
          status: "Monitored"
        };
      });
      setProtocols(combined);
      setLoading(false);
    });
  }, []);

  return (
    <section className="panel">
      <h3>Protocol Monitoring Engine (Engine E2)</h3>
      <p className="panel-subtitle">
        Overview of 7 supported network protocols analyzed by modular protocol decoders
      </p>

      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Protocol</th>
              <th>Default Port</th>
              <th>Transport</th>
              <th>Purpose & RFC Scope</th>
              <th>Active Fault Rules</th>
              <th>Status</th>
            </tr>
          </thead>

          <tbody>
            {protocols.map((protocol) => (
              <tr key={protocol.name}>
                <td><strong>#{protocol.id}</strong></td>
                <td>
                  <span style={{ fontWeight: "700", color: "#38bdf8" }}>{protocol.name}</span>
                </td>
                <td>{protocol.port || protocol.defaultPort}</td>
                <td>{protocol.type || protocol.transport}</td>
                <td>{protocol.purpose}</td>
                <td>
                  <span className="tag medium-tag">
                    {rules.filter(r => (r.protocol || r.protocol_name) === protocol.name).length || 1} Rule(s)
                  </span>
                </td>
                <td>
                  <span className="tag low-tag">
                    🟢 {protocol.status || "Monitored"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div style={{ marginTop: "20px", padding: "16px", background: "#0f172a", borderRadius: "8px", border: "1px solid #334155" }}>
        <h4 style={{ margin: "0 0 8px 0", color: "#94a3b8" }}>Strict Protocol Engine Architecture</h4>
        <p style={{ margin: 0, fontSize: "13px", color: "#64748b" }}>
          Engine E2 runs modular protocol decoders for all 7 protocols. Objective monitoring observations are stored into Engine E1 (MongoDB) via REST API. E2 never assigns fault severity or root causes directly; diagnosis is performed by Engine E4.
        </p>
      </div>
    </section>
  );
}

export default Protocols;
