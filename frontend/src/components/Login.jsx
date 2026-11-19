import React, { useState } from "react";
import "./Login.css";
import { authAPI } from "../services/api";

function Login({ onLogin }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("Admin@123");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();

    if (!username.trim() || !password.trim()) {
      setError("Please enter your username/email and password.");
      return;
    }

    try {
      setLoading(true);
      setError("");
      await authAPI.login(username.trim(), password);
      if (typeof onLogin === "function") {
        onLogin();
      }
    } catch (err) {
      setError(err.message || "Invalid login credentials. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-background">
        <div className="network-circle circle-one"></div>
        <div className="network-circle circle-two"></div>
        <div className="network-circle circle-three"></div>
      </div>

      <div className="login-card">
        <div className="login-logo">N</div>

        <h1>NetDiagnose</h1>
        <p className="login-subtitle">
          Intelligent Fault Diagnosis in Wired Networks
        </p>

        <div className="login-divider"></div>

        <h2>Welcome Back</h2>
        <p className="login-description">
          Sign in to access your network monitoring dashboard.
        </p>

        <form onSubmit={handleSubmit}>
          <label>Username or Email</label>
          <input
            type="text"
            placeholder="Enter username or email (e.g. admin)"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            disabled={loading}
          />

          <label>Password</label>
          <div className="password-field">
            <input
              type={showPassword ? "text" : "password"}
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={loading}
            />

            <button
              type="button"
              onClick={() => setShowPassword(!showPassword)}
            >
              {showPassword ? "Hide" : "Show"}
            </button>
          </div>

          {error && <div className="login-error">{error}</div>}

          <button type="submit" className="login-button" disabled={loading}>
            {loading ? "Authenticating..." : "Login to Dashboard"} <span>→</span>
          </button>
        </form>

        <div className="login-security">
          <span>🔒</span>
          Secure Network Monitoring Portal (Connected to MongoDB Compass)
        </div>
      </div>

      <div className="login-footer">
        © 2026 NetDiagnose | Wired Network Analysis System
      </div>
    </div>
  );
}

export default Login;
