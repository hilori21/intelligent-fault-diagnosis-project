/**
 * Engine E5: Unified API Client Service
 * Bridges the React Frontend directly to the Node.js/Express Backend across all engines:
 * - Engine E1: Protocol data management & queries (/api/e1)
 * - Engine E2: Monitoring & indicator detection (/api/e2)
 * - Engine E3: Task submission, FIFO Ready Queue & status (/api/e3)
 * - Engine E4: Fault analysis & rule diagnoses (/api/e4)
 * - Auth: Registration, login & user session token (/api/auth)
 */

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

function getAuthHeader() {
  const token = localStorage.getItem('auth_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function apiRequest(endpoint, method = 'GET', body = null) {
  const headers = {
    'Content-Type': 'application/json',
    ...getAuthHeader()
  };

  const config = {
    method,
    headers
  };

  if (body) {
    config.body = JSON.stringify(body);
  }

  const url = `${API_BASE_URL}${endpoint}`;
  const response = await fetch(url, config);

  let data;
  try {
    data = await response.json();
  } catch (err) {
    data = { success: false, error: { message: `HTTP ${response.status} ${response.statusText}` } };
  }

  if (!response.ok || data.success === false) {
    const errorMsg = data?.error?.message || data?.message || `Request failed with status ${response.status}`;
    const error = new Error(errorMsg);
    error.status = response.status;
    error.code = data?.error?.code;
    throw error;
  }

  return data;
}

// -----------------------------------------------------------------------------
// Authentication Endpoints (/api/auth)
// -----------------------------------------------------------------------------
export const authAPI = {
  async login(username, password) {
    const res = await apiRequest('/api/auth/login', 'POST', { username, password });
    if (res.data?.token) {
      localStorage.setItem('auth_token', res.data.token);
      localStorage.setItem(
        'user_info',
        JSON.stringify(res.data.user || {
          user_id: res.data.user_id,
          username: res.data.username,
          email: res.data.email
        })
      );
    }
    return res.data;
  },

  async register(userData) {
    const res = await apiRequest('/api/auth/register', 'POST', userData);
    if (res.data?.token) {
      localStorage.setItem('auth_token', res.data.token);
      localStorage.setItem(
        'user_info',
        JSON.stringify(res.data.user || {
          user_id: res.data.user_id,
          username: res.data.username,
          email: res.data.email
        })
      );
    }
    return res.data;
  },

  async getMe() {
    return apiRequest('/api/auth/me');
  },

  logout() {
    localStorage.removeItem('auth_token');
    localStorage.removeItem('user_info');
  },

  getUser() {
    const userStr = localStorage.getItem('user_info');
    try {
      return userStr ? JSON.parse(userStr) : null;
    } catch {
      return null;
    }
  },

  isLoggedIn() {
    return Boolean(localStorage.getItem('auth_token'));
  }
};

// -----------------------------------------------------------------------------
// Engine E3: Task Management & FIFO Queue (/api/e3)
// -----------------------------------------------------------------------------
export const taskAPI = {
  async submitTask(taskData) {
    return apiRequest('/api/e3/tasks', 'POST', taskData);
  },

  async getTask(taskId) {
    return apiRequest(`/api/e3/tasks/${taskId}`);
  },

  async getQueueStatus() {
    return apiRequest('/api/e3/tasks/status');
  },

  async listTasks() {
    return apiRequest('/api/e3/tasks');
  }
};

// -----------------------------------------------------------------------------
// Engine E1 & E2: Protocol Data & Monitoring (/api/e1, /api/e2)
// -----------------------------------------------------------------------------
export const monitoringAPI = {
  async getProtocols() {
    return apiRequest('/api/e2/protocols');
  },

  async getRecords(params = {}) {
    const query = new URLSearchParams();
    if (params.file_id) query.append('file_id', params.file_id);
    if (params.protocol) query.append('protocol', params.protocol);
    if (params.page) query.append('page', params.page);
    if (params.limit) query.append('limit', params.limit);
    if (params.start_time) query.append('start_time', params.start_time);
    if (params.end_time) query.append('end_time', params.end_time);
    return apiRequest(`/api/e1/records?${query.toString()}`);
  },

  async getMetrics(fileId = 1) {
    return apiRequest(`/api/e1/metrics?file_id=${fileId}`);
  },

  async getFiles() {
    return apiRequest('/api/e1/files');
  },

  async getFileStatus(fileId) {
    return apiRequest(`/api/e2/status/${fileId}`);
  }
};

// -----------------------------------------------------------------------------
// Engine E4: Fault Diagnosis & Evidence (/api/e4)
// -----------------------------------------------------------------------------
export const diagnosisAPI = {
  async runDiagnosis(fileId) {
    return apiRequest('/api/e4/diagnose', 'POST', { file_id: Number(fileId) });
  },

  async getDiagnoses(fileId) {
    return apiRequest(`/api/e4/diagnoses/${fileId}`);
  },

  async getRules(protocol = '') {
    const query = protocol ? `?protocol=${encodeURIComponent(protocol)}` : '';
    return apiRequest(`/api/e4/rules${query}`);
  }
};

// -----------------------------------------------------------------------------
// Dashboard Analytics & System Health (/api/dashboard, /api/health)
// -----------------------------------------------------------------------------
export const dashboardAPI = {
  async getStats() {
    try {
      const res = await apiRequest('/api/dashboard/stats');
      const d = res.data || {};
      const totalLogs = d.total_log_records ?? d.totalLogs ?? 0;
      const abnormalCount = d.abnormal_log_records ?? (Object.values(d.faults_by_severity || {}).reduce((a, b) => a + b, 0) || 0);
      const normalCount = d.normal_log_records ?? Math.max(0, totalLogs - abnormalCount);
      const detectedFaults = d.active_faults_count ?? d.detectedFaults ?? 0;
      const faultRate = d.fault_rate ?? (totalLogs > 0 ? Number(((abnormalCount / totalLogs) * 100).toFixed(1)) : 0);
      const faultsBySev = {
        CRITICAL: d.faults_by_severity?.CRITICAL ?? 0,
        HIGH: d.faults_by_severity?.HIGH ?? 0,
        MEDIUM: d.faults_by_severity?.MEDIUM ?? 0,
        LOW: d.faults_by_severity?.LOW ?? 0
      };

      return {
        totalLogs,
        normalEvents: normalCount,
        abnormalEvents: abnormalCount,
        detectedFaults,
        activeAlerts: detectedFaults,
        faultRate,
        filesCount: d.total_capture_files || 0,
        protocolDistribution: d.protocol_distribution || {},
        faultsBySeverity: faultsBySev,
        recentAlerts: d.recent_alerts || []
      };
    } catch {
      return {
        totalLogs: 0,
        normalEvents: 0,
        abnormalEvents: 0,
        detectedFaults: 0,
        activeAlerts: 0,
        faultRate: 0,
        filesCount: 0,
        protocolDistribution: {},
        faultsBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
        recentAlerts: []
      };
    }
  },

  async getHealth() {
    return apiRequest('/api/health');
  }
};
