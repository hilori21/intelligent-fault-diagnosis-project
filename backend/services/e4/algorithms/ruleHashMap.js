/**
 * Engine E4: Algorithm C - HashMap (Fast Rule Lookup & Diagnosis Deduplication)
 * Implements hash table structures providing O(1) average-time operations for:
 * 1. Protocol-to-rules indexing (instant retrieval of active rules for any protocol)
 * 2. Rule ID lookup (instant retrieval of rule definitions)
 * 3. Diagnosis deduplication (aggregating repetitive fault occurrences into consolidated diagnoses
 *    with complete evidence chains)
 */

class RuleHashMap {
  constructor() {
    this._rulesById = new Map();
    this._rulesByProtocol = new Map();
    this._size = 0;
  }

  /**
   * Clears all indexed entries.
   */
  clear() {
    this._rulesById.clear();
    this._rulesByProtocol.clear();
    this._size = 0;
  }

  /**
   * Indexes a list of fault rules in O(n) preprocessing time, enabling O(1) queries.
   * @param {Array<object>} rules
   */
  indexRules(rules) {
    this.clear();
    if (!Array.isArray(rules)) return;

    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const ruleId = rule.rule_id || i + 1;
      this._rulesById.set(ruleId, rule);

      const PROTO_ID_TO_NAME = {
        1: 'HTTP',
        2: 'FTP',
        3: 'DNS',
        4: 'DNSSEC',
        5: 'DHCP',
        6: 'SMTP',
        7: 'SNMP'
      };

      // Index by protocol name and ID
      let protoKey = String(rule.protocol || rule.protocol_name || '').toUpperCase();
      if (!protoKey && rule.protocol_id && PROTO_ID_TO_NAME[rule.protocol_id]) {
        protoKey = PROTO_ID_TO_NAME[rule.protocol_id];
      }

      if (protoKey) {
        if (!this._rulesByProtocol.has(protoKey)) {
          this._rulesByProtocol.set(protoKey, []);
        }
        this._rulesByProtocol.get(protoKey).push(rule);
      }

      if (rule.protocol_id) {
        const idKey = String(rule.protocol_id);
        if (!this._rulesByProtocol.has(idKey)) {
          this._rulesByProtocol.set(idKey, []);
        }
        this._rulesByProtocol.get(idKey).push(rule);
      }

      this._size++;
    }
  }

  /**
   * Retrieves a rule by its ID in O(1) time.
   * @param {number|string} ruleId
   * @returns {object|null}
   */
  getRuleById(ruleId) {
    return this._rulesById.get(Number(ruleId)) || null;
  }

  /**
   * Retrieves all rules for a given protocol in O(1) time.
   * @param {string|number} protocol - Protocol name (e.g. 'DNS') or protocol_id (e.g. 3)
   * @returns {Array<object>}
   */
  getRulesByProtocol(protocol) {
    if (!protocol) return [];
    const key = String(protocol).toUpperCase();
    return this._rulesByProtocol.get(key) || [];
  }

  /**
   * Returns total indexed rules count.
   */
  get size() {
    return this._size;
  }
}

class DiagnosisDeduplicationMap {
  constructor() {
    this._map = new Map();
  }

  /**
   * Computes a deterministic hash key for a diagnosis based on its root signature.
   */
  static computeKey(faultName, protocolId, srcIp, dstIp) {
    return `${faultName}::${protocolId || 0}::${srcIp || '*'}=>${dstIp || '*'}`;
  }

  /**
   * Inserts or aggregates a diagnosis into the hash map in O(1) time.
   * If a matching diagnosis signature exists, it merges evidence log IDs.
   * @param {object} diagnosis
   * @param {number} logId - Associated evidence log record ID
   */
  addOrMerge(diagnosis, logId = null) {
    const key = DiagnosisDeduplicationMap.computeKey(
      diagnosis.fault_name,
      diagnosis.protocol_id,
      diagnosis.source_ip,
      diagnosis.destination_ip
    );

    if (this._map.has(key)) {
      const existing = this._map.get(key);
      existing.occurrence_count = (existing.occurrence_count || 1) + 1;
      if (logId && !existing.evidence_log_ids.includes(logId)) {
        existing.evidence_log_ids.push(logId);
      }
      // Upgrade severity if incoming is higher priority
      const severityOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
      if (severityOrder[diagnosis.severity] > severityOrder[existing.severity]) {
        existing.severity = diagnosis.severity;
      }
      return existing;
    }

    const newEntry = {
      ...diagnosis,
      occurrence_count: 1,
      evidence_log_ids: logId ? [logId] : (diagnosis.evidence_log_ids || [])
    };
    this._map.set(key, newEntry);
    return newEntry;
  }

  /**
   * Returns all deduplicated diagnosis entries as an array.
   * @returns {Array<object>}
   */
  toArray() {
    return Array.from(this._map.values());
  }

  clear() {
    this._map.clear();
  }
}

module.exports = {
  RuleHashMap,
  DiagnosisDeduplicationMap
};
