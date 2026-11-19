/**
 * Engine E4: Algorithm B - Rule-Based Detection Engine
 * Evaluates rule condition expressions against packet attributes, connection tuples,
 * and protocol-specific details extracted by Engine E2 and retrieved from Engine E1.
 *
 * Supported Condition Syntax:
 * - IN operator:      `response_code IN ('NXDOMAIN', 'SERVFAIL')`
 * - Equality:         `reply_code = 530` or `reply_code == 530`
 * - Inequality:       `error_status != 'noError'`
 * - Comparisons:      `status_code >= 500 AND status_code < 600`
 * - Null checks:      `assigned_ip IS NULL` or `key_tag IS NULL`
 * - Boolean checks:   `is_response = true AND answer_count = 0`
 * - Logical branches: `AND` / `OR` compound conditions
 */

/**
 * Extracts a property value from a combined context object.
 * Searches in:
 * 1. details (protocol-specific fields, e.g. response_code, status_code, reply_code)
 * 2. connection (connection tuple fields, e.g. source_ip, destination_ip, source_port)
 * 3. record (top-level log attributes, e.g. protocol, timestamp, frame_length)
 */
function resolveContextValue(context, fieldName) {
  if (!context || !fieldName) return undefined;
  const key = fieldName.trim();

  // 1. Check protocol details
  if (context.details && context.details[key] !== undefined) {
    return context.details[key];
  }
  // 2. Check connection details
  if (context.connection && context.connection[key] !== undefined) {
    return context.connection[key];
  }
  // 3. Check top-level record attributes
  if (context[key] !== undefined) {
    return context[key];
  }

  // Common aliases
  if (key === 'status_code' && context.details?.statusCode !== undefined) return context.details.statusCode;
  if (key === 'reply_code' && context.details?.replyCode !== undefined) return context.details.replyCode;
  if (key === 'response_code' && context.details?.responseCode !== undefined) return context.details.responseCode;
  if (key === 'error_status' && context.details?.errorStatus !== undefined) return context.details.errorStatus;

  return undefined;
}

/**
 * Evaluates a single atom predicate expression (e.g. `status_code >= 500`).
 */
function evaluateAtom(clause, context) {
  const trimmed = clause.trim();
  if (!trimmed) return true;

  // 1. IN operator: field IN ('A', 'B')
  const inMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+IN\s*\(([^)]+)\)$/i);
  if (inMatch) {
    const field = inMatch[1];
    const rawList = inMatch[2];
    const allowed = rawList.split(',').map(s => s.trim().replace(/^['"]|['"]$/g, ''));
    const val = resolveContextValue(context, field);
    return allowed.includes(String(val));
  }

  // 2. NOT IN operator: field NOT IN ('A', 'B')
  const notInMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+NOT\s+IN\s*\(([^)]+)\)$/i);
  if (notInMatch) {
    const field = notInMatch[1];
    const rawList = notInMatch[2];
    const allowed = rawList.split(',').map(s => s.trim().replace(/^['"]|['"]$/g, ''));
    const val = resolveContextValue(context, field);
    return !allowed.includes(String(val));
  }

  // 3. IS NULL check: field IS NULL
  const isNullMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+IS\s+NULL$/i);
  if (isNullMatch) {
    const val = resolveContextValue(context, isNullMatch[1]);
    return val === null || val === undefined;
  }

  // 4. IS NOT NULL check: field IS NOT NULL
  const notNullMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+IS\s+NOT\s+NULL$/i);
  if (notNullMatch) {
    const val = resolveContextValue(context, notNullMatch[1]);
    return val !== null && val !== undefined;
  }

  // 5. Comparison operators: >=, <=, !=, ==, =, >, <
  const compMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s*(>=|<=|!=|==|=|>|<)\s*(.+)$/);
  if (compMatch) {
    const field = compMatch[1];
    const op = compMatch[2];
    let expectedRaw = compMatch[3].trim().replace(/^['"]|['"]$/g, '');
    const actual = resolveContextValue(context, field);

    // Boolean coercion
    if (expectedRaw.toLowerCase() === 'true') {
      const boolActual = Boolean(actual);
      return op === '!=' ? !boolActual : boolActual;
    }
    if (expectedRaw.toLowerCase() === 'false') {
      const boolActual = Boolean(actual);
      return op === '!=' ? boolActual : !boolActual;
    }

    // Number comparison
    const numExpected = Number(expectedRaw);
    const numActual = Number(actual);
    const isNum = !isNaN(numExpected) && !isNaN(numActual) && actual !== null && actual !== '';

    if (isNum) {
      switch (op) {
        case '>=': return numActual >= numExpected;
        case '<=': return numActual <= numExpected;
        case '>':  return numActual > numExpected;
        case '<':  return numActual < numExpected;
        case '==':
        case '=':  return numActual === numExpected;
        case '!=': return numActual !== numExpected;
      }
    }

    // String comparison
    const strActual = String(actual || '');
    const strExpected = String(expectedRaw);
    switch (op) {
      case '==':
      case '=':  return strActual === strExpected;
      case '!=': return strActual !== strExpected;
      default:   return false;
    }
  }

  return false;
}

/**
 * Evaluates full condition string containing AND, OR, and parentheses.
 * @param {string} condition - Expression string
 * @param {object} context - Packet, connection, and detail attributes
 * @returns {boolean} Whether rule condition is met
 */
function evaluateRuleCondition(condition, context) {
  if (!condition || typeof condition !== 'string') return false;

  // Split OR branches first (lowest precedence)
  const orBranches = condition.split(/\s+OR\s+/i);
  for (const branch of orBranches) {
    // Inside each branch, all AND clauses must be satisfied
    const cleanBranch = branch.replace(/^\(|\)$/g, '').trim();
    const andClauses = cleanBranch.split(/\s+AND\s+/i);

    let branchPassed = true;
    for (const clause of andClauses) {
      const cleanClause = clause.replace(/^\(|\)$/g, '').trim();
      if (!evaluateAtom(cleanClause, context)) {
        branchPassed = false;
        break;
      }
    }

    // If any OR branch passes, the condition is met
    if (branchPassed) {
      return true;
    }
  }

  return false;
}

module.exports = {
  resolveContextValue,
  evaluateAtom,
  evaluateRuleCondition
};
