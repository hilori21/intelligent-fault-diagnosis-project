/**
 * Engine E4: Algorithm A - Linear Search (Sequential Rule Matching)
 * Performs a sequential scan over a collection of items (such as active fault rules,
 * log records, or packet IDs) with time complexity O(r), where r is the number of items.
 *
 * Concepts Explained:
 * Linear search inspects each element in an array one by one from index 0 to n-1
 * until a matching predicate is satisfied or the entire list is traversed.
 * It is optimal and deterministic for rule sets where order of definition matters.
 */

/**
 * Sequentially finds all items matching a predicate function.
 * @param {Array} collection - Array of items to search
 * @param {Function} predicate - Condition function returning boolean (item, index) => bool
 * @returns {Array} All matching items
 */
function linearSearchAll(collection, predicate) {
  if (!Array.isArray(collection) || typeof predicate !== 'function') {
    return [];
  }
  const matches = [];
  for (let i = 0; i < collection.length; i++) {
    if (predicate(collection[i], i)) {
      matches.push(collection[i]);
    }
  }
  return matches;
}

/**
 * Sequentially finds the first item matching a predicate function.
 * @param {Array} collection
 * @param {Function} predicate
 * @returns {*|null} First matching item or null
 */
function linearSearchFirst(collection, predicate) {
  if (!Array.isArray(collection) || typeof predicate !== 'function') {
    return null;
  }
  for (let i = 0; i < collection.length; i++) {
    if (predicate(collection[i], i)) {
      return collection[i];
    }
  }
  return null;
}

/**
 * Finds all active fault rules applicable to a given protocol name or ID.
 * @param {Array} rules - Array of fault rule objects
 * @param {string|number} protocol - Target protocol name or ID
 * @returns {Array} Matching rules
 */
function linearSearchRulesByProtocol(rules, protocol) {
  if (!Array.isArray(rules)) return [];
  const protoStr = String(protocol).toUpperCase();

  const PROTO_ID_TO_NAME = {
    1: 'HTTP',
    2: 'FTP',
    3: 'DNS',
    4: 'DNSSEC',
    5: 'DHCP',
    6: 'SMTP',
    7: 'SNMP'
  };

  return linearSearchAll(rules, rule => {
    let rProto = String(rule.protocol || rule.protocol_name || '').toUpperCase();
    if (!rProto && rule.protocol_id && PROTO_ID_TO_NAME[rule.protocol_id]) {
      rProto = PROTO_ID_TO_NAME[rule.protocol_id];
    }
    return rProto === protoStr || (rule.protocol_id && String(rule.protocol_id) === protoStr);
  });
}

module.exports = {
  linearSearchAll,
  linearSearchFirst,
  linearSearchRulesByProtocol
};
