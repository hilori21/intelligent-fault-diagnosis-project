/**
 * Engine E4: Algorithm D - Merge Sort (Diagnosis Prioritization)
 * A pure O(n log n) divide-and-conquer sorting algorithm.
 * Orders diagnosis results deterministically by:
 * 1. Severity weight: CRITICAL (5) > HIGH (4) > MEDIUM (3) > LOW (2) > INFO (1)
 * 2. Occurrence / Evidence count: higher count first
 * 3. Timestamp: most recent first
 *
 * Implemented from scratch without built-in Array.prototype.sort.
 */

const SEVERITY_WEIGHTS = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

/**
 * Comparator function for two diagnosis objects.
 * Returns negative if a > b (a should come first), positive if b > a, 0 if equal.
 */
function defaultDiagnosisComparator(a, b) {
  const weightA = SEVERITY_WEIGHTS[(a.severity || 'INFO').toUpperCase()] || 0;
  const weightB = SEVERITY_WEIGHTS[(b.severity || 'INFO').toUpperCase()] || 0;

  // 1. Compare by severity weight descending
  if (weightA !== weightB) {
    return weightB - weightA;
  }

  // 2. Compare by evidence count descending
  const evCountA = (a.evidence_log_ids && a.evidence_log_ids.length) || a.occurrence_count || 0;
  const evCountB = (b.evidence_log_ids && b.evidence_log_ids.length) || b.occurrence_count || 0;
  if (evCountA !== evCountB) {
    return evCountB - evCountA;
  }

  // 3. Compare by timestamp descending
  const timeA = new Date(a.diagnosis_time || 0).getTime();
  const timeB = new Date(b.diagnosis_time || 0).getTime();
  return timeB - timeA;
}

/**
 * Merges two sorted arrays into a single sorted array.
 */
function merge(left, right, comparator) {
  const result = [];
  let i = 0;
  let j = 0;

  while (i < left.length && j < right.length) {
    if (comparator(left[i], right[j]) <= 0) {
      result.push(left[i]);
      i++;
    } else {
      result.push(right[j]);
      j++;
    }
  }

  while (i < left.length) {
    result.push(left[i]);
    i++;
  }

  while (j < right.length) {
    result.push(right[j]);
    j++;
  }

  return result;
}

/**
 * Recursively sorts an array using the divide-and-conquer Merge Sort algorithm.
 * Time Complexity: O(n log n) in all cases (worst, average, best).
 * Space Complexity: O(n) auxiliary.
 *
 * @param {Array} array - Input array
 * @param {Function} [comparator=defaultDiagnosisComparator] - Sort comparison function
 * @returns {Array} New sorted array
 */
function mergeSort(array, comparator = defaultDiagnosisComparator) {
  if (!Array.isArray(array) || array.length <= 1) {
    return Array.isArray(array) ? [...array] : [];
  }

  const mid = Math.floor(array.length / 2);
  const left = mergeSort(array.slice(0, mid), comparator);
  const right = mergeSort(array.slice(mid), comparator);

  return merge(left, right, comparator);
}

module.exports = {
  SEVERITY_WEIGHTS,
  defaultDiagnosisComparator,
  mergeSort
};
