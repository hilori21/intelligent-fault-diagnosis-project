/**
 * Engine E4: Algorithms Index Exporter
 * Exports the 6 Data Structures and Algorithms for Protocol Fault Analysis:
 * - Algorithm A: Linear Search (Sequential Rule Matching)
 * - Algorithm B: Rule-Based Detection Engine (Expression Evaluator)
 * - Algorithm C: HashMap (O(1) Rule Indexing & Diagnosis Deduplication)
 * - Algorithm D: Merge Sort (O(n log n) Diagnosis Prioritization)
 * - Algorithm E: Sliding Window Deque (Burst & Anomaly Detection)
 * - Algorithm F: If-Else / Decision Tree Classification (Standardized Root-Cause Mapping)
 */

const {
  linearSearchAll,
  linearSearchFirst,
  linearSearchRulesByProtocol
} = require('./linearSearch');

const {
  resolveContextValue,
  evaluateAtom,
  evaluateRuleCondition
} = require('./ruleEngine');

const {
  RuleHashMap,
  DiagnosisDeduplicationMap
} = require('./ruleHashMap');

const {
  SEVERITY_WEIGHTS,
  defaultDiagnosisComparator,
  mergeSort
} = require('./mergeSort');

const {
  Deque,
  SlidingWindowAnomalyDetector
} = require('./slidingWindowDeque');

const { classifyFault } = require('./faultClassifier');

module.exports = {
  // Algorithm A
  linearSearchAll,
  linearSearchFirst,
  linearSearchRulesByProtocol,

  // Algorithm B
  resolveContextValue,
  evaluateAtom,
  evaluateRuleCondition,

  // Algorithm C
  RuleHashMap,
  DiagnosisDeduplicationMap,

  // Algorithm D
  SEVERITY_WEIGHTS,
  defaultDiagnosisComparator,
  mergeSort,

  // Algorithm E
  Deque,
  SlidingWindowAnomalyDetector,

  // Algorithm F
  classifyFault
};
