/**
 * Engine E4: Algorithm E - Sliding Window Deque (Burst & Anomaly Detection)
 * Implements a double-ended queue (Deque) with O(1) amortized push and pop operations.
 * Maintains an active temporal window of packet events to detect rapid bursts of errors
 * (e.g., HTTP 5xx storm, DNS NXDOMAIN flood, FTP authentication brute-force).
 *
 * Concepts Explained:
 * A Sliding Window tracks a moving subset of elements over time.
 * As time advances, expired elements that fall outside the window are popped from the front,
 * while newly arrived events are pushed to the back.
 */

class DequeNode {
  constructor(value) {
    this.value = value;
    this.next = null;
    this.prev = null;
  }
}

class Deque {
  constructor() {
    this.head = null;
    this.tail = null;
    this._size = 0;
  }

  pushBack(value) {
    const node = new DequeNode(value);
    if (!this.tail) {
      this.head = node;
      this.tail = node;
    } else {
      this.tail.next = node;
      node.prev = this.tail;
      this.tail = node;
    }
    this._size++;
  }

  popFront() {
    if (!this.head) return null;
    const value = this.head.value;
    this.head = this.head.next;
    if (this.head) {
      this.head.prev = null;
    } else {
      this.tail = null;
    }
    this._size--;
    return value;
  }

  peekFront() {
    return this.head ? this.head.value : null;
  }

  peekBack() {
    return this.tail ? this.tail.value : null;
  }

  get size() {
    return this._size;
  }

  toArray() {
    const arr = [];
    let curr = this.head;
    while (curr) {
      arr.push(curr.value);
      curr = curr.next;
    }
    return arr;
  }

  clear() {
    this.head = null;
    this.tail = null;
    this._size = 0;
  }
}

class SlidingWindowAnomalyDetector {
  /**
   * @param {number} windowMs - Time duration of sliding window in ms (e.g. 5000ms)
   * @param {number} burstThreshold - Minimum number of error events in window to trigger burst alert
   */
  constructor(windowMs = 5000, burstThreshold = 3) {
    this.windowMs = windowMs;
    this.burstThreshold = burstThreshold;
    this.deque = new Deque();
  }

  /**
   * Adds an event and slides the window forward, evicting expired entries.
   * @param {object} event - { timestamp: Date|string, logId: number, isError: boolean, protocol: string }
   * @returns {object|null} Burst anomaly event if threshold is exceeded, else null
   */
  addEvent(event) {
    if (!event || !event.isError) return null;

    const eventTime = new Date(event.timestamp || Date.now()).getTime();

    // 1. Evict events from front that fall outside the [eventTime - windowMs, eventTime] window
    while (this.deque.size > 0) {
      const front = this.deque.peekFront();
      const frontTime = new Date(front.timestamp || 0).getTime();
      if (eventTime - frontTime > this.windowMs) {
        this.deque.popFront();
      } else {
        break;
      }
    }

    // 2. Add current error event to back of deque in O(1)
    this.deque.pushBack({
      ...event,
      timestampMs: eventTime
    });

    // 3. Check burst threshold
    if (this.deque.size >= this.burstThreshold) {
      const windowEvents = this.deque.toArray();
      return {
        anomaly_type: 'ERROR_BURST',
        protocol: event.protocol || 'GLOBAL',
        count_in_window: this.deque.size,
        window_duration_ms: this.windowMs,
        first_event_time: windowEvents[0].timestamp,
        latest_event_time: event.timestamp,
        supporting_log_ids: windowEvents.map(e => e.logId).filter(Boolean)
      };
    }

    return null;
  }

  reset() {
    this.deque.clear();
  }
}

module.exports = {
  Deque,
  SlidingWindowAnomalyDetector
};
