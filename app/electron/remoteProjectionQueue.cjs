const { parseProjectionReadRequest } = require("./projectionReadContract.cjs");

function projectionKey(request) {
  return JSON.stringify(request, (_key, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
      : value);
}

// One scheduler per SSH client. Only pending work is shared; fulfilled
// snapshots are never cached here. A ledger notification separates successive
// reads of the same key, but all queued callers can use the next dispatch.
function createRemoteProjectionQueue({ concurrency = 12, maxWaiting = 128, waitMs = 45_000 } = {}) {
  const running = new Map();
  const waiting = new Map();
  let generation = 0;

  function drain() {
    for (const [key, job] of waiting) {
      if (running.size >= concurrency) break;
      if (running.has(key)) continue;
      waiting.delete(key);
      clearTimeout(job.timer);
      job.generation = generation;
      running.set(key, job);
      function settle(deliver, value) {
        if (running.get(key) !== job) return;
        running.delete(key);
        deliver(value);
        drain();
      }
      Promise.resolve().then(() => {
        if (running.get(key) !== job) return;
        return job.operation(job.request);
      }).then(value => settle(job.resolve, value), error => settle(job.reject, error));
    }
  }

  function read(value, operation) {
    let request, key;
    try { request = parseProjectionReadRequest(value); key = projectionKey(request); }
    catch (error) { return Promise.reject(error); }
    const current = running.get(key);
    if (current?.generation === generation) return current.promise;
    const queued = waiting.get(key);
    if (queued) return queued.promise;
    if (waiting.size >= maxWaiting && (running.size >= concurrency || current)) {
      return Promise.reject(Object.assign(new Error("SSH projection is busy: too many distinct reads are waiting."), {
        code: "ssh_projection_busy",
      }));
    }
    const { promise, resolve, reject } = Promise.withResolvers();
    const job = { promise, resolve, reject, request, operation };
    job.timer = setTimeout(() => {
      waiting.delete(key);
      reject(Object.assign(new Error("SSH projection read timed out before dispatch."), { code: "ssh_projection_queue_timeout" }));
    }, waitMs);
    waiting.set(key, job);
    drain();
    return promise;
  }

  function reset(reason) {
    generation += 1;
    const error = Object.assign(new Error(reason), { code: "ssh_projection_disconnected" });
    for (const job of waiting.values()) {
      clearTimeout(job.timer);
      job.reject(error);
    }
    waiting.clear();
    for (const job of running.values()) job.reject(error);
    running.clear();
  }

  return { read, reset, advance: () => { generation += 1; } };
}

module.exports = { createRemoteProjectionQueue };
