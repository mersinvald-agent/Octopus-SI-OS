const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createRemoteProjectionQueue } = require("../electron/remoteProjectionQueue.cjs");
const { projectionReadRequest } = require("../electron/projectionReadContract.cjs");
const activity = (runId, afterSeq) => projectionReadRequest("projection.operator.run.activity", { run_id: runId, after_seq: afterSeq });

test("identical snapshots share a flight even at capacity; responses are not cached", async () => {
  const queue = createRemoteProjectionQueue({ concurrency: 1, maxWaiting: 1 });
  const gate = Promise.withResolvers();
  const first = queue.read(activity("home", 2), () => gate.promise);
  const waiting = queue.read(activity("task", 3), () => "task");
  const duplicate = async () => assert.fail("duplicate read dispatched");
  const joined = Array.from({ length: 250 }, () => queue.read(
    projectionReadRequest("projection.operator.run.activity", { after_seq: 2, run_id: "home" }), duplicate));
  for (const promise of joined) assert.equal(promise, first);
  assert.equal(queue.read(activity("task", 3), duplicate), waiting);
  await assert.rejects(queue.read(activity("third", 0), duplicate), { code: "ssh_projection_busy" });
  gate.resolve("home");
  assert.deepEqual(await Promise.all(joined), Array(250).fill("home"));
  assert.equal(await waiting, "task");
  assert.equal(await queue.read(activity("home", 2), () => "fresh"), "fresh");
});

test("notifications admit one follow-up per key while other queries can proceed", async () => {
  const queue = createRemoteProjectionQueue({ concurrency: 2, maxWaiting: 1 });
  const gate = Promise.withResolvers();
  const read = activity("home", 3);
  const before = queue.read(read, () => gate.promise);
  queue.advance();
  const after = queue.read(read, () => "newer");
  for (let i = 0; i < 200; i++) {
    queue.advance();
    assert.equal(queue.read(read, () => assert.fail("duplicate successor dispatched")), after);
  }
  assert.notEqual(before, after);
  assert.equal(await queue.read(activity("home", 4), () => "another cursor"), "another cursor");
  gate.resolve("older");
  assert.deepEqual(await Promise.all([before, after]), ["older", "newer"]);
});

test("queued deadlines free capacity and disconnect removes waiting and running work", async () => {
  const queue = createRemoteProjectionQueue({ concurrency: 1, maxWaiting: 1, waitMs: 25 });
  const gate = Promise.withResolvers();
  const running = queue.read(activity("home", 1), () => gate.promise);
  await assert.rejects(queue.read(activity("task", 1), () => assert.fail("stale read dispatched")),
    { code: "ssh_projection_queue_timeout" });
  const waiting = queue.read(activity("task", 1), () => assert.fail("read replayed across reconnect"));
  const checks = [running, waiting].map(promise => assert.rejects(promise, { code: "ssh_projection_disconnected" }));
  queue.reset("disconnected");
  await Promise.all(checks);
  const next = queue.read(activity("home", 1), () => "new connection");
  gate.resolve("stale");
  assert.equal(await next, "new connection");
  await assert.rejects(queue.read(activity("home", 1), () => { throw new Error("bridge timeout"); }), /bridge timeout/);
  assert.equal(await queue.read(activity("home", 1), () => "recovered"), "recovered");
});
