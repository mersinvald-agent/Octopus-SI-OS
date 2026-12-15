const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");
const { spawnSync } = require("node:child_process");
const { once } = require("node:events");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { WebSocketServer } = require("ws");
const { buildRemoteBridgeBundle } = require("./build-remote-bridge.cjs");
const { createSshProfileStore, buildSshBaseArgs, parseRemoteSshStartupOptions, validateSshProfileDraft } = require("../electron/sshProfiles.cjs");
const { createSshRemoteClient, syncLocalHomeOverSsh, shellSingleQuote } = require("../electron/sshRemoteClient.cjs");
const { createSshEnvironmentResolver } = require("../electron/sshEnvironment.cjs");
const { buildNodeFindSnippet } = require("../electron/sshRemoteNode.cjs");
const { readBridgeLines } = require("../electron/remoteBridgeFraming.cjs");
const { projectionReadRequest } = require("../electron/projectionReadContract.cjs");
const { defaultInterfaceEndpoint } = require("../electron/interfaceTransport.cjs");
const { inspectTargetHomeLocal, planHomeStateSync, applyHomeStateSyncBundleToLocalTarget } = require("../electron/homeStateSync.cjs");

const LIB = "registry/artifact/artifact-system-library/entries";
function temporary(t) {
  const root = fs.mkdtempSync("/tmp/oct-ssh-");
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function put(root, name, value) {
  const file = path.join(root, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
  return file;
}
const entry = (id, text) => ({ id, schema_version: 1, title: id, description: id, applicability: id, state: "active", scope: {}, selection: {}, content: { text } });

function nextEvent(client, event, predicate, ms = 5000) {
  return new Promise((resolve, reject) => {
    const listener = value => {
      if (!predicate(value)) return;
      clearTimeout(timeout);
      client.off(event, listener);
      resolve(value);
    };
    const timeout = setTimeout(() => {
      client.off(event, listener);
      reject(new Error("Timed out waiting for " + event));
    }, ms);
    client.on(event, listener);
  });
}

test("named profiles persist independently and switching A to B to Local retires the SSH session", t => {
  const root = temporary(t);
  const filePath = path.join(root, "profiles.json");
  const store = createSshProfileStore({ filePath });
  const a = store.save({ host: "alpha", name: "A" }).profile;
  const b = store.save({ host: "beta", name: "B", port: 2222 }).profile;
  assert.equal(createSshProfileStore({ filePath }).list().length, 2);
  const updated = store.save({ ...b, remoteHome: "/srv/octopus" }).profile;
  assert.equal(updated.id, b.id);
  const copy = store.save({ ...a, id: undefined, name: "A copy" }).profile;
  assert.notEqual(copy.id, a.id);
  assert.equal(store.remove(copy.id).removed, true);
  const { switchClientTarget } = require("../electron/remoteClientWindow.cjs");
  const events = [];
  const open = profile => {
    const window = { name: profile?.name ?? "Local", projection: new Map(), sockets: new Set(["bridge", "terminal", "watcher"]) };
    events.push("open " + window.name);
    return window;
  };
  const retire = window => {
    window.sockets.clear(); window.projection.clear();
    events.push("retire " + window.name);
  };
  const first = switchClientTarget({ open, retire, next: a });
  first.projection.set("fixture", "alpha artifact");
  const second = switchClientTarget({ open, retire, previous: first, next: updated });
  assert.equal(first.sockets.size, 0);
  assert.equal(second.projection.has("fixture"), false);
  const local = switchClientTarget({ open, retire, previous: second, next: null });
  assert.equal(second.sockets.size, 0);
  assert.equal(local.name, "Local");
  assert.deepEqual(events, ["open A", "open B", "retire A", "open Local", "retire B"]);
});

test("macOS SSH environment preserves explicit sockets, bounds launchctl and caches discoveries", () => {
  const env = { PATH: "/usr/bin", OTHER: "kept" };
  let calls = 0, time = 0;
  const resolve = createSshEnvironmentResolver({
    platform: "darwin", now: () => time,
    lookup(file, args, options) {
      calls += 1;
      assert.equal(file, "/bin/launchctl");
      assert.deepEqual(args, ["getenv", "SSH_AUTH_SOCK"]);
      assert.equal(options.env, env);
      assert.ok(options.timeout <= 500 && options.maxBuffer <= 4096);
      return "/private/tmp/agent-" + calls + "/Listeners\n";
    },
  });
  for (const explicit of ["/explicit/agent.sock", ""]) {
    const supplied = { ...env, SSH_AUTH_SOCK: explicit };
    assert.equal(resolve(supplied), supplied);
  }
  assert.equal(calls, 0);
  const resolved = { ...env, SSH_AUTH_SOCK: "/private/tmp/agent-1/Listeners" };
  assert.deepEqual(resolve(env), resolved);
  assert.deepEqual(resolve(env), resolved);
  assert.equal(Object.hasOwn(env, "SSH_AUTH_SOCK"), false);
  assert.equal(calls, 1);
  time += 31_000;
  assert.equal(resolve(env).SSH_AUTH_SOCK, "/private/tmp/agent-2/Listeners");
  assert.equal(createSshEnvironmentResolver({ platform: "linux", lookup: () => assert.fail("no launchctl on Linux") })(env), env);
});

test("missing or malformed launchd agent sockets leave the environment intact and retry after a short cache", () => {
  let calls = 0, time = 0;
  const env = { PATH: "/usr/bin" };
  const resolve = createSshEnvironmentResolver({
    platform: "darwin", now: () => time,
    lookup() {
      calls += 1;
      if (calls === 1) throw new Error("launchctl timed out");
      if (calls === 2) return "SSH_AUTH_SOCK not found\n";
      return "/tmp/socket\n";
    },
  });
  assert.equal(resolve(env), env);
  assert.equal(resolve(env), env);
  assert.equal(calls, 1);
  time += 6000;
  assert.equal(resolve(env), env);
  time += 6000;
  assert.equal(resolve(env).SSH_AUTH_SOCK, "/tmp/socket");
});

test("the remote Node resolver uses only the selected dotenv assignment and skips older Node versions", t => {
  const root = temporary(t);
  const makeNode = (file, version) => {
    const executable = put(root, file, '#!/bin/sh\nprintf "%s\\n" ' + shellSingleQuote(version) + '\n');
    fs.chmodSync(executable, 0o700);
    return executable;
  };
  const oldNode = makeNode("bin/node", "v22.23.3");
  const envNode = makeNode("bin/new-node", "v25.0.0");
  const customNode = makeNode("path with space/node", "v24.22.3");
  const installedNode = makeNode(".local/share/octopus-node/bin/node", "v24.5.1");
  put(root, "Custom Home/.env",
    'touch "' + root + '/unexpected-side-effect"\nexport OCTOPUS_NODE = "' + customNode + '" # use this Node\r\n');
  const run = (explicit, OCTOPUS_NODE) => spawnSync("/bin/sh", ["-c",
    buildNodeFindSnippet(explicit, "~/Custom Home", shellSingleQuote) + '\nprintf "%s\\n" "$NODE_BIN"'],
    { env: { HOME: root, PATH: root + "/bin:/usr/bin:/bin", OCTOPUS_NODE }, encoding: "utf8" });
  assert.equal(run(null, envNode).stdout.trim(), envNode);
  assert.equal(run(null, oldNode).stdout.trim(), customNode);
  assert.equal(fs.existsSync(path.join(root, "unexpected-side-effect")), false);
  fs.unlinkSync(customNode);
  assert.equal(run(null, oldNode).stdout.trim(), installedNode);
  const explicitOld = run(oldNode, envNode);
  assert.equal(explicitOld.status, 42, "an explicit incompatible path must not silently fall back");
  assert.match(explicitOld.stderr, /Configured Remote Node .*v22\.23\.3/);
});

test("remote projection bursts stay below the bridge pending-request limit", async () => {
  const { createRemoteProjectionQueue } = require("../electron/remoteProjectionQueue.cjs");
  const queue = createRemoteProjectionQueue();
  let active = 0, peak = 0;
  const operations = Array.from({ length: 48 }, (_, i) => queue.read(
    projectionReadRequest("projection.operator.run.activity", { run_id: "run_" + i }),
    async () => {
      active += 1;
      peak = Math.max(peak, active);
      try {
        await new Promise(resolve => setImmediate(resolve));
        if (i === 0) throw new Error("first read failed");
        return i;
      } finally { active -= 1; }
    },
  ));
  const results = await Promise.allSettled(operations);
  assert.equal(peak, 12);
  assert.equal(results[0].status, "rejected");
  assert.deepEqual(results.slice(1).map(result => result.value), Array.from({ length: 47 }, (_, i) => i + 1));
});

test("SSH profile cannot add extra destinations or override the transport", () => {
  for (const extraSshArgs of ["-i", "-vfake", "-o ProxyCommand=command", "-oRemoteCommand=command", "--", "-F a", "-J -N"]) {
    assert.throws(() => validateSshProfileDraft({ host: "homelab", extraSshArgs }), /Unsupported/);
  }
  const profile = parseRemoteSshStartupOptions(["--remote-ssh", "user@homelab", "--remote-port=2222", "--remote-ssh-arg=-J", "--remote-ssh-arg=jump"], {});
  assert.deepEqual(buildSshBaseArgs(profile).slice(-4), ["-p", "2222", "-J", "jump"]);
});

test("SSH framing handles split UTF-8, multiple frames, and oversized unterminated input", async () => {
  const input = new PassThrough();
  const lines = [];
  const receivedError = new Promise(resolve => readBridgeLines(input, { onLine: line => lines.push(line), onError: resolve, maxBytes: 24 }));
  const pair = Buffer.from('{"x":"✓"}\n{}\n');
  const split = pair.indexOf(Buffer.from("✓")) + 1;
  input.write(pair.subarray(0, split)); input.write(pair.subarray(split));
  input.write(Buffer.alloc(24));
  assert.deepEqual(lines, ['{"x":"✓"}', "{}"]);
  assert.match((await receivedError).message, /byte limit/);
});

test("bundled SSH bridge reads real projections, notifies, hands in to a remote socket and reconnects", { timeout: 20000 }, async t => {
  const root = temporary(t);
  const home = path.join(root, "home with space");
  const bundlePath = path.join(root, "bundle.cjs");
  await buildRemoteBridgeBundle({ outfile: bundlePath });
  const authPath = put(home, "state/runtime-instance/state.json", "{}");
  const status = net.createServer(socket => socket.on("data", () => socket.end(JSON.stringify({
    outcome: "status", started_at_unix_ms: 1, phase: "ready", stopping: null, pid: 1, interface_failures: [],
  }) + "\n")));
  status.listen(path.join(path.dirname(authPath), "control.sock"));
  await once(status, "listening");
  t.after(() => status.close());
  put(home, "ledger/movements.jsonl", "");
  fs.mkdirSync(path.join(home, "state/runs"));
  put(home, "registry/interface/provide/interface.json", {
    id: "provide", interface_type: "world", role: "provider", direction: "bidirectional", source_names: ["model"],
    interface_driver_config: { private_config: { model: "test-model" } },
  });
  put(home, "registry/interface/receive/interface.json", { id: "receive", interface_type: "world", role: "user", direction: "bidirectional", source_names: ["test"] });
  put(home, "registry/interface/receive/activation.json", {
    schema_version: 1, interface: "receive", activations: [{ activation_driver_ref: "app_server_transport", config: { bind_interface_socket_when_env_unset: true } }],
  });
  const socket = defaultInterfaceEndpoint(home, "receive").slice("unix://".length);
  fs.mkdirSync(path.dirname(socket), { recursive: true });
  const server = new WebSocketServer({ server: (() => {
    const http = require("node:http").createServer();
    http.listen(socket);
    t.after(() => http.close());
    return http;
  })() });
  const seen = [];
  server.on("connection", ws => ws.on("message", body => {
    const manifest = JSON.parse(body);
    seen.push({ manifest, payload: JSON.parse(fs.readFileSync(manifest.payload_path, "utf8")) });
    ws.send(JSON.stringify({ admitted: { seq: 17 } }));
  }));
  t.after(() => { for (const ws of server.clients) ws.terminate(); server.close(); });

  const olderNode = put(root, "nix-bin/node", '#!/bin/sh\necho "v22.23.3"\n');
  fs.chmodSync(olderNode, 0o700);
  const installedNode = put(root, ".local/share/octopus-node/bin/node",
    '#!/bin/sh\nexec ' + shellSingleQuote(process.execPath) + ' "$@"\n');
  fs.chmodSync(installedNode, 0o700);
  const sshBinary = put(root, "ssh", "#!/bin/sh\nexport HOME=" + shellSingleQuote(root) + "\n"
    + 'export PATH="$HOME/nix-bin:$PATH"\nunset OCTOPUS_NODE\nfor last do :; done\ncase "$last" in exec\\ *) echo $$ > "$HOME/bridge.pid";; esac\nexec /bin/sh -c "$last"\n');
  fs.chmodSync(sshBinary, 0o700);
  const profile = { host: "fixture", remoteHome: home };
  const client = createSshRemoteClient({ profile, sshBinary, bundlePath });
  t.after(() => client.close());
  const connected = await client.connect();
  assert.equal(connected.hello.octopusHome, home);
  assert.equal(connected.hello.nodeVersion, process.version);
  assert.equal(connected.hello.bundleCached, false);
  assert.equal(connected.runtime.ready, true);
  assert.equal((await client.request("runtime.status")).up, true);
  const read = (method, params) => client.projectionStore.read(projectionReadRequest(method, params));
  assert.equal((await read("projection.operator.providers.list")).providers[0].model, "test-model");
  await assert.rejects(client.request("not.an.rpc"), { code: -32601 });
  assert.equal((await client.request("files.os.read", { rootId: "octopus_home", path: "ledger/movements.jsonl" })).kind, "text");
  assert.equal((await client.request("artifact.submit", { interfaceId: "receive", label: "test.event", payload: { sent: true } })).verdict.admitted.seq, 17);
  assert.deepEqual(seen.map(x => x.payload), [{ sent: true }]);
  assert.match(seen[0].manifest.payload_path, /^\/tmp\/oct-ssh-.*\/home with space\/interface-hand-in\//);

  // Drain the initial structure/socket changes so the append is not
  // intentionally coalesced into a stronger kind by the projection owner.
  await require("node:timers/promises").setTimeout(700);
  const ledgerEvent = nextEvent(client, "projection-changed", value => value.kind === "ledger");
  fs.appendFileSync(path.join(home, "ledger/movements.jsonl"), "{}\n");
  assert.equal((await ledgerEvent).kind, "ledger");
  const changes = [];
  client.on("connection-state", value => changes.push(value.state));
  const reconnected = nextEvent(client, "connection-state", value => value.state === "connected", 9000);
  process.kill(Number(fs.readFileSync(path.join(root, "bridge.pid"), "utf8")), "SIGKILL");
  assert.equal((await reconnected).hello.bundleCached, true);
  assert.ok(changes.includes("reconnecting"));
  assert.equal((await client.request("bridge.ping")).ok, true);
  assert.equal(seen.length, 1, "reconnect never replays a write");
  const source = path.join(root, "local");
  put(source, LIB + "/custom.json", entry("custom", "portable"));
  const preview = await syncLocalHomeOverSsh({ localHome: source, profile, existingClient: client });
  assert.equal(preview.mode, "dry_run");
  assert.equal(fs.existsSync(path.join(home, LIB, "custom.json")), false);
  assert.ok(preview.previewDigest);
});

test("migration imports new bytes only, strips machine configuration, and leaves triggers disabled", t => {
  const root = temporary(t), source = path.join(root, "source"), target = path.join(root, "target");
  const add = (file, value) => put(source, file, value);
  const existing = (file, value) => put(target, file, value);
  existing(LIB + "/conflict.json", entry("conflict", "keep remote"));
  existing(LIB + "/github.json", entry("github", "system"));
  existing("state/ee_instances/ee_existence.json", {});
  existing("registry/ee_template/project/ee.json", {});
  existing("registry/interface/world_cron/life.json", { processes: [] });
  existing("ledger/movements.jsonl", "REMOTE\n");
  existing("state/runs/run_live.json", "live");
  const note = JSON.stringify(entry("custom", "independent entry"), null, 1);
  add(LIB + "/custom.json", note);
  add(LIB + "/github.json", entry("github", "local builtin"));
  add(LIB + "/conflict.json", entry("conflict", "this should not replace anything"));
  add("state/ee_instances/ee_project_fixture.json", {
    ee_id: "ee_project_fixture", template_name: "project", parent_ee_id: "ee_existence", goal: "Continue project",
    config: { octopus_os: { source_folders: ["/Users/alice/code"], driver_host_slots: { x: { fs: "/tmp/local" } }, presentation: { color: "blue" } } },
    policy_narrowing: { hard_blocked_tools: ["test_tool"] },
  });
  add("registry/interface/custom_cron/interface.json", { id: "custom_cron", copy_of: "world_cron" });
  add("registry/interface/custom_cron/activation.json", {
    activations: [{ enabled: true, activation_driver_ref: "cron_life", config: { schedule: { interval_seconds: 60 } } }],
  });
  add("state/runs/run_private.json", { id: "run_private", ee: "ee_project_fixture", title: "Continue the plan", private_blob: "never copy this" });
  const preview = () => planHomeStateSync({ localHome: source, targetSnapshot: inspectTargetHomeLocal(target) });
  const plan = preview();
  assert.equal(plan.summary.totalWrites, 4);
  assert.equal(plan.summary.library.conflict, 1);
  assert.equal(plan.summary.library.skip_system, 1);
  assert.ok(plan.bundle.handoffEntry.entry.content.text.includes("Continue the plan"));
  assert.equal(fs.existsSync(path.join(target, LIB, "custom.json")), false);
  const outcome = applyHomeStateSyncBundleToLocalTarget(target, plan.bundle);
  assert.equal(outcome.applied.created.length, 4);
  assert.deepEqual(outcome.applied.failed, []);
  assert.equal(fs.readFileSync(path.join(target, LIB, "custom.json"), "utf8"), note);
  assert.match(fs.readFileSync(path.join(target, LIB, "conflict.json"), "utf8"), /keep remote/);
  assert.equal(fs.readFileSync(path.join(target, "ledger/movements.jsonl"), "utf8"), "REMOTE\n");
  assert.deepEqual(fs.readdirSync(path.join(target, "state/runs")), ["run_live.json"]);
  const project = JSON.parse(fs.readFileSync(path.join(target, "state/ee_instances/ee_project_fixture.json")));
  assert.deepEqual(project.config.octopus_os, { presentation: { color: "blue" } });
  assert.deepEqual(project.policy_narrowing, { hard_blocked_tools: ["test_tool"] });
  const activation = JSON.parse(fs.readFileSync(path.join(target, "registry/interface/custom_cron/activation.json")));
  assert.equal(activation.activations[0].enabled, false);
  assert.equal(preview().summary.totalWrites, 0);
  assert.equal(applyHomeStateSyncBundleToLocalTarget(target, plan.bundle).applied.skipped.length, 4);
  const escape = path.join(root, "out");
  fs.renameSync(path.join(target, LIB), escape);
  fs.symlinkSync(escape, path.join(target, LIB));
  assert.throws(() => applyHomeStateSyncBundleToLocalTarget(target, plan.bundle), /symlink/);
});
