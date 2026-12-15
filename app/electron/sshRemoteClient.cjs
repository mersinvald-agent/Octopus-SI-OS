const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { readBridgeLines, encodeBridgeFrame } = require("./remoteBridgeFraming.cjs");
const { spawn } = require("node:child_process");
const { createRemoteProjectionQueue } = require("./remoteProjectionQueue.cjs");
const { notSent, submitChatWithRemoteAttachments } = require("./remoteAttachments.cjs");
const { sshEnvironment } = require("./sshEnvironment.cjs");
const { buildNodeFindSnippet } = require("./sshRemoteNode.cjs");
const { createHash } = require("node:crypto");
const { buildSshBaseArgs, validateSshProfileDraft } = require("./sshProfiles.cjs");
const { planHomeStateSync } = require("./homeStateSync.cjs");

const DEFAULT_RPC_TIMEOUT_MS = 30_000;
const PROJECTION_RPC_TIMEOUT_MS = 60_000;
const MAX_PENDING_GENERAL = 64;
const MAX_PENDING_LONG_POLL = 64;
const LONG_POLL_METHODS = new Set(["chat.readArtifacts"]);
const STAGING_TIMEOUT_MS = 30_000;
const RECONNECT_DELAYS_MS = [1_500, 3_000, 6_000, 10_000, 15_000];

// A read issued after an observed write must not join a flight dispatched
// before that write, even if the filesystem watch has not arrived yet.
const PROJECTION_WRITE_RPCS = new Set([
  "projection.invalidate", "chat.submitTurn", "chat.submitSteer", "chat.submitTurnControl",
  "chat.updatePins", "artifact.submit", "files.os.write", "files.workerEnv.write", "sync.applyBundle",
]);

function shellSingleQuote(value) {
  return `'${String(value).replaceAll("'", `'\\''`)}'`;
}

function resolveRemoteBridgeBundlePath(explicitPath) {
  const candidates = [
    explicitPath,
    path.resolve(__dirname, "..", "dist", "remoteBridgeBundle.cjs"),
    path.resolve(__dirname, "remoteBridgeBundle.cjs"),
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    "Remote bridge bundle not found. Run `npm --prefix app run build:remote-bridge` (or `npm --prefix app run build`) first.",
  );
}

function loadRemoteBridgeBundle(explicitPath) {
  const bundlePath = resolveRemoteBridgeBundlePath(explicitPath);
  const bytes = fs.readFileSync(bundlePath);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return {
    bundlePath,
    bytes,
    sha256,
    hashShort: sha256.slice(0, 16),
    byteLength: bytes.byteLength,
  };
}

function runSshCommand({ sshBinary = "ssh", profile, remoteCommand, stdinBytes = null, timeoutMs = STAGING_TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    const args = [...buildSshBaseArgs(profile, { tty: false }), profile.host, remoteCommand];
    const child = spawn(sshBinary, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: sshEnvironment(),
    });
    child.stdin.on("error", () => {});
    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill("SIGTERM"); } catch {}
      reject(new Error(`SSH command timed out after ${timeoutMs}ms while connecting to ${profile.host}.`));
    }, timeoutMs);

    let outputBytes = 0;
    function collect(chunks, chunk) {
      if (settled) return;
      outputBytes += chunk.length;
      if (outputBytes > 64 * 1024) {
        settled = true;
        clearTimeout(timer);
        child.kill();
        reject(new Error("SSH staging output exceeds 64 KiB."));
      } else chunks.push(chunk);
    }
    child.stdout.on("data", (chunk) => collect(stdoutChunks, chunk));
    child.stderr.on("data", (chunk) => collect(stderrChunks, chunk));
    child.once("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(error?.code === "ENOENT"
        ? `SSH binary '${sshBinary}' was not found on PATH.`
        : `SSH launch failed: ${error.message}`));
    });
    child.once("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      resolve({ code, signal, stdout, stderr });
    });

    if (stdinBytes) {
      child.stdin.end(stdinBytes);
    } else {
      child.stdin.end();
    }
  });
}

async function stageRemoteBridge({ sshBinary = "ssh", profile, bundle }) {
  const remoteFileName = `bridge-${bundle.sha256}.cjs`;
  const checkCmd = [
    buildNodeFindSnippet(profile.nodePath, profile.remoteHome, shellSingleQuote),
    'INFO=$("$NODE_BIN" -e \'console.log(JSON.stringify({node:process.execPath,version:process.version,platform:process.platform,arch:process.arch}));\') || exit 43',
    `TARGET="$HOME/.cache/octopus-remote-bridge/${remoteFileName}"`,
    `CACHED=0`,
    '"$NODE_BIN" -e \'const [file,expected]=process.argv.slice(1);const fs=require("node:fs");try{if(!fs.lstatSync(file).isFile() || require("node:crypto").createHash("sha256").update(fs.readFileSync(file)).digest("hex")!==expected)process.exit(1)}catch{process.exit(1)}\' "$TARGET" '+bundle.sha256+' && CACHED=1 || true',
    `printf 'OCTOPUS_PROBE:%s:%s\\n' "$CACHED" "$INFO"`,
  ].join("; ");

  const probe = await runSshCommand({ sshBinary, profile, remoteCommand: checkCmd });
  if (probe.code !== 0) {
    const stderr = probe.stderr.trim();
    const diagnosis = stderr.split("\n").findIndex(line => line === "OCTOPUS_ERR:NODE_UNSUITABLE");
    if (diagnosis >= 0) {
      throw new Error("Remote host '" + profile.host + "' needs Node.js 24 or newer. Checked:\n"
        + stderr.split("\n").slice(diagnosis + 1).join("\n"));
    }
    throw new Error(stderr || `SSH preflight to '${profile.host}' exited with code ${probe.code}.`);
  }

  const probeLine = probe.stdout.split(/\r?\n/).find((line) => line.startsWith("OCTOPUS_PROBE:"));
  if (!probeLine) {
    throw new Error(`Unexpected SSH preflight output from '${profile.host}': ${probe.stdout.trim() || "(empty)"}`);
  }
  const rest = probeLine.slice("OCTOPUS_PROBE:".length);
  const firstColon = rest.indexOf(":");
  const cached = rest.slice(0, firstColon) === "1";
  const remoteInfo = JSON.parse(rest.slice(firstColon + 1));
  if (!path.posix.isAbsolute(remoteInfo?.node ?? "") || Number(/^v(\d+)\./.exec(remoteInfo.version)?.[1] ?? 0) < 24) {
    throw new Error("SSH preflight did not identify a Node.js 24+ executable.");
  }

  if (!cached) {
    const uploadCmd = [
      "umask 077",
      'CACHE="$HOME/.cache/octopus-remote-bridge"',
      'mkdir -p "$CACHE" && [ ! -L "$CACHE" ]',
      'TMP=$(mktemp "$CACHE/.bridge.XXXXXXXX")',
      "trap 'rm -f -- \"$TMP\"' EXIT HUP INT TERM",
      'cat > "$TMP"',
      'mv -f "$TMP" "$CACHE/' + remoteFileName + '"',
    ].join(" && ");
    const upload = await runSshCommand({
      sshBinary,
      profile,
      remoteCommand: uploadCmd,
      stdinBytes: bundle.bytes,
      timeoutMs: 60_000,
    });
    if (upload.code !== 0) {
      throw new Error(upload.stderr.trim() || `Failed to stage remote bridge bundle to '${profile.host}' (exit ${upload.code}).`);
    }
  }

  return {
    nodePath: remoteInfo.node,
    nodeVersion: remoteInfo.version,
    platform: remoteInfo.platform,
    arch: remoteInfo.arch,
    remoteBridgeFile: `"$HOME/.cache/octopus-remote-bridge/${remoteFileName}"`,
    cached,
  };
}

function createSshRemoteClient({
  profile: rawProfile,
  sshBinary = "ssh",
  bundlePath = null,
  autoReconnect = true,
  onProjectionChanged = null,
  onRuntimeState = null,
  onConnectionState = null,
}) {
  const profile = {
    ...validateSshProfileDraft(rawProfile),
    id: rawProfile.id || "ssh_adhoc",
  };
  const emitter = new EventEmitter();
  let child = null;
  let rl = null;
  let nextRpcId = 1;
  const pending = new Map();
  const projectionQueue = createRemoteProjectionQueue();

  let connectionState = "disconnected";
  let lastError = null;
  let helloInfo = null;
  let latestRuntimeState = null;
  let reconnectAttempt = 0;
  let reconnectTimer = null;
  let closedByUser = false;
  let connectingPromise = null;
  let recentStderr = [];

  function snapshotConnection() {
    return {
      kind: "ssh",
      profile,
      state: connectionState,
      error: lastError,
      reconnectAttempt,
      hello: helloInfo,
      runtime: latestRuntimeState,
    };
  }

  function emitConnectionState(nextState, errorMessage = null) {
    connectionState = nextState;
    lastError = errorMessage;
    const snap = snapshotConnection();
    onConnectionState?.(snap);
    emitter.emit("connection-state", snap);
  }

  function buildDisconnectedRuntimeState(message) {
    return {
      phase: connectionState === "connecting" || connectionState === "reconnecting" ? "starting" : "error",
      ownership: "external",
      ready: false,
      pid: null,
      home: helloInfo?.octopusHome || profile.remoteHome,
      sourceRegistry: helloInfo?.registryRoot || "",
      runtimeBinary: "",
      launchCwd: helloInfo?.octopusHome || profile.remoteHome,
      launchCommand: "octopus up",
      endpoint: helloInfo?.endpoint || `ssh://${profile.host}`,
      error: message || lastError || `Disconnected from SSH target '${profile.name}'.`,
      storageHealth: null,
      interfaceFailures: [],
      remote: {
        sshHost: profile.host,
        sshProfileId: profile.id,
        sshProfileName: profile.name,
        connectionState,
      },
    };
  }

  function emitRuntimeState(state) {
    latestRuntimeState = {
      ...state,
      remote: {
        ...(state?.remote || {}),
        sshHost: profile.host,
        sshProfileId: profile.id,
        sshProfileName: profile.name,
        connectionState,
      },
    };
    onRuntimeState?.(latestRuntimeState);
    emitter.emit("runtime-state", latestRuntimeState);
  }

  function rejectAllPending(reason) {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      pending.delete(id);
    }
  }

  function handleLine(rawLine) {
    const line = rawLine.trim();
    if (!line) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (message?.jsonrpc !== "2.0") return;
    if (message && Object.prototype.hasOwnProperty.call(message, "id") && message.id !== null) {
      const entry = pending.get(message.id);
      if (!entry) return;
      pending.delete(message.id);
      clearTimeout(entry.timer);
      if (message.error) {
        const err = new Error(message.error.message || "Remote bridge error");
        err.code = message.error.data?.errorCode ?? message.error.code;
        err.deliveryState = message.error.data?.deliveryState;
        entry.reject(err);
      } else {
        if (PROJECTION_WRITE_RPCS.has(entry.method)) projectionQueue.advance();
        entry.resolve(message.result);
      }
      return;
    }
    if (message && typeof message.method === "string") {
      if (message.method === "projection.changed") {
        projectionQueue.advance();
        onProjectionChanged?.(message.params);
        emitter.emit("projection-changed", message.params);
      } else if (message.method === "runtime.state") {
        emitRuntimeState(message.params);
      }
    }
  }

  function request(method, params = {}, { timeoutMs = DEFAULT_RPC_TIMEOUT_MS } = {}) {
    return new Promise((resolve, reject) => {
      if (!child || !child.stdin || child.killed || child.exitCode !== null) {
        reject(notSent(new Error(`SSH remote bridge '${profile.name}' is not connected (${connectionState}).`)));
        return;
      }
      const isShutdown = method === "bridge.shutdown";
      const isLongPoll = LONG_POLL_METHODS.has(method);
      if (!isShutdown) {
        let active = 0;
        for (const entry of pending.values()) {
          if (!entry.shutdown && entry.longPoll === isLongPoll) active += 1;
        }
        const limit = isLongPoll ? MAX_PENDING_LONG_POLL : MAX_PENDING_GENERAL;
        if (active >= limit) return reject(notSent(new Error("Too many pending SSH bridge requests.")));
      }
      const id = nextRpcId++;
      let frame;
      try { frame = encodeBridgeFrame({ jsonrpc: "2.0", id, method, params }); }
      catch (error) { return reject(notSent(error)); }
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Remote RPC '${method}' on '${profile.host}' timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      pending.set(id, { method, longPoll: isLongPoll, shutdown: isShutdown, resolve, reject, timer });
      try {
        child.stdin.write(frame);
      } catch (error) {
        clearTimeout(timer);
        pending.delete(id);
        reject(new Error(`Failed to write RPC '${method}' to SSH bridge: ${error instanceof Error ? error.message : String(error)}`));
      }
    });
  }

  function submitChat(method, params, attachments, revalidate) {
    const connection = child;
    if (attachments.length && helloInfo?.capabilities?.chatAttachments !== true) {
      return Promise.reject(notSent(new Error("The SSH bridge does not support chat attachments.")));
    }
    const rpc = (rpcMethod, input, options) => {
      if (!connection || child !== connection || closedByUser || connectionState !== "connected") {
        return Promise.reject(notSent(new Error("The SSH chat connection changed.")));
      }
      return request(rpcMethod, input, options);
    };
    return submitChatWithRemoteAttachments({ rpc, method, request: params, attachments, revalidate });
  }

  function scheduleReconnect(reason) {
    if (closedByUser || !autoReconnect) {
      emitConnectionState("disconnected", reason);
      emitRuntimeState(buildDisconnectedRuntimeState(reason));
      return;
    }
    if (reconnectAttempt >= RECONNECT_DELAYS_MS.length) {
      const errMsg = `SSH connection to '${profile.host}' lost after ${reconnectAttempt} reconnect attempts. ${reason || ""}`.trim();
      emitConnectionState("error", errMsg);
      emitRuntimeState(buildDisconnectedRuntimeState(errMsg));
      return;
    }
    const delayMs = RECONNECT_DELAYS_MS[reconnectAttempt];
    reconnectAttempt += 1;
    emitConnectionState("reconnecting", `Reconnecting to '${profile.host}' (attempt ${reconnectAttempt}/${RECONNECT_DELAYS_MS.length})...`);
    emitRuntimeState(buildDisconnectedRuntimeState(`SSH connection dropped (${reason || "closed"}); reconnecting...`));
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (closedByUser) return;
      connect().catch(() => {
        // connect() already handles scheduling next retry or error state.
      });
    }, delayMs);
    reconnectTimer.unref?.();
  }

  function cleanupProcess() {
    projectionQueue.reset("SSH projection connection closed.");
    if (rl) {
      try { rl.close(); } catch {}
      rl = null;
    }
    if (child) {
      const proc = child;
      child = null;
      proc.removeAllListeners();
      proc.on("error", () => {});
      try { proc.stdin?.end(); } catch {}
      try { if (proc.exitCode === null) proc.kill("SIGTERM"); } catch {}
    }
  }

  async function connect() {
    if (connectingPromise) return connectingPromise;
    if (child && connectionState === "connected") return snapshotConnection();
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    closedByUser = false;

    connectingPromise = (async () => {
      emitConnectionState(reconnectAttempt > 0 ? "reconnecting" : "connecting", null);
      recentStderr = [];
      let staged;
      try {
        const bundle = loadRemoteBridgeBundle(bundlePath);
        staged = await stageRemoteBridge({ sshBinary, profile, bundle });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        if (reconnectAttempt > 0 && autoReconnect && !closedByUser) {
          scheduleReconnect(msg);
        } else {
          emitConnectionState("error", msg);
          emitRuntimeState(buildDisconnectedRuntimeState(msg));
        }
        throw error;
      }

      if (closedByUser) {
        emitConnectionState("disconnected", null);
        throw new Error("SSH connection cancelled.");
      }

      const remoteLaunchCmd = `exec ${shellSingleQuote(staged.nodePath)} ${staged.remoteBridgeFile} --home ${shellSingleQuote(profile.remoteHome)}`;
      const args = [...buildSshBaseArgs(profile, { tty: false }), profile.host, remoteLaunchCmd];
      const proc = spawn(sshBinary, args, { stdio: ["pipe", "pipe", "pipe"], env: sshEnvironment() });
      child = proc;
      proc.stdin.on("error", () => {});

      rl = readBridgeLines(proc.stdout, {
        onLine: handleLine,
        onError: (error) => { recentStderr.push(error.message); proc.kill(); },
      });

      proc.stderr.on("data", (chunk) => {
        const text = chunk.subarray(0, 4096).toString("utf8").trim();
        if (text) {
          recentStderr.push(text);
          if (recentStderr.length > 20) recentStderr.shift();
        }
      });

      let exitedBeforeHello = null;
      proc.once("error", (error) => {
        if (child !== proc) return;
        const msg = error instanceof Error ? error.message : String(error);
        exitedBeforeHello = msg;
        cleanupProcess();
        rejectAllPending(`SSH process error: ${msg}`);
        if (helloInfo && connectionState === "connected") scheduleReconnect(msg);
      });

      proc.once("close", (code, signal) => {
        if (child !== proc) return;
        const stderrTail = recentStderr.slice(-3).join(" | ");
        const reason = stderrTail || `SSH bridge exited (code=${code ?? "null"}, signal=${signal ?? "null"})`;
        exitedBeforeHello = reason;
        cleanupProcess();
        rejectAllPending(reason);
        if (!closedByUser && connectionState === "connected") {
          scheduleReconnect(reason);
        }
      });

      try {
        const hello = await request("bridge.hello", {}, { timeoutMs: 20_000 });
        if (closedByUser || child !== proc) {
          throw new Error(exitedBeforeHello || "SSH connection closed during handshake.");
        }
        if (hello?.protocolVersion !== 1 || typeof hello.octopusHome !== "string") {
          throw new Error("SSH bridge protocol version or handshake is invalid.");
        }
        helloInfo = {
          ...hello,
          stagedNodePath: staged.nodePath,
          bundleCached: staged.cached,
        };
        reconnectAttempt = 0;
        emitConnectionState("connected", null);
        if (hello.runtime) {
          emitRuntimeState(hello.runtime);
        }
        onProjectionChanged?.({ kind: "structure" });
        return snapshotConnection();
      } catch (error) {
        cleanupProcess();
        const msg = error instanceof Error ? error.message : String(error);
        if (reconnectAttempt > 0 && autoReconnect && !closedByUser) {
          scheduleReconnect(msg);
        } else {
          emitConnectionState("error", msg);
          emitRuntimeState(buildDisconnectedRuntimeState(msg));
        }
        throw error;
      }
    })().finally(() => {
      connectingPromise = null;
    });

    return connectingPromise;
  }

  async function reconnect() {
    reconnectAttempt = 0;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (connectingPromise) return connectingPromise;
    cleanupProcess();
    rejectAllPending("Reconnecting SSH remote bridge...");
    return connect();
  }

  async function close() {
    closedByUser = true;
    projectionQueue.reset("SSH projection connection closed.");
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (child && child.exitCode === null) {
      try {
        await request("bridge.shutdown", {}, { timeoutMs: 2_000 });
      } catch {
        // Ignore shutdown RPC error.
      }
    }
    cleanupProcess();
    rejectAllPending("SSH remote connection closed.");
    emitConnectionState("disconnected", null);
    emitRuntimeState(buildDisconnectedRuntimeState());
  }

  // ProjectionStore-compatible facade
  const projectionStore = {
    read(req) {
      if (closedByUser || connectionState !== "connected") {
        return Promise.reject(new Error("SSH projection is unavailable while the target is disconnected."));
      }
      return projectionQueue.read(req, normalized => request("projection.read", normalized, { timeoutMs: PROJECTION_RPC_TIMEOUT_MS }));
    },
    invalidate: (notify = true, kind) => {
      void request("projection.invalidate", { notify, kind }).catch(() => {});
    },
    ensureWatchers: () => {},
    runtimeHostState: () => latestRuntimeState || buildDisconnectedRuntimeState(lastError),
    close: () => { void close(); },
  };

  return {
    profile,
    connect,
    waitReady: () => connectingPromise ?? (connectionState === "connected"
      ? Promise.resolve(snapshotConnection())
      : Promise.reject(new Error(lastError || "SSH target is not connected."))),
    reconnect,
    close,
    request,
    submitChat,
    snapshot: snapshotConnection,
    runtimeHostState: () => latestRuntimeState || buildDisconnectedRuntimeState(lastError),
    projectionStore,
    on: emitter.on.bind(emitter),
    off: emitter.off.bind(emitter),
    once: emitter.once.bind(emitter),
  };
}

async function testSshProfile(draft, { sshBinary = "ssh", bundlePath = null } = {}) {
  const client = createSshRemoteClient({
    profile: draft,
    sshBinary,
    bundlePath,
    autoReconnect: false,
  });
  try {
    const snap = await client.connect();
    const hello = snap.hello;
    return {
      ok: true,
      host: client.profile.host,
      remoteHome: hello.octopusHome,
      platform: hello.platform,
      arch: hello.arch,
      hostname: hello.hostname,
      nodeVersion: hello.nodeVersion,
      homeExists: hello.homeExists,
      registryExists: hello.registryExists,
      stateExists: hello.stateExists,
      runtimeReady: Boolean(hello.runtime?.ready),
      runtimePhase: hello.runtime?.phase || "unmanaged",
      runtimePid: hello.runtime?.pid ?? null,
      runtimeError: hello.runtime?.error ?? null,
      bundleCached: Boolean(hello.bundleCached),
    };
  } catch (error) {
    return {
      ok: false,
      host: client.profile.host,
      remoteHome: client.profile.remoteHome,
      error: error instanceof Error ? error.message : String(error),
    };
  } finally {
    await client.close();
  }
}

async function syncLocalHomeOverSsh({
  localHome,
  profile,
  dryRun = true,
  includeHandoff = true,
  previewDigest = null,
  sshBinary = "ssh",
  bundlePath = null,
  existingClient = null,
}) {
  let client = existingClient;
  let ownedClient = false;
  if (!client) {
    client = createSshRemoteClient({
      profile,
      sshBinary,
      bundlePath,
      autoReconnect: false,
    });
    ownedClient = true;
  }

  try {
    if (ownedClient) await client.connect();
    const targetSnapshot = await client.request("sync.inspectTarget", {}, { timeoutMs: 30_000 });
    const plan = planHomeStateSync({
      localHome,
      targetSnapshot,
      includeHandoff,
    });
    const digest = require("./homeStateSync.cjs").canonicalDigest({ bundle: { ...plan.bundle, createdAt: null }, targetHome: targetSnapshot.targetHome, targetHostname: targetSnapshot.hostname, targetPlatform: targetSnapshot.platform });
    if (previewDigest !== null && previewDigest !== digest) {
      throw new Error("The source or target changed since preview. Preview the migration again.");
    }
    if (!dryRun && targetSnapshot.platform !== "linux") throw new Error("Migration apply requires a Linux target.");
    if (!dryRun && !targetSnapshot.runtime?.ready) throw new Error("The remote runtime must be ready before migration.");
    if (dryRun || plan.summary.totalWrites === 0) {
      return {
        previewDigest: digest,
        mode: dryRun ? "dry_run" : "applied_noop",
        plan: {
          ...plan,
          bundle: undefined,
        },
        applied: null,
        targetHealthAfter: targetSnapshot.health,
        runtimeBefore: targetSnapshot.runtime || null,
        runtimeAfter: targetSnapshot.runtime || null,
      };
    }

    const applyResult = await client.request("sync.applyBundle", { bundle: plan.bundle }, { timeoutMs: 60_000 });
    return {
      mode: "applied",
      plan: {
        ...plan,
        bundle: undefined,
      },
      applied: applyResult.applied,
      targetHealthAfter: applyResult.targetHealthAfter,
      runtimeBefore: targetSnapshot.runtime || null,
      runtimeAfter: applyResult.runtimeAfter || null,
    };
  } finally {
    if (ownedClient) {
      await client.close();
    }
  }
}

module.exports = {
  createSshRemoteClient,
  loadRemoteBridgeBundle,
  resolveRemoteBridgeBundlePath,
  shellSingleQuote,
  stageRemoteBridge,
  syncLocalHomeOverSsh,
  testSshProfile,
};
