const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { readBridgeLines, encodeBridgeFrame } = require("./remoteBridgeFraming.cjs");
const { createRemoteAttachmentStore, notSent } = require("./remoteAttachments.cjs");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { createRequire } = require("node:module");
const { createProjectionStore } = require("./projection.cjs");
const { projectionReadRequest } = require("./projectionReadContract.cjs");
const { captureArtifactDelivery, handInArtifact, normalizedEndpoint } = require("./interfaceTransport.cjs");
const { readContentAddressedArtifactPayload, readContentAddressedArtifactProjection, prepareContentAddressedPayloadBindings, payloadArtifactBindings } = require("./contentAddressedArtifact.cjs");
const { submitClientInterfaceArtifact } = require("./clientArtifacts.cjs");
const { createOsFileStore } = require("./osFiles.cjs");
const { createWorkerEnvironmentFileReader } = require("./workerEnvironmentFiles.cjs");
const { inspectWorkspaceSetupState } = require("./workspaceSetup.cjs");
const { assertOperatorChatArtifactBatch, isOperatorChatClientInterfaceCandidate } = require("./operatorChatClientContract.cjs");
const { readRuntimeControlStatus } = require("./runtimeHost.cjs");
const { inspectStorageHealth } = require("./storageHealth.cjs");
const { inspectTargetHomeLocal, applyHomeStateSyncBundleToLocalTarget } = require("./homeStateSync.cjs");

const REMOTE_BRIDGE_PROTOCOL_VERSION = 1;
const OPERATOR_CHAT_INTERFACE = "world_operator_chat";
const RUNTIME_POLL_INTERVAL_MS = 2_500;
const MAX_IN_FLIGHT_GENERAL = 64;
const MAX_IN_FLIGHT_LONG_POLL = 64;
const LONG_POLL_METHODS = new Set(["chat.readArtifacts"]);
const execFileAsync = promisify(execFile);

function expandRemoteHome(rawHome) {
  const value = typeof rawHome === "string" && rawHome.trim() ? rawHome.trim() : "~/.octopus";
  if (value === "~") return os.homedir();
  if (value.startsWith("~/")) return path.join(os.homedir(), value.slice(2));
  return path.resolve(value);
}

function stringValue(value) {
  return typeof value === "string" ? value.trim() : "";
}

function readJsonFileIfPresent(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function remoteRuntimeExecutable(pid) {
  if (process.platform !== "linux" || !Number.isSafeInteger(pid) || pid <= 0) return null;
  try {
    const processExecutable = "/proc/" + pid + "/exe";
    const executable = fs.readlinkSync(processExecutable);
    return path.isAbsolute(executable) && path.basename(executable) === "octopus"
      ? { processExecutable, executable } : null;
  } catch { return null; }
}

async function projectRemoteEePolicies(home) {
  if (process.platform !== "linux") throw new Error("Remote policy projection requires a Linux runtime.");
  const status = await readRuntimeControlStatus(home);
  if (status.phase !== "ready" || status.stopping !== null) throw new Error("The remote runtime is not ready to project EE policies.");
  // The command on PATH may be the interactive installed launcher. Use the
  // canonical binary identified by this Home's own runtime control response.
  const binary = remoteRuntimeExecutable(status.pid);
  if (!binary) throw new Error("The remote runtime did not identify an Octopus executable.");
  const { stdout } = await execFileAsync(binary.processExecutable, ["project-ee-policies"], {
    cwd: home, env: { ...process.env, OCTOPUS_HOME: home },
    timeout: 10_000, killSignal: "SIGKILL", maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout);
}

function createRemoteBridgeRuntime({ octopusHome, notify }) {
  const resolvedHome = expandRemoteHome(octopusHome);
  const registryRoot = path.join(resolvedHome, "registry");
  const stateRoot = path.join(resolvedHome, "state");
  const ledgerPath = path.join(resolvedHome, "ledger", "movements.jsonl");
  const defaultEndpoint = normalizedEndpoint("", resolvedHome, OPERATOR_CHAT_INTERFACE);
  const attachmentStore = createRemoteAttachmentStore(resolvedHome);

  let closed = false;
  let lastRuntimeDigest = "";
  let runtimePollTimer = null;
  let installedPackageLibrary = null;

  const projectionStore = createProjectionStore({
    octopusHome: () => resolvedHome,
    resolveRepoRoot: () => resolvedHome,
    sourceRegistry: () => registryRoot,
    localPackageLibrary: () => installedPackageLibrary ?? path.join(resolvedHome, "app", "distribution", "local-packages"),
    localPackageRegistry: () => installedPackageLibrary ? path.join(installedPackageLibrary, "registry") : registryRoot,
    inspectWorkspaceSetupState,
    projectEePolicies: () => projectRemoteEePolicies(resolvedHome),
    onChange: (generation, kind) => {
      if (closed) return;
      notify("projection.changed", {
        generation,
        kind: ["ledger", "runs", "files"].includes(kind) ? kind : "structure",
      });
    },
  });

  const osFileStore = createOsFileStore({
    resolveRoots: async () => {
      const roots = [
        { id: "octopus-home", label: "Octopus Home", root: resolvedHome },
      ];
      if (fs.existsSync(registryRoot)) {
        roots.push({ id: "registry", label: "Registry", root: registryRoot });
      }
      if (fs.existsSync(stateRoot)) {
        roots.push({ id: "state", label: "State", root: stateRoot });
      }
      // Include any existing project source folders on the remote Linux host.
      const eeDir = path.join(stateRoot, "ee_instances");
      try {
        const entries = fs.readdirSync(eeDir).filter((name) => name.startsWith("ee_project_") && name.endsWith(".json")).sort();
        const seen = new Set(roots.map((r) => path.resolve(r.root)));
        for (const name of entries) {
          const doc = readJsonFileIfPresent(path.join(eeDir, name));
          const folders = doc?.config?.octopus_os?.source_folders;
          if (!Array.isArray(folders)) continue;
          for (const folder of folders) {
            const rawPath = typeof folder === "string" ? folder : folder?.path;
            if (!rawPath || typeof rawPath !== "string" || !path.isAbsolute(rawPath)) continue;
            const resolved = path.resolve(rawPath);
            if (seen.has(resolved) || !fs.existsSync(resolved)) continue;
            seen.add(resolved);
            const label = (typeof folder === "object" && typeof folder.label === "string" && folder.label.trim())
              ? folder.label.trim()
              : `${doc.name || doc.ee_id}: ${path.basename(resolved)}`;
            roots.push({
              id: `project_${doc.ee_id}_${roots.length}`,
              label,
              root: resolved,
            });
          }
        }
      } catch {
        // Ignore missing ee_instances directory.
      }
      return roots;
    },
  });

  const workerEnvironmentFileReader = createWorkerEnvironmentFileReader({
    resolveSurface: async (workerEnvironmentId, surfaceId) => {
      const list = await projectionStore.read(projectionReadRequest("projection.worker_environments.list", {
        all_scopes: true,
        include_archived: true,
      }));
      const room = (list?.worker_environments ?? []).find((item) => item.worker_environment_id === workerEnvironmentId);
      if (!room) throw new Error(`Worker Environment '${workerEnvironmentId}' was not found on remote host.`);
      const surface = (room.client_surfaces ?? []).find((item) => item.id === surfaceId);
      if (!surface) throw new Error(`Surface '${surfaceId}' was not found in Worker Environment '${workerEnvironmentId}'.`);
      return {
        workerEnvironmentId: room.worker_environment_id,
        id: surface.id,
        runId: room.run_id,
        environmentKind: room.worker_environment_kind,
        protocol: surface.protocol,
        mode: surface.mode,
        lifecycle: room.lifecycle,
        formationPin: room.formation_pin,
        root: surface.data?.root || surface.data?.workspace_root || "",
        data: surface.data ?? {},
      };
    },
  });

  function loadRemoteOperatorChatClient() {
    const clientPath = path.join(registryRoot, "interface", OPERATOR_CHAT_INTERFACE, "client.cjs");
    if (!fs.existsSync(clientPath) || !fs.lstatSync(clientPath).isFile()) {
      throw new Error(`Remote operator chat client contract not found at '${clientPath}'. Ensure Octopus is installed in '${resolvedHome}'.`);
    }
    const dynamicRequire = createRequire(clientPath);
    const client = dynamicRequire(clientPath);
    if (typeof client?.submitOperatorTurn !== "function" || typeof client?.readOperatorChatArtifacts !== "function") {
      throw Object.assign(new Error("Incompatible remote operator chat package."), { code: "operator_chat_client_contract_mismatch" });
    }
    return client;
  }

  async function probeRuntimeHostState() {
    const homeExists = fs.existsSync(resolvedHome);
    const registryExists = fs.existsSync(registryRoot);
    const stateExists = fs.existsSync(stateRoot);
    let status = null;
    let probeError = null;
    try { status = await readRuntimeControlStatus(resolvedHome); }
    catch (error) { probeError = error.message; }
    const pid = status?.pid ?? null;
    const installedExecutable = remoteRuntimeExecutable(pid)?.executable;
    if (installedExecutable) {
      const library = path.resolve(path.dirname(installedExecutable), "../local-packages");
      if (fs.existsSync(path.join(library, "registry", ".octopus-source.json"))
        && fs.existsSync(path.join(library, "packs")) && fs.existsSync(path.join(library, "packages"))) installedPackageLibrary = library;
    }
    const up = status?.phase === "ready" && status.stopping === null;

    let storageHealth = null;
    try {
      storageHealth = await inspectStorageHealth(resolvedHome);
    } catch {
      storageHealth = null;
    }

    const phase = !homeExists
      ? "error"
      : (up ? "ready" : status?.stopping ? "stopping" : status?.phase ?? "unmanaged");
    const error = !homeExists
      ? `Remote Octopus Home '${resolvedHome}' does not exist on ${os.hostname()}.`
      : (!up && !registryExists
        ? `Remote Octopus Home '${resolvedHome}' is not initialized (missing registry/).`
        : (!up ? (status ? "Remote runtime is not ready: " + phase : "Remote runtime control is unavailable: " + probeError) : null));

    const hostState = {
      phase,
      ownership: up ? "external" : "none",
      ready: up,
      pid,
      home: resolvedHome,
      sourceRegistry: registryRoot,
      runtimeBinary: "",
      launchCwd: resolvedHome,
      launchCommand: "octopus up",
      endpoint: defaultEndpoint,
      error,
      storageHealth,
      interfaceFailures: (status?.interface_failures ?? []).map(failure => ({ interfaceId: failure.interface, message: failure.error })),
      updatedAtMs: Date.now(),
      remote: {
        hostname: os.hostname(),
        platform: process.platform,
        arch: process.arch,
        nodeVersion: process.version,
        homeExists,
        registryExists,
        stateExists,
        controlSocketReachable: Boolean(status),
      },
    };
    return hostState;
  }

  function startRuntimePolling() {
    if (runtimePollTimer) return;
    runtimePollTimer = setInterval(async () => {
      if (closed) return;
      try {
        const snapshot = await probeRuntimeHostState();
        const digest = JSON.stringify({
          phase: snapshot.phase,
          ready: snapshot.ready,
          pid: snapshot.pid,
          error: snapshot.error,
          failures: snapshot.interfaceFailures?.length ?? 0,
        });
        if (digest !== lastRuntimeDigest) {
          lastRuntimeDigest = digest;
          notify("runtime.state", snapshot);
        }
      } catch {
        // Ignore transient poll errors.
      }
    }, RUNTIME_POLL_INTERVAL_MS);
    runtimePollTimer.unref?.();
  }

  async function dispatch(method, params = {}) {
    if (closed) throw new Error("SSH bridge is closed.");
    switch (method) {
      case "bridge.hello": {
        projectionStore.ensureWatchers?.();
        startRuntimePolling();
        const runtime = await probeRuntimeHostState();
        return {
          protocolVersion: REMOTE_BRIDGE_PROTOCOL_VERSION,
          platform: process.platform,
          arch: process.arch,
          hostname: os.hostname(),
          nodeVersion: process.version,
          octopusHome: resolvedHome,
          registryRoot,
          stateRoot,
          ledgerPath,
          endpoint: defaultEndpoint,
          homeExists: fs.existsSync(resolvedHome),
          registryExists: fs.existsSync(registryRoot),
          stateExists: fs.existsSync(stateRoot),
          runtime,
          capabilities: {
            projection: true,
            chat: true,
            chatAttachments: true,
            artifacts: true,
            files: true,
            terminal: true,
            sync: true,
            nativeBrowser: false,
            desktopGui: false,
            localDictation: false,
          },
        };
      }

      case "bridge.ping":
        return { ok: true, ts: Date.now() };

      case "bridge.shutdown":
        await close();
        return { ok: true };

      case "runtime.probe":
        return probeRuntimeHostState();

      case "runtime.status": {
        const host = await probeRuntimeHostState();
        return {
          up: host.ready,
          endpoint: host.endpoint,
          phase: host.phase,
          ownership: host.ownership,
          pid: host.pid,
          home: host.home,
          sourceRegistry: host.sourceRegistry,
          runtimeBinary: host.runtimeBinary,
          hostError: host.error,
          error: host.ready ? undefined : (host.error || "Remote runtime is not reachable"),
        };
      }

      case "projection.read":
        return projectionStore.read(params);

      case "projection.invalidate":
        projectionStore.invalidate(params?.notify !== false, params?.kind);
        return { ok: true };

      case "workspace.setupState": {
        const state = await inspectWorkspaceSetupState({
          octopusHomeRoot: resolvedHome,
          registryRoot,
        });
        return {
          status: state.status,
          errors: state.errors,
          receipt: state.receipt ? {
            operationId: state.receipt.operation_id,
            requestDigest: state.receipt.request_digest,
            completedAt: state.receipt.completed_at,
            rootEeId: state.receipt.root_ee_id,
            homeRunId: state.receipt.home_run_id,
            homeInterfaceId: state.receipt.home_interface_id,
            projects: state.receipt.project_ee_ids.map((project) => ({
              key: project.key,
              eeId: project.ee_id,
            })),
          } : null,
        };
      }

      case "attachment.stageBegin": return attachmentStore.begin(params);
      case "attachment.stageAppend": return attachmentStore.append(params);
      case "attachment.stageFinalize": return attachmentStore.finalize(params);
      case "attachment.stagesDiscard": return attachmentStore.discard(params);

      case "chat.submitTurn":
      case "chat.submitSteer": {
        const result = await attachmentStore.submit(params.attachments, (stagedAttachments, revalidate) => {
          let submitOperatorTurn, requestedPayloads;
          try {
            ({ submitOperatorTurn } = loadRemoteOperatorChatClient());
            requestedPayloads = params.payloadArtifactBindings === undefined
              ? undefined : payloadArtifactBindings(params.payloadArtifactBindings);
          } catch (error) {
            throw notSent(error);
          }
          return submitOperatorTurn(
            {
              clientArtifactsRoot: (interfaceId) => path.join(resolvedHome, "interface-hand-in", interfaceId, "client"),
              octopusHome: () => resolvedHome,
              installationRoot: () => resolvedHome,
              registryRoot: () => registryRoot,
              handInArtifact: (input) => handInArtifact({
                ...input,
                endpoint: stringValue(input.endpoint) === "unix://" ? defaultEndpoint : input.endpoint,
                octopusHome: resolvedHome,
              }),
              readArtifactPayload: (input) => readContentAddressedArtifactPayload({
                ...input,
                blobsRoot: path.join(resolvedHome, "ledger", "blobs"),
              }),
              readProjection: (projMethod, projParams) => projectionStore.read(projectionReadRequest(projMethod, projParams)),
              preparePayloadArtifactBindings: ({ payloadArtifactBindings: selectedBase }) => prepareContentAddressedPayloadBindings({
                blobsRoot: path.join(resolvedHome, "ledger", "blobs"),
                attachments: stagedAttachments,
                payloadArtifactBindings: selectedBase,
                revalidate,
              }),
            },
            {
              ...params,
              endpoint: "unix://",
              ...(requestedPayloads === undefined ? {} : { payloadArtifactBindings: requestedPayloads }),
              attachments: stagedAttachments,
            },
          );
        });
        if (method === "chat.submitSteer") {
          return {
            interfaceId: result.chatInterfaceId,
            runId: result.runId,
            label: result.label,
            messageId: result.messageId,
            attachmentCount: result.attachmentCount,
            contentHash: result.contentHash,
            messageRecovered: result.messageRecovered,
            verdict: result.messageVerdict,
          };
        }
        return result;
      }

      case "chat.readArtifacts": {
        const { readOperatorChatArtifacts } = loadRemoteOperatorChatClient();
        return assertOperatorChatArtifactBatch(await readOperatorChatArtifacts(
          {
            octopusHome: () => resolvedHome,
            readArtifactPayload: (input) => Object.hasOwn(input, "projection")
              ? readContentAddressedArtifactProjection({ ...input, blobsRoot: path.join(resolvedHome, "ledger", "blobs") })
              : readContentAddressedArtifactPayload({
                ...input,
                blobsRoot: path.join(resolvedHome, "ledger", "blobs"),
                maxPayloadBytes: input?.label === "turn.stream" ? 256 * 1024 * 1024 : undefined,
              }),
          },
          params,
        ));
      }

      case "chat.submitTurnControl": {
        const { submitOperatorTurnControl } = loadRemoteOperatorChatClient();
        return captureArtifactDelivery(async (deliver) => submitOperatorTurnControl({
          octopusHome: () => resolvedHome,
          clientArtifactsRoot: (interfaceId) => path.join(resolvedHome, "interface-hand-in", interfaceId, "client"),
          handInArtifact: (input) => deliver({ ...input, octopusHome: resolvedHome }),
        }, { ...params, endpoint: "unix://" }));
      }

      case "chat.updatePins": {
        const { updateOperatorChatPins } = loadRemoteOperatorChatClient();
        return updateOperatorChatPins({
          octopusHome: () => resolvedHome,
          installationRoot: () => resolvedHome,
        }, params);
      }

      case "artifact.submit": {
        return submitClientInterfaceArtifact({
          clientArtifactsRoot: (interfaceId) => path.join(resolvedHome, "interface-hand-in", interfaceId, "client"),
          projectionStore: () => projectionStore,
          authorizeSubmission: async (request) => {
            if (isOperatorChatClientInterfaceCandidate(request.interfaceId)) {
              await loadRemoteOperatorChatClient().assertGenericOperatorChatArtifactAllowed(request);
            }
          },
          handInArtifact: (input) => handInArtifact({ ...input, octopusHome: resolvedHome }),
        }, params);
      }

      case "files.os.roots":
        return osFileStore.roots();
      case "files.os.list":
        return osFileStore.list(params);
      case "files.os.read":
        return osFileStore.read(params);
      case "files.os.write":
        return osFileStore.write(params);
      case "files.os.resolvePath":
        return osFileStore.resolvePath(params);

      case "files.workerEnv.list":
        return workerEnvironmentFileReader.list(params);
      case "files.workerEnv.read":
        return workerEnvironmentFileReader.read(params);
      case "files.workerEnv.readPreview":
        return workerEnvironmentFileReader.readPreview(params);
      case "files.workerEnv.readAttachment":
        return workerEnvironmentFileReader.readAttachment(params);
      case "files.workerEnv.write":
        return workerEnvironmentFileReader.write(params);
      case "files.workerEnv.resolvePath":
        return workerEnvironmentFileReader.resolvePath(params);

      case "sync.inspectTarget": {
        const snapshot = inspectTargetHomeLocal(resolvedHome);
        const runtime = await probeRuntimeHostState();
        return {
          ...snapshot,
          runtime: {
            phase: runtime.phase,
            ready: runtime.ready,
            pid: runtime.pid,
            error: runtime.error,
          },
        };
      }

      case "sync.applyBundle": {
        if (process.platform !== "linux") throw new Error("Migration apply requires a Linux target.");
        const before = await probeRuntimeHostState();
        if (!before.ready || before.storageHealth?.status === "blocked") throw new Error("A healthy running remote Home is required for migration.");
        const result = applyHomeStateSyncBundleToLocalTarget(resolvedHome, params?.bundle ?? params);
        projectionStore.invalidate();
        const runtime = await probeRuntimeHostState();
        return {
          ...result,
          runtimeAfter: {
            phase: runtime.phase,
            ready: runtime.ready,
            pid: runtime.pid,
            error: runtime.error,
          },
        };
      }

      default:
        throw Object.assign(new Error(`Unknown remote bridge method: ${method}`), { code: -32601 });
    }
  }

  function close() {
    if (!closed) {
      closed = true;
      if (runtimePollTimer) {
        clearInterval(runtimePollTimer);
        runtimePollTimer = null;
      }
      try { projectionStore.close?.(); } catch {}
    }
    return attachmentStore.close();
  }

  return {
    octopusHome: resolvedHome,
    dispatch,
    close,
  };
}

function parseCliArgs(argv) {
  let home = process.env.OCTOPUS_HOME || "~/.octopus";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--home" && typeof argv[i + 1] === "string") {
      home = argv[++i];
    } else if (arg.startsWith("--home=")) {
      home = arg.slice("--home=".length);
    }
  }
  return { home };
}

function startStdioBridgeServer({
  home,
  input = process.stdin,
  output = process.stdout,
  maxInFlightGeneral = MAX_IN_FLIGHT_GENERAL,
  maxInFlightLongPoll = MAX_IN_FLIGHT_LONG_POLL,
}) {
  function writeFrame(frame) {
    try { output.write(encodeBridgeFrame(frame)); }
    catch {
      if (Number.isSafeInteger(frame.id)) {
        output.write(encodeBridgeFrame({ jsonrpc: "2.0", id: frame.id, error: { code: -32000, message: "SSH response exceeds the frame limit." } }));
      }
    }
  }

  const runtime = createRemoteBridgeRuntime({
    octopusHome: home,
    notify: (method, params) => {
      writeFrame({ jsonrpc: "2.0", method, params });
    },
  });

  let inFlightGeneral = 0;
  let inFlightLongPoll = 0;
  const onLine = (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch (error) {
      writeFrame({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Invalid JSON: ${error instanceof Error ? error.message : String(error)}` },
      });
      return;
    }
    const id = Number.isSafeInteger(message?.id) ? message.id : null;
    const method = typeof message?.method === "string" ? message.method : "";
    if (message?.jsonrpc !== "2.0" || id === null || !method) {
      if (id !== null) {
        writeFrame({ jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC request", data: { deliveryState: "not_sent" } } });
      }
      return;
    }
    const isShutdown = method === "bridge.shutdown";
    const isLongPoll = LONG_POLL_METHODS.has(method);
    if (!isShutdown) {
      const limit = isLongPoll ? maxInFlightLongPoll : maxInFlightGeneral;
      const active = isLongPoll ? inFlightLongPoll : inFlightGeneral;
      if (active >= limit) {
        writeFrame({
          jsonrpc: "2.0",
          id,
          error: { code: -32000, message: "Too many pending SSH bridge requests", data: { deliveryState: "not_sent" } },
        });
        return;
      }
    }
    if (isLongPoll) inFlightLongPoll += 1;
    else if (!isShutdown) inFlightGeneral += 1;
    Promise.resolve()
      .then(() => runtime.dispatch(method, message.params ?? {}))
      .then((result) => {
        if (id !== null) {
          writeFrame({ jsonrpc: "2.0", id, result });
        }
        if (method === "bridge.shutdown") {
          setImmediate(() => { rl.close(); input.destroy(); });
        }
      })
      .catch((error) => {
        if (id !== null) {
          writeFrame({
            jsonrpc: "2.0",
            id,
            error: {
              code: Number.isInteger(error?.code) ? error.code : -32000,
              message: error instanceof Error ? error.message : String(error),
              data: { errorCode: typeof error?.code === "string" ? error.code : undefined, deliveryState: error?.deliveryState },
            },
          });
        }
      }).finally(() => {
        if (isLongPoll) inFlightLongPoll -= 1;
        else if (!isShutdown) inFlightGeneral -= 1;
      });
  };

  const rl = readBridgeLines(input, {
    onLine, onEnd: () => { void runtime.close().catch(reportCloseFailure); },
    onError: () => input.destroy(),
  });
  input.once("close", () => rl.close());
  output.on("error", () => { rl.close(); input.destroy(); });
  return { runtime, rl };
}

function reportCloseFailure(error) {
  console.error("SSH bridge cleanup failed:", error.message);
}

if (require.main === module) {
  const { home } = parseCliArgs(process.argv.slice(2));
  const { runtime } = startStdioBridgeServer({ home });
  const exitCleanly = () => {
    void runtime.close().then(() => process.exit(0), error => {
      reportCloseFailure(error);
      process.exit(1);
    });
  };
  process.once("SIGTERM", exitCleanly);
  process.once("SIGINT", exitCleanly);
  if (process.platform !== "win32") process.once("SIGHUP", exitCleanly);
}

module.exports = {
  REMOTE_BRIDGE_PROTOCOL_VERSION,
  createRemoteBridgeRuntime,
  expandRemoteHome,
  startStdioBridgeServer,
};
