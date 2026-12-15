module.exports = { invalidationProjection, scopedWatchMode, createScopedTreeWatcher };

const crypto = require("node:crypto");
const fsSync = require("node:fs");
const fs = require("node:fs/promises");
const path = require("node:path");
const { projectionTruthChange } = require("./registryRows.cjs");

function scopedWatchMode(relDir) {
  if (!relDir) return "shallow";
  const parts = relDir.split("/");
  const [a, b, c] = parts;
  if (parts.length === 1) {
    if (a === "registry") return "recursive";
    if (["state", "ledger", "app-server-control", "client", "client-state", "interfaces"].includes(a)) return "shallow";
    return null;
  }
  if (parts.length === 2) {
    if (a === "state") {
      if (b === "change-journals") return "recursive";
      if (b === "runs" || b === "ee_instances") return "shallow";
      return null;
    }
    if (a === "client") {
      if (b === "package-state") return "recursive";
      if (b === "agents") return "shallow";
      return null;
    }
    if (a === "client-state" && b === "workspace") return "recursive";
    if (a === "interfaces") return "shallow";
    return null;
  }
  if (parts.length === 3 && a === "interfaces" && c === "worker-environments") return "shallow";
  if (parts.length === 4 && a === "interfaces" && c === "worker-environments") return "shallow";
  return null;
}

function parentRelDir(relDir) {
  const index = relDir.lastIndexOf("/");
  return index === -1 ? "" : relDir.slice(0, index);
}

function createScopedTreeWatcher(root, onFilename, onError, watchFn = fsSync.watch) {
  const watchers = new Map();
  let closed = false;

  function closeSubtree(prefix) {
    for (const [dir, watcher] of [...watchers.entries()]) {
      if (dir === prefix || (prefix ? dir.startsWith(`${prefix}/`) : true)) {
        watchers.delete(dir);
        try { watcher.close(); } catch {}
      }
    }
  }

  function emitExistingRecursive(absDir, relDir) {
    let entries;
    try {
      entries = fsSync.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const childRel = relDir ? `${relDir}/${entry.name}` : entry.name;
      const childAbs = path.join(absDir, entry.name);
      if (entry.isDirectory()) emitExistingRecursive(childAbs, childRel);
      else if (entry.isFile()) onFilename(childRel);
    }
  }

  function scanShallowChildren(relDir, emitExisting) {
    if (closed) return;
    const absDir = relDir ? path.join(root, relDir) : root;
    let entries;
    try {
      entries = fsSync.readdirSync(absDir, { withFileTypes: true });
    } catch (error) {
      if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
        if (relDir) closeSubtree(relDir);
        return;
      }
      throw error;
    }
    const presentDirs = new Set();
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const childRel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (scopedWatchMode(childRel)) {
          presentDirs.add(childRel);
          syncDir(childRel, emitExisting);
        }
      } else if (emitExisting && entry.isFile()) {
        onFilename(childRel);
      }
    }
    for (const dir of [...watchers.keys()]) {
      if (dir && parentRelDir(dir) === relDir && !presentDirs.has(dir)) {
        closeSubtree(dir);
      }
    }
  }

  function syncDir(relDir, emitExisting) {
    if (closed) return;
    const mode = scopedWatchMode(relDir);
    if (!mode) return;
    const absDir = relDir ? path.join(root, relDir) : root;
    let stat;
    try {
      stat = fsSync.lstatSync(absDir);
    } catch (error) {
      if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
        if (relDir) closeSubtree(relDir);
        return;
      }
      throw error;
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      if (relDir) closeSubtree(relDir);
      return;
    }
    if (watchers.has(relDir)) return;
    const watcher = watchFn(absDir, { recursive: mode === "recursive", persistent: false }, (_event, filename) => {
      if (closed) return;
      if (filename === null || filename === undefined) {
        if (mode === "shallow") {
          try { scanShallowChildren(relDir, true); } catch (error) { fail(error); return; }
        }
        onFilename(relDir || null);
        return;
      }
      const name = (Buffer.isBuffer(filename) ? filename.toString("utf8") : String(filename))
        .replaceAll("\\", "/")
        .replace(/^\/+|\/+$/g, "");
      const childRel = relDir ? (name ? `${relDir}/${name}` : relDir) : name;
      if (mode === "shallow" && name && !name.includes("/") && scopedWatchMode(childRel)) {
        try { syncDir(childRel, true); } catch (error) { fail(error); return; }
      }
      onFilename(childRel);
    });
    watcher.on("error", (error) => {
      if (closed) return;
      if (relDir && (error?.code === "ENOENT" || error?.code === "EPERM" || error?.code === "EACCES") && !fsSync.existsSync(absDir)) {
        closeSubtree(relDir);
        return;
      }
      fail(error);
    });
    watchers.set(relDir, watcher);
    if (mode === "shallow") {
      scanShallowChildren(relDir, emitExisting);
    } else if (emitExisting) {
      emitExistingRecursive(absDir, relDir);
    }
  }

  function fail(error) {
    if (closed) return;
    closed = true;
    closeSubtree("");
    onError(error);
  }

  try {
    syncDir("", false);
  } catch (error) {
    closed = true;
    closeSubtree("");
    throw error;
  }

  return {
    close() {
      closed = true;
      closeSubtree("");
    },
    watchedDirs() {
      return [...watchers.keys()].sort();
    },
  };
}

function invalidationProjection(store) {
  let projectionGeneration = 1;
  let projectionStructureGeneration = 1;
  let projectionConfigurationGeneration = 1;
  let projectionBuild = null;
  let projectionBuildPending = null;
  let projectionBroadcastTimer = null;
  let projectionBroadcastDeadline = 0;
  let projectionBroadcastKind = "ledger";
  const projectionWatchers = new Map();
  const projectionLedgerWatchers = new Map();
  const projectionWatchHealth = new Map();
  let projectionFallbackTimer = null;
  let projectionFallbackFingerprint = "";
  let projectionFallbackReading = false;
  let projectionFallbackError = "";

  function projectionWatchRoots() {
    return [store.octopusHome()];
  }

  function projectionLedgerFiles() {
    return [path.join(store.octopusHome(), "ledger", "movements.jsonl")];
  }

  function ensureProjectionWatchers() {
    const useScoped = store.useScopedProjectionWatchers ?? (process.platform === "linux");
    for (const root of projectionWatchRoots()) {
      if (projectionWatchers.has(root)) continue;
      try {
        const onFilename = (filename) => {
          const change = projectionTruthChange(filename);
          if (change === "policy") invalidateProjection(true, "structure", filename);
          else if (change === "structure") invalidateProjection(false, "structure", filename);
          else if (change === "runs") invalidateProjection(false, "runs", filename);
          else if (change === "files") invalidateProjection(false, "files", filename);
          else if (change === "ledger" || change === "state") signalLedgerProjectionChange();
        };
        const onError = (error) => {
          const current = projectionWatchers.get(root);
          if (current) {
            projectionWatchers.delete(root);
            try { current.close(); } catch {}
          }
          projectionWatchHealth.set(root, String(error?.message ?? error));
          invalidateProjection();
          ensureProjectionFallbackWatchers();
          ensureProjectionFallbackPoller();
        };
        const watcher = useScoped
          ? createScopedTreeWatcher(root, onFilename, onError, require("node:fs").watch)
          : (() => {
            const nativeWatcher = require("node:fs").watch(root, { recursive: true, persistent: false }, (_event, filename) => {
              onFilename(filename);
            });
            nativeWatcher.on("error", onError);
            return nativeWatcher;
          })();
        projectionWatchers.set(root, watcher);
        projectionWatchHealth.delete(root);
        invalidateProjection();
      } catch (error) {
        projectionWatchHealth.set(root, String(error?.message ?? error));
      }
    }
    if (projectionWatchers.size > 0) {
      stopProjectionFallbackPoller();
      for (const [file, listener] of [...projectionLedgerWatchers]) {
        fsSync.unwatchFile(file, listener);
        projectionLedgerWatchers.delete(file);
      }
      return;
    }
    ensureProjectionFallbackWatchers();
    ensureProjectionFallbackPoller();
  }

  function ensureProjectionFallbackWatchers() {
    for (const file of projectionLedgerFiles()) {
      if (projectionLedgerWatchers.has(file)) continue;
      const listener = (current, previous) => {
        if (
          current.dev === previous.dev
          && current.ino === previous.ino
          && current.size === previous.size
          && current.mtimeMs === previous.mtimeMs
          && current.nlink === previous.nlink
        ) return;
        signalLedgerProjectionChange();
      };
      fsSync.watchFile(file, { interval: 250, persistent: false }, listener);
      projectionLedgerWatchers.set(file, listener);
    }
  }

  function projectionWatchWarnings() {
    const warnings = [...projectionWatchHealth.entries()].map(([root, detail]) => (
      `Projection filesystem watch degraded for ${root}: ${detail}; authoritative fingerprint polling is active until the watcher recovers.`
    ));
    if (projectionFallbackError) warnings.push(projectionFallbackError);
    return warnings;
  }

  function ensureProjectionFallbackPoller() {
    if (projectionFallbackTimer) return;
    const poll = async () => {
      if (projectionFallbackReading || projectionWatchers.size > 0) return;
      projectionFallbackReading = true;
      try {
        const fingerprint = await readProjectionTruthFingerprint();
        if (projectionFallbackFingerprint && fingerprint !== projectionFallbackFingerprint) invalidateProjection();
        projectionFallbackFingerprint = fingerprint;
        if (projectionFallbackError) {
          projectionFallbackError = "";
          invalidateProjection();
        }
      } catch (error) {
        const detail = `Projection fingerprint polling failed: ${String(error?.message ?? error)}`;
        if (projectionFallbackError !== detail) {
          projectionFallbackError = detail;
          invalidateProjection();
        }
      } finally {
        projectionFallbackReading = false;
      }
    };
    void poll();
    projectionFallbackTimer = setInterval(() => void poll(), 1_000);
    projectionFallbackTimer.unref?.();
  }

  function stopProjectionFallbackPoller() {
    if (projectionFallbackTimer) clearInterval(projectionFallbackTimer);
    projectionFallbackTimer = null;
    projectionFallbackFingerprint = "";
    projectionFallbackReading = false;
    projectionFallbackError = "";
  }

  async function readProjectionTruthFingerprint() {
    const root = store.octopusHome();
    const pending = [
      path.join(root, "registry"),
      path.join(root, "state", "runs"),
      path.join(root, "state", "change-journals"),
      path.join(root, "state", "ee_instances"),
      path.join(root, "interfaces"),
      path.join(root, "app-server-control"),
      path.join(root, "client", "package-state"),
      path.join(root, "client", "agents"),
      path.join(root, "client-state", "workspace"),
    ];
    const facts = [];
    const hostManifest = path.join(root, "host.json");
    try {
      const stat = await fs.stat(hostManifest);
      facts.push(`host.json\0${stat.dev}\0${stat.ino}\0${stat.size}\0${stat.mtimeMs}`);
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
    while (pending.length > 0) {
      const current = pending.pop();
      let entries;
      try {
        entries = await fs.readdir(current, { withFileTypes: true });
      } catch (error) {
        if (error?.code === "ENOENT") continue;
        throw error;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const absolute = path.join(current, entry.name);
        if (entry.isDirectory()) {
          const relativeDir = path.relative(root, absolute).replaceAll("\\", "/");
          if (!relativeDir.startsWith("interfaces/") || scopedWatchMode(relativeDir)) {
            pending.push(absolute);
          }
          continue;
        }
        if (!entry.isFile()) continue;
        const relative = path.relative(root, absolute);
        if (!projectionTruthChange(relative)) continue;
        const stat = await fs.stat(absolute);
        facts.push(`${relative}\0${stat.dev}\0${stat.ino}\0${stat.size}\0${stat.mtimeMs}`);
      }
    }
    facts.sort();
    return crypto.createHash("sha256").update(facts.join("\n")).digest("hex");
  }

  function fireProjectionBroadcast() {
    projectionBroadcastTimer = null;
    projectionBroadcastDeadline = 0;
    const kind = projectionBroadcastKind;
    projectionBroadcastKind = "ledger";
    store.onChange(projectionGeneration, kind);
  }

  function scheduleProjectionBroadcast(kind, coalesce) {
    const priority = { ledger: 0, runs: 1, files: 2, structure: 3 };
    if (priority[kind] > priority[projectionBroadcastKind]) projectionBroadcastKind = kind;
    if (!coalesce) {
      if (projectionBroadcastTimer) return;
      projectionBroadcastTimer = setTimeout(fireProjectionBroadcast, 120);
      return;
    }
    const now = Date.now();
    if (projectionBroadcastDeadline === 0) projectionBroadcastDeadline = now + 480;
    if (projectionBroadcastTimer) clearTimeout(projectionBroadcastTimer);
    const wait = Math.max(0, Math.min(120, projectionBroadcastDeadline - now));
    projectionBroadcastTimer = setTimeout(fireProjectionBroadcast, wait);
  }

  function signalLedgerProjectionChange() {
    projectionGeneration += 1;
    scheduleProjectionBroadcast("ledger", false);
  }

  function invalidateProjection(policyChanged = true, kind = "structure", filename) {
    projectionGeneration += 1;
    projectionStructureGeneration += 1;
    if (kind !== "runs") projectionConfigurationGeneration += 1;
    store.invalidateConfigurationProjection(kind !== "runs", policyChanged, filename);
    projectionBuild = null;
    scheduleProjectionBroadcast(kind, true);
  }

  function fileProjectionScope(repoRoot) {
    return JSON.stringify([repoRoot, store.octopusHome(), store.resolveSourceRegistry(), store.resolveLocalPackageRegistry(), store.resolveLocalPackageLibrary()]);
  }

  async function cachedFileProjection(repoRoot, includeLedger) {
    ensureProjectionWatchers();
    const scope = fileProjectionScope(repoRoot);
    for (;;) {
      let build;
      if (projectionBuild && projectionBuild.structureGeneration === projectionStructureGeneration && projectionBuild.scope === scope) {
        build = projectionBuild;
      } else if (projectionBuildPending?.scope === scope) {
        build = projectionBuildPending;
      } else {
        const promise = store.buildFileProjection(repoRoot);
        build = { structureGeneration: projectionStructureGeneration, configurationGeneration: projectionConfigurationGeneration, scope, promise };
        projectionBuild = build;
        projectionBuildPending = build;
        const settled = () => {
          if (projectionBuildPending === build) projectionBuildPending = null;
        };
        void promise.then(settled, settled);
        void promise.catch(() => {
          if (projectionBuild === build) projectionBuild = null;
        });
      }
      const projection = await build.promise;
      if (scope !== fileProjectionScope(repoRoot)) throw new Error("Projection Home changed during read");
      if (build.configurationGeneration !== projectionConfigurationGeneration) continue;
      if (!includeLedger) return projection;
      return refreshLedgerProjection(projection);
    }
  }

  async function refreshLedgerProjection(projection) {
    const ledger = await store.readLedgerProjection(projection.durableRoot, projection.warnings);
    if (ledger.revision !== projection.ledgerRevision) {
      projection.ledgerRows = ledger.rows;
      projection.ledgerRowsByRunSources = ledger.rowsByRunSources;
      projection.invalidLedgerRows = ledger.invalidRows;
      projection.ledgerRevision = ledger.revision;
      projection.ledgerMemo.clear();
      projection.operatorChatRunIndexCache = null;
      projection.generatedAt = new Date().toISOString();
      if (projection.generation === projectionGeneration) signalLedgerProjectionChange();
      projection.generation = projectionGeneration;
    }
    return projection;
  }

  function closeProjectionWatchers() {
    if (projectionBroadcastTimer) clearTimeout(projectionBroadcastTimer);
    projectionBroadcastTimer = null;
    projectionBroadcastKind = "ledger";
    projectionBuild = null;
    projectionBuildPending = null;
    for (const watcher of projectionWatchers.values()) {
      try { watcher.close(); } catch {}
    }
    projectionWatchers.clear();
    projectionWatchHealth.clear();
    stopProjectionFallbackPoller();
    for (const [file, listener] of projectionLedgerWatchers) {
      fsSync.unwatchFile(file, listener);
    }
    projectionLedgerWatchers.clear();
  }

  Object.defineProperty(store, "projectionGeneration", { get: () => projectionGeneration });

  return { cachedFileProjection, closeProjectionWatchers, ensureProjectionFallbackPoller, ensureProjectionFallbackWatchers, ensureProjectionWatchers, fileProjectionScope, fireProjectionBroadcast, invalidateProjection, projectionLedgerFiles, projectionWatchRoots, projectionWatchWarnings, readProjectionTruthFingerprint, refreshLedgerProjection, scheduleProjectionBroadcast, signalLedgerProjectionChange, stopProjectionFallbackPoller };
}
