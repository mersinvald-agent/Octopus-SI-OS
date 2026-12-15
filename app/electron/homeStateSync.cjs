const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createHash, randomUUID } = require("node:crypto");
const { validateEeInstancePolicyNarrowing } = require("./projection/registryRows.cjs");

const SYNC_BUNDLE_SCHEMA = "octopus.home_state_sync_bundle.v1";

// Built-in system library entries shipped with Octopus itself — never overwritten by a user sync.
const BUILTIN_SYSTEM_LIBRARY_IDS = new Set([
  "framework-authoring",
  "github",
  "home-presence",
  "home-widget-authoring",
  "large-goal",
  "self-improvement",
]);

// Built-in system cron/watch triggers — skipped so we only migrate user-authored triggers.
const BUILTIN_TRIGGER_INTERFACE_IDS = new Set([
  "world_cron",
  "world_watch",
  "world_memory_cron",
  "world_home_personalization",
  "world_memory_consolidation",
  "world_self_improvement",
]);

// Drivers that are macOS/Windows-only and should be stripped when targeting Linux.
const MACOS_ONLY_DRIVERS = new Set([
  "desktop_session",
]);

// Paths that are strictly local/macOS-specific and must be stripped during migration to Linux.
const MACOS_PATH_PREFIXES = [
  "/Users/",
  "/Applications/",
  "/Library/",
  "/System/",
  "/Volumes/",
  "/private/",
];

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function canonicalDigest(value) {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function isMacOsSpecificPath(value) {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  return MACOS_PATH_PREFIXES.some((prefix) => trimmed.startsWith(prefix))
    || trimmed === "/Users"
    || trimmed === "/Applications"
    || trimmed === "/Library";
}

function readJsonSafe(filePath) {
  try {
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 4 * 1024 * 1024) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function listDirSafe(dirPath) {
  try {
    return fs.readdirSync(dirPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

function sanitizeLibraryEntry(entry) {
  const sanitizedFields = [];
  const clone = structuredClone(entry);
  if (clone.content && typeof clone.content === "object" && Array.isArray(clone.content.evidence) && clone.content.evidence.length > 0) {
    // Local ledger evidence hashes will not exist in the remote VM's ledger.
    delete clone.content.evidence;
    sanitizedFields.push("content.evidence (local ledger refs omitted)");
  }
  if (clone.selection && typeof clone.selection === "object" && clone.selection.door_host_slots && typeof clone.selection.door_host_slots === "object") {
    const cleanedSlots = {};
    for (const [doorId, slots] of Object.entries(clone.selection.door_host_slots)) {
      if (!slots || typeof slots !== "object") continue;
      const nextSlots = {};
      for (const [slotName, slotValue] of Object.entries(slots)) {
        if (typeof slotValue === "string" && isMacOsSpecificPath(slotValue)) {
          sanitizedFields.push(`selection.door_host_slots.${doorId}.${slotName}`);
          continue;
        }
        nextSlots[slotName] = slotValue;
      }
      if (Object.keys(nextSlots).length > 0) cleanedSlots[doorId] = nextSlots;
    }
    clone.selection.door_host_slots = cleanedSlots;
  }
  return { entry: clone, sanitizedFields };
}

function sanitizeProjectEe(eeRecord) {
  const sanitizedFields = [];
  const clone = structuredClone(eeRecord);
  const os = clone.config?.octopus_os;
  const transferable = {};
  if (os?.presentation) transferable.presentation = os.presentation;
  for (const key of Object.keys(os ?? {})) {
    if (key !== "presentation") sanitizedFields.push("config.octopus_os." + key + " (reconfigure on target)");
  }
  for (const key of Object.keys(clone.config ?? {})) {
    if (key !== "octopus_os") sanitizedFields.push("config." + key + " (not portable)");
  }
  clone.config = { octopus_os: transferable };
  validateEeInstancePolicyNarrowing(clone.policy_narrowing, "project policy narrowing");
  if (clone.policy_narrowing) {
    for (const [key, value] of Object.entries(clone.policy_narrowing)) {
      if (MACOS_PATH_PREFIXES.some(prefix => JSON.stringify(value).includes(prefix))) {
        throw new Error("Project has a machine-specific policy restriction: " + key);
      }
    }
  }

  return { ee: clone, sanitizedFields };
}

function sortProjectsTopologically(projects) {
  const byId = new Map(projects.map((p) => [p.ee_id, p]));
  const visited = new Set();
  const ordered = [];
  function visit(project) {
    if (!project || visited.has(project.ee_id)) return;
    visited.add(project.ee_id);
    if (project.parent_ee_id && byId.has(project.parent_ee_id)) {
      visit(byId.get(project.parent_ee_id));
    }
    ordered.push(project);
  }
  for (const project of projects) visit(project);
  return ordered;
}

function sanitizeCustomTrigger(interfaceId, filesMap) {
  const copyOf = filesMap["interface.json"]?.copy_of;
  const files = { "interface.json": { id: interfaceId, copy_of: copyOf } };
  const sanitizedFields = ["life.json and host-specific interface overrides are not copied"];
  if (copyOf === "world_cron") {
    const activation = filesMap["activation.json"];
    if (!Array.isArray(activation?.activations)) throw new Error("Missing cron activation.");
    files["activation.json"] = {
      schema_version: 1, interface: interfaceId,
      activations: activation.activations.map((item) => {
        const source = item.config?.schedule;
        if (item.activation_driver_ref !== "cron_life" || !source) throw new Error("Unsupported cron activation.");
        const schedule = Object.fromEntries(
          Object.entries(source).filter(([key]) => ["interval_seconds", "cron", "due_at", "timezone"].includes(key)),
        );
        if (!Object.keys(schedule).some(key => key !== "timezone" && schedule[key] != null)) throw new Error("Run-bound or unspecified cron schedule.");
        if (Object.values(schedule).some(value => value != null && !["number", "string"].includes(typeof value))) throw new Error("Invalid cron schedule.");
        return { enabled: false, activation_driver_ref: "cron_life", config: { schedule } };
      }),
    };
  } else if (copyOf === "world_watch") {
    const probe = filesMap["probe.json"];
    let url;
    try { url = new URL(probe?.source?.url); } catch { throw new Error("Only unauthenticated HTTP watches can be imported."); }
    if (probe.source.kind !== "http" || !["http:", "https:"].includes(url.protocol)
      || url.username || url.password || url.search || url.hash || probe.source.auth
      || Object.keys(probe.source.headers ?? {}).length) throw new Error("Watch has nonportable source settings or credentials.");
    files["probe.json"] = { enabled: false, source: { kind: "http", url: url.href, method: probe.source.method === "HEAD" ? "HEAD" : "GET" },
      ...(Number.isFinite(probe.poll_seconds) ? { poll_seconds: probe.poll_seconds } : {}),
      trigger: { mode: "on_change", fire_on_first: false }, extract: { format: "text" } };
    sanitizedFields.push("watch extraction and predicates must be reviewed and configured on target");
  } else throw new Error("Unknown trigger owner.");
  return { interfaceId, files, sanitizedFields };
}

function inspectLocalHomeForSync(localHome) {
  const resolvedHome = path.resolve(localHome);
  if (!fs.existsSync(resolvedHome)) {
    throw new Error(`Local Octopus Home does not exist: ${resolvedHome}`);
  }

  // 1. Library & memory entries
  const libraryDir = path.join(resolvedHome, "registry", "artifact", "artifact-system-library", "entries");
  const libraryEntries = [];
  for (const entry of listDirSafe(libraryDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const doc = readJsonSafe(path.join(libraryDir, entry.name));
    if (!doc || doc.schema_version !== 1 || typeof doc.id !== "string" || !SAFE_SEGMENT_RE.test(doc.id) || entry.name !== doc.id + ".json") continue;
    const isSystem = BUILTIN_SYSTEM_LIBRARY_IDS.has(doc.id);
    const isMemory = doc.id.startsWith("memory-");
    libraryEntries.push({
      id: doc.id,
      fileName: `${doc.id}.json`,
      title: typeof doc.title === "string" ? doc.title : doc.id,
      state: doc.state === "withdrawn" ? "withdrawn" : "active",
      kind: isMemory ? "memory" : (isSystem ? "system_skill" : "custom_skill"),
      entry: doc,
      sourceFile: path.join(libraryDir, entry.name),
    });
  }

  // 2. Project EE instances
  const eeDir = path.join(resolvedHome, "state", "ee_instances");
  const rawProjects = [];
  for (const entry of listDirSafe(eeDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    if (!entry.name.startsWith("ee_project_")) continue;
    const doc = readJsonSafe(path.join(eeDir, entry.name));
    if (!doc || typeof doc.ee_id !== "string" || !doc.ee_id.startsWith("ee_project_") || !SAFE_SEGMENT_RE.test(doc.ee_id)) continue;
    rawProjects.push(doc);
  }
  const projects = sortProjectsTopologically(rawProjects);

  // 3. User-authored custom triggers (copy_of world_cron or world_watch)
  const interfacesDir = path.join(resolvedHome, "registry", "interface");
  const customTriggers = [];
  for (const entry of listDirSafe(interfacesDir)) {
    if (!entry.isDirectory() || !SAFE_SEGMENT_RE.test(entry.name)) continue;
    if (BUILTIN_TRIGGER_INTERFACE_IDS.has(entry.name)) continue;
    const ifacePath = path.join(interfacesDir, entry.name, "interface.json");
    const ifaceDoc = readJsonSafe(ifacePath);
    if (!ifaceDoc) continue;
    if (ifaceDoc.copy_of !== "world_cron" && ifaceDoc.copy_of !== "world_watch") continue;
    const files = { "interface.json": ifaceDoc };
    for (const allowedFile of ["life.json", "activation.json", "probe.json"]) {
      const candidate = readJsonSafe(path.join(interfacesDir, entry.name, allowedFile));
      if (candidate) files[allowedFile] = candidate;
    }
    customTriggers.push({
      interfaceId: entry.name,
      copyOf: ifaceDoc.copy_of,
      files,
    });
  }

  // 4. Portable agent presets in client/agents/
  const agentsDir = path.join(resolvedHome, "client", "agents");
  const agentPresets = [];
  for (const entry of listDirSafe(agentsDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const id = entry.name.slice(0, -".json".length);
    if (id === "catalog" || !SAFE_SEGMENT_RE.test(id)) continue;
    const doc = readJsonSafe(path.join(agentsDir, entry.name));
    if (!doc || typeof doc !== "object") continue;
    agentPresets.push({ id, fileName: entry.name, preset: doc });
  }

  // 5. Recent local tasks summary (read-only metadata for migration handoff note — never copied as raw run records)
  const runsDir = path.join(resolvedHome, "state", "runs");
  const recentTasks = [];
  for (const entry of listDirSafe(runsDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const filePath = path.join(runsDir, entry.name);
    let mtimeMs = 0;
    try { mtimeMs = fs.statSync(filePath).mtimeMs; } catch { continue; }
    const doc = readJsonSafe(filePath);
    if (!doc || typeof (doc.id ?? doc.run_id) !== "string") continue;
    const runId = doc.id ?? doc.run_id;
    const title = typeof doc.title === "string" && doc.title.trim()
      ? doc.title.trim()
      : (typeof doc.goal === "string" && doc.goal.trim() ? doc.goal.trim().slice(0, 80) : runId);
    recentTasks.push({
      runId,
      eeId: typeof doc.ee === "string" ? doc.ee : (typeof doc.ee_id === "string" ? doc.ee_id : "ee_existence"),
      title,
      archived: doc.archived === true || doc.status === "archived",
      updatedAt: new Date(mtimeMs).toISOString(),
      mtimeMs,
    });
  }
  recentTasks.sort((a, b) => b.mtimeMs - a.mtimeMs);

  return {
    localHome: resolvedHome,
    sourceHostname: os.hostname(),
    sourcePlatform: process.platform,
    inspectedAt: new Date().toISOString(),
    libraryEntries,
    projects,
    customTriggers,
    agentPresets,
    recentTasks: recentTasks.slice(0, 20),
  };
}

function inspectTargetHomeLocal(targetHome) {
  const resolvedHome = path.resolve(targetHome);
  const homeExists = fs.existsSync(resolvedHome);
  const registryRoot = path.join(resolvedHome, "registry");
  const stateRoot = path.join(resolvedHome, "state");
  const registryExists = fs.existsSync(registryRoot);
  const stateExists = fs.existsSync(stateRoot);
  const ledgerExists = fs.existsSync(path.join(resolvedHome, "ledger", "movements.jsonl"));
  const runtimeState = readJsonSafe(path.join(stateRoot, "runtime-instance", "state.json"));
  const controlSockExists = fs.existsSync(path.join(stateRoot, "runtime-instance", "control.sock"));

  const existingLibrary = Object.create(null);
  const libraryDir = path.join(registryRoot, "artifact", "artifact-system-library", "entries");
  for (const entry of listDirSafe(libraryDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const doc = readJsonSafe(path.join(libraryDir, entry.name));
    if (!doc || typeof doc.id !== "string") continue;
    existingLibrary[doc.id] = {
      id: doc.id,
      digest: canonicalDigest(doc),
      title: typeof doc.title === "string" ? doc.title : doc.id,
      isSystem: BUILTIN_SYSTEM_LIBRARY_IDS.has(doc.id),
    };
  }

  const existingProjects = Object.create(null);
  const eeDir = path.join(stateRoot, "ee_instances");
  for (const entry of listDirSafe(eeDir)) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    if (!entry.name.startsWith("ee_project_")) continue;
    const doc = readJsonSafe(path.join(eeDir, entry.name));
    if (!doc || typeof doc.ee_id !== "string") continue;
    existingProjects[doc.ee_id] = {
      eeId: doc.ee_id,
      name: typeof doc.name === "string" ? doc.name : doc.ee_id,
      digest: canonicalDigest(doc),
    };
  }

  const existingInterfaces = [];
  const interfacesDir = path.join(registryRoot, "interface");
  for (const entry of listDirSafe(interfacesDir)) {
    if (entry.isDirectory()) existingInterfaces.push(entry.name);
  }

  const existingEes = listDirSafe(eeDir).filter(entry => entry.isFile() && entry.name.endsWith(".json")).map(entry => entry.name.slice(0, -5));
  const installedTemplates = listDirSafe(path.join(registryRoot, "ee_template")).filter(entry => entry.isDirectory()).map(entry => entry.name);
  const installedDrivers = [];
  const wekDir = path.join(registryRoot, "worker_environment_kind");
  for (const entry of listDirSafe(wekDir)) {
    if (entry.isDirectory()) installedDrivers.push(entry.name);
  }

  const existingAgents = [];
  const agentsDir = path.join(resolvedHome, "client", "agents");
  for (const entry of listDirSafe(agentsDir)) {
    if (entry.isFile() && entry.name.endsWith(".json")) {
      existingAgents.push(entry.name.slice(0, -".json".length));
    }
  }

  const installedApplications = [];
  const pkgStateDir = path.join(resolvedHome, "client", "package-state");
  for (const entry of listDirSafe(pkgStateDir)) {
    if (entry.isFile() && entry.name.endsWith(".json")) {
      const doc = readJsonSafe(path.join(pkgStateDir, entry.name));
      if (doc && typeof doc.package_id === "string" && doc.state === "installed") {
        installedApplications.push(doc.package_id);
      }
    }
  }

  return {
    targetHome: resolvedHome,
    platform: process.platform,
    arch: process.arch,
    hostname: os.hostname(),
    nodeVersion: process.version,
    health: {
      homeExists,
      registryExists,
      stateExists,
      ledgerExists,
      runtimePid: Number.isInteger(runtimeState?.pid) ? runtimeState.pid : null,
      controlSocketPresent: controlSockExists,
      ready: homeExists && registryExists && stateExists,
    },
    existingLibrary,
    existingProjects,
    existingEes,
    installedTemplates,
    existingInterfaces,
    existingAgents,
    installedDrivers,
    installedApplications,
  };
}

function buildHandoffMemoryEntry({ localInspection, plannedLibrary, plannedProjects, plannedTriggers, sanitizedNotes }) {
  const hostSlug = (localInspection.sourceHostname || "macos")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32) || "macos";
  const id = `memory-migration-handoff-${hostSlug}`;
  const projectMap = new Map(localInspection.projects.map((p) => [p.ee_id, p]));
  const projectLines = localInspection.projects.map((p) => {
    const parentName = p.parent_ee_id === "ee_existence"
      ? "Root"
      : (projectMap.get(p.parent_ee_id)?.name || p.parent_ee_id);
    const goalSnippet = typeof p.goal === "string" && p.goal.trim()
      ? ` — ${p.goal.trim().replace(/\s+/g, " ").slice(0, 140)}`
      : "";
    return `- ${p.name} (\`${p.ee_id}\`, parent: ${parentName})${goalSnippet}`;
  });
  const memoryLines = plannedLibrary
    .filter((item) => item.action === "create" || item.action === "skip_identical")
    .map((item) => `- ${item.title} (\`${item.id}\`, ${item.kind})`);
  const taskLines = localInspection.recentTasks
    .filter((task) => !task.archived)
    .slice(0, 12)
    .map((task) => `- ${task.title} (\`${task.runId}\`, EE: \`${task.eeId}\`, updated ${task.updatedAt.slice(0, 10)})`);

  const lines = [
    `# Migration Handoff from Local macOS Home (${localInspection.sourceHostname})`,
    "",
    `Migrated portable state from \`${localInspection.localHome}\` (${localInspection.sourcePlatform}) to this Linux Octopus Home.`,
    "Task rows are references for orientation only and do not represent resumed work.",
    "Raw macOS run records, local ledger history, binaries, sockets, and credentials were intentionally NOT copied.",
    "",
    "## Projects & Hierarchy",
    ...(projectLines.length ? projectLines : ["- No custom project EEs found."]),
    "",
    "## Portable Knowledge & Memories",
    ...(memoryLines.length ? memoryLines : ["- No user memories or custom library entries found."]),
    "",
    "## Recent Active Tasks on Previous macOS Home (Context Only)",
    ...(taskLines.length ? taskLines : ["- No recent active task metadata found."]),
  ];

  if (plannedTriggers.length > 0) {
    lines.push("", "## Custom Triggers Synced");
    for (const t of plannedTriggers) {
      lines.push(`- \`${t.interfaceId}\` (${t.copyOf}) — ${t.action}`);
    }
  }

  if (sanitizedNotes.length > 0) {
    lines.push("", "## Sanitized macOS-Specific Settings");
    for (const note of sanitizedNotes.slice(0, 20)) {
      lines.push(`- ${note}`);
    }
  }

  return {
    schema_version: 1,
    id,
    title: `Migration handoff from ${localInspection.sourceHostname}`,
    description: "Structured summary of projects, memories, and recent work migrated from the operator's local macOS Octopus Home.",
    applicability: "Read when orienting to ongoing operator projects, prior local context, or continuing work moved from the local macOS Home.",
    state: "active",
    scope: {},
    selection: {},
    content: {
      text: lines.join("\n"),
    },
  };
}

function planHomeStateSync({ localHome, targetSnapshot, includeHandoff = true }) {
  const localInspection = inspectLocalHomeForSync(localHome);
  const existingLibrary = targetSnapshot?.existingLibrary || {};
  const existingProjects = targetSnapshot?.existingProjects || {};
  const existingInterfaces = new Set(targetSnapshot?.existingInterfaces || []);
  const existingAgents = new Set(targetSnapshot?.existingAgents || []);

  const warnings = [];
  const sanitizedNotes = [];

  if (!targetSnapshot?.health?.homeExists) {
    warnings.push("Remote Octopus Home directory does not exist yet; run Octopus setup on the remote host first.");
  } else if (!targetSnapshot?.health?.registryExists || !targetSnapshot?.health?.stateExists) {
    warnings.push("Remote Octopus Home is missing registry/ or state/ directories; verify Octopus is initialized on the remote host.");
  }

  // 1. Plan library & memory entries
  const plannedLibrary = [];
  for (const item of localInspection.libraryEntries) {
    if (item.kind === "system_skill") {
      plannedLibrary.push({
        id: item.id,
        title: item.title,
        kind: item.kind,
        action: "skip_system",
        reason: "Built-in system skill is managed by the target Octopus installation.",
        sanitizedFields: [],
        payload: null,
      });
      continue;
    }
    const { entry: sanitizedEntry, sanitizedFields } = sanitizeLibraryEntry(item.entry);
    for (const field of sanitizedFields) sanitizedNotes.push(`library:${item.id}: ${field}`);
    const digest = canonicalDigest(sanitizedEntry);
    const existing = existingLibrary[item.id];
    if (existing) {
      if (existing.isSystem) {
        plannedLibrary.push({
          id: item.id,
          title: item.title,
          kind: item.kind,
          action: "skip_system",
          reason: "Target holds a built-in system entry with this id.",
          sanitizedFields,
          payload: null,
        });
      } else if (existing.digest === digest) {
        plannedLibrary.push({
          id: item.id,
          title: item.title,
          kind: item.kind,
          action: "skip_identical",
          reason: "Already present on remote with identical content.",
          sanitizedFields,
          payload: null,
        });
      } else {
        plannedLibrary.push({
          id: item.id,
          title: item.title,
          kind: item.kind,
          action: "conflict",
          reason: "Target entry differs; it will not be overwritten.",
          sanitizedFields,
          payload: null,
        });
      }
    } else {
      plannedLibrary.push({
        id: item.id,
        title: item.title,
        kind: item.kind,
        action: "create",
        reason: "Portable user entry will be created on remote.",
        sanitizedFields,
        payload: sanitizedEntry,
      });
    }
  }

  // 2. Plan Project EEs
  const plannedProjects = [];
  for (const project of localInspection.projects) {
    let sanitizedEe, sanitizedFields;
    try {
      if (!targetSnapshot?.installedTemplates?.includes(project.template_name)) throw new Error("Target EE template is missing.");
      if (!targetSnapshot.existingEes?.includes(project.parent_ee_id)
        && !plannedProjects.some(parent => parent.eeId === project.parent_ee_id && parent.action === "create")) throw new Error("Target parent EE is missing.");
      ({ ee: sanitizedEe, sanitizedFields } = sanitizeProjectEe(project, targetSnapshot));
    } catch (error) {
      plannedProjects.push({ eeId: project.ee_id, name: project.name, action: "conflict", reason: error.message });
      continue;
    }
    for (const field of sanitizedFields) sanitizedNotes.push(`project:${project.name} (${project.ee_id}): ${field}`);
    const digest = canonicalDigest(sanitizedEe);
    const existing = existingProjects[project.ee_id];
    if (existing) {
      if (existing.digest === digest) {
        plannedProjects.push({
          eeId: project.ee_id,
          name: project.name || project.ee_id,
          parentEeId: project.parent_ee_id,
          action: "skip_identical",
          reason: "Project EE already matches on remote.",
          sanitizedFields,
          payload: null,
        });
      } else {
        plannedProjects.push({
          eeId: project.ee_id,
          name: project.name || project.ee_id,
          parentEeId: project.parent_ee_id,
          action: "conflict",
          reason: "Target project differs; it will not be overwritten.",
          sanitizedFields,
          payload: null,
        });
      }
    } else {
      plannedProjects.push({
        eeId: project.ee_id,
        name: project.name || project.ee_id,
        parentEeId: project.parent_ee_id,
        action: "create",
        reason: "Project EE will be created on remote with Linux-safe configuration.",
        sanitizedFields,
        payload: sanitizedEe,
      });
    }
  }

  // 3. Plan Custom Triggers
  const plannedTriggers = [];
  for (const trigger of localInspection.customTriggers) {
    let sanitized;
    try {
      if (!existingInterfaces.has(trigger.copyOf)) throw new Error("Target sensor owner is missing.");
      sanitized = sanitizeCustomTrigger(trigger.interfaceId, trigger.files);
    } catch (error) {
      plannedTriggers.push({ interfaceId: trigger.interfaceId, copyOf: trigger.copyOf, action: "conflict", reason: error.message });
      continue;
    }
    for (const field of sanitized.sanitizedFields) sanitizedNotes.push(`trigger:${trigger.interfaceId}: ${field}`);
    if (existingInterfaces.has(trigger.interfaceId)) {
      plannedTriggers.push({
        interfaceId: trigger.interfaceId,
        copyOf: trigger.copyOf,
        action: "skip_existing",
        reason: "Interface folder already exists on remote.",
        sanitizedFields: sanitized.sanitizedFields,
        files: null,
      });
    } else {
      plannedTriggers.push({
        interfaceId: trigger.interfaceId,
        copyOf: trigger.copyOf,
        action: "create",
        reason: "Custom trigger descriptor will be created on remote.",
        sanitizedFields: sanitized.sanitizedFields,
        files: sanitized.files,
      });
    }
  }

  // 4. Plan Agent Presets
  const plannedAgents = [];
  for (const agent of localInspection.agentPresets) {
    if (existingAgents.has(agent.id)) {
      plannedAgents.push({
        id: agent.id,
        action: "skip_existing",
        reason: "Agent preset already exists on remote.",
        payload: null,
      });
    } else {
      plannedAgents.push({
        id: agent.id,
        action: "conflict",
        reason: "Agent templates pin installation-specific providers and tools; recreate them on the target.",
        payload: null,
      });
    }
  }

  // 5. Plan Migration Handoff Summary Note
  let handoffPlan = null;
  if (includeHandoff) {
    const handoffEntry = buildHandoffMemoryEntry({
      localInspection,
      plannedLibrary,
      plannedProjects,
      plannedTriggers,
      sanitizedNotes,
    });
    const digest = canonicalDigest(handoffEntry);
    const existing = existingLibrary[handoffEntry.id];
    const action = existing && existing.digest === digest
      ? "skip_identical"
      : (existing ? "conflict" : "create");
    handoffPlan = {
      id: handoffEntry.id,
      title: handoffEntry.title,
      action,
      reason: action === "skip_identical"
        ? "Handoff summary note is already up to date on remote."
        : (action === "conflict" ? "Handoff summary note already exists and will not be overwritten." : "Migration handoff summary note will be written to remote library."),
      payload: action === "create" ? handoffEntry : null,
    };
  }

  const bundle = {
    schema: SYNC_BUNDLE_SCHEMA,
    createdAt: new Date().toISOString(),
    sourceHostname: localInspection.sourceHostname,
    sourceHome: localInspection.localHome,
    libraryEntries: plannedLibrary
      .filter((item) => (item.action === "create") && item.payload)
      .map((item) => {
        const original = localInspection.libraryEntries.find(entry => entry.id === item.id);
        const text = item.sanitizedFields.length === 0 ? fs.readFileSync(original.sourceFile, "utf8") : null;
        if (text && canonicalDigest(JSON.parse(text)) !== canonicalDigest(item.payload)) throw new Error("Source entry changed during planning: " + item.id);
        return { id: item.id, action: item.action, entry: item.payload, ...(text ? { text } : {}) };
      }),
    projects: plannedProjects
      .filter((item) => (item.action === "create") && item.payload)
      .map((item) => ({ eeId: item.eeId, action: item.action, ee: item.payload })),
    customTriggers: plannedTriggers
      .filter((item) => item.action === "create" && item.files)
      .map((item) => ({ interfaceId: item.interfaceId, files: item.files })),
    agentPresets: plannedAgents
      .filter((item) => item.action === "create" && item.payload)
      .map((item) => ({ id: item.id, preset: item.payload })),
    handoffEntry: handoffPlan?.payload ? { id: handoffPlan.id, action: handoffPlan.action, entry: handoffPlan.payload } : null,
  };

  const countByAction = (items) => {
    const counts = { create: 0, update: 0, skip_identical: 0, skip_system: 0, skip_existing: 0, conflict: 0 };
    for (const item of items) {
      if (Object.prototype.hasOwnProperty.call(counts, item.action)) counts[item.action] += 1;
    }
    return counts;
  };

  const summary = {
    library: countByAction(plannedLibrary),
    projects: countByAction(plannedProjects),
    triggers: countByAction(plannedTriggers),
    agents: countByAction(plannedAgents),
    handoffAction: handoffPlan ? handoffPlan.action : "omitted",
    totalWrites: bundle.libraryEntries.length
      + bundle.projects.length
      + bundle.customTriggers.length
      + bundle.agentPresets.length
      + (bundle.handoffEntry ? 1 : 0),
    sanitizedCount: sanitizedNotes.length,
  };

  return {
    schema: SYNC_BUNDLE_SCHEMA,
    localHome: localInspection.localHome,
    sourceHostname: localInspection.sourceHostname,
    targetHome: targetSnapshot?.targetHome || "",
    targetPlatform: targetSnapshot?.platform || "unknown",
    targetHostname: targetSnapshot?.hostname || "unknown",
    targetHealthBefore: targetSnapshot?.health || null,
    warnings,
    sanitizedNotes,
    summary,
    items: {
      library: plannedLibrary.map(({ payload: _p, ...rest }) => rest),
      projects: plannedProjects.map(({ payload: _p, ...rest }) => rest),
      triggers: plannedTriggers.map(({ files: _f, ...rest }) => rest),
      agents: plannedAgents.map(({ payload: _p, ...rest }) => rest),
      handoff: handoffPlan ? { id: handoffPlan.id, title: handoffPlan.title, action: handoffPlan.action, reason: handoffPlan.reason } : null,
    },
    bundle,
  };
}

// Install new entries with an exclusive hard link after writing a complete private
// temporary file. A concurrent writer, including a symlink, wins rather than
// getting overwritten. Every ancestor inside Home must be a plain directory.
function plainDirectory(root, segments, create = false) {
  let current = root;
  for (const segment of ["", ...segments]) {
    if (segment) current = path.join(current, segment);
    if (create && segment) {
      try { fs.mkdirSync(current, { mode: 0o700 }); }
      catch (error) { if (error.code !== "EEXIST") throw error; }
    }
    if (!fs.lstatSync(current).isDirectory()) throw new Error("Migration refuses a non-directory or symlink: " + current);
  }
  return current;
}

function createJsonOnly(destination, doc, text = null) {
  const json = text ?? (JSON.stringify(doc, null, 2) + "\n");
  const maxBytes = 256 * 1024;
  if (Buffer.byteLength(json) > maxBytes) throw new Error("Portable document exceeds the migration size limit.");
  const temporary = path.join(path.dirname(destination), ".migration-" + randomUUID());
  try {
    fs.writeFileSync(temporary, json, { mode: 0o600, flag: "wx" });
    try { fs.linkSync(temporary, destination); return true; }
    catch (error) { if (error.code !== "EEXIST") throw error; return false; }
  } finally {
    try { fs.unlinkSync(temporary); } catch (error) { if (error.code !== "ENOENT") throw error; }
  }
}

function applyHomeStateSyncBundleToLocalTarget(targetHome, bundle) {
  if (bundle?.schema !== SYNC_BUNDLE_SCHEMA || !Array.isArray(bundle.libraryEntries)
    || !Array.isArray(bundle.projects) || !Array.isArray(bundle.customTriggers)
    || !Array.isArray(bundle.agentPresets) || bundle.agentPresets.length) {
    throw new Error("Invalid or unsupported Home state sync bundle.");
  }
  const root = path.resolve(targetHome);
  plainDirectory(root, ["registry"]);
  plainDirectory(root, ["state", "ee_instances"]);
  const target = inspectTargetHomeLocal(root);
  const knownEes = new Set(target.existingEes);
  const writes = [];
  const library = [...bundle.libraryEntries, ...(bundle.handoffEntry ? [bundle.handoffEntry] : [])];
  for (const item of library) {
    if (!SAFE_SEGMENT_RE.test(item?.id ?? "") || BUILTIN_SYSTEM_LIBRARY_IDS.has(item.id)
      || item.action !== "create" || item.entry?.id !== item.id || item.entry?.schema_version !== 1) {
      throw new Error("Invalid or protected library entry in migration.");
    }
    if (item.text !== undefined && (typeof item.text !== "string" || canonicalDigest(JSON.parse(item.text)) !== canonicalDigest(item.entry))) {
      throw new Error("Portable library source bytes do not match the declared entry.");
    }
    writes.push({ id: item.id, area: "library", dir: ["registry", "artifact", "artifact-system-library", "entries"], doc: item.entry, text: item.text });
  }
  for (const item of bundle.projects) {
    const ee = item?.ee;
    if (!/^ee_project_[A-Za-z0-9._-]{1,110}$/.test(item?.eeId ?? "") || item.action !== "create"
      || ee?.ee_id !== item.eeId || typeof ee.goal !== "string" || !ee.goal.trim()
      || !knownEes.has(ee.parent_ee_id) || !target.installedTemplates.includes(ee.template_name)) {
      throw new Error("Invalid project or missing parent/template on target.");
    }
    const { ee: clean } = sanitizeProjectEe(ee);
    writes.push({ id: item.eeId, area: "projects", dir: ["state", "ee_instances"], doc: clean });
    knownEes.add(item.eeId);
  }
  const triggers = bundle.customTriggers.map(item => {
    if (!SAFE_SEGMENT_RE.test(item?.interfaceId ?? "") || BUILTIN_TRIGGER_INTERFACE_IDS.has(item.interfaceId)
      || !target.existingInterfaces.includes(item.files?.["interface.json"]?.copy_of)) throw new Error("Invalid trigger or missing sensor owner.");
    return sanitizeCustomTrigger(item.interfaceId, item.files);
  });
  for (const write of writes) {
    const dir = plainDirectory(root, write.dir);
    write.target = path.join(dir, write.id + ".json");
    if (Buffer.byteLength(write.text ?? JSON.stringify(write.doc, null, 2) + "\n") > 256 * 1024) throw new Error("Oversized migration document: " + write.id);
  }
  const applied = { created: [], skipped: [], failed: [] };
  for (const { id, area, target: file, doc, text } of writes) {
    try {
      (createJsonOnly(file, doc, text) ? applied.created : applied.skipped).push({ id, area });
    } catch (error) {
      applied.failed.push({ id, area, error: error.message });
      break;
    }
  }
  // Keep the descriptor (registration barrier) last. Copy the Linux owner's
  // life descriptor, never its paths or executable configuration from macOS.
  for (const { interfaceId: id, files } of applied.failed.length ? [] : triggers) {
    const area = "triggers";
    let createdDirectory = false;
    const parent = plainDirectory(root, ["registry", "interface"]);
    const dir = path.join(parent, id);
    try {
      if (!["world_cron", "world_watch"].includes(files["interface.json"].copy_of)) throw new Error("Unknown sensor owner.");
      const owner = files["interface.json"].copy_of;
      const life = readJsonSafe(path.join(plainDirectory(root, ["registry", "interface", owner]), "life.json"));
      if (!life) throw new Error("The target sensor owner's life descriptor is unavailable.");
      fs.mkdirSync(dir, { mode: 0o700 });
      createdDirectory = true;
      for (const [filename, value] of Object.entries({ "life.json": life, ...files }).reverse().filter(([name]) => name !== "interface.json")) {
        if (!createJsonOnly(path.join(dir, filename), value)) throw new Error("Trigger changed during import.");
      }
      if (!createJsonOnly(path.join(dir, "interface.json"), files["interface.json"])) throw new Error("Trigger descriptor already exists.");
      applied.created.push({ id, area });
    } catch (error) {
      if (!createdDirectory && error.code === "EEXIST") applied.skipped.push({ id, area });
      else { applied.failed.push({ id, area, error: error.message }); break; }
    }
  }
  return { applied, targetHealthAfter: inspectTargetHomeLocal(root).health };
}

module.exports = {
  BUILTIN_SYSTEM_LIBRARY_IDS,
  BUILTIN_TRIGGER_INTERFACE_IDS,
  MACOS_ONLY_DRIVERS,
  SYNC_BUNDLE_SCHEMA,
  applyHomeStateSyncBundleToLocalTarget,
  canonicalDigest,
  inspectLocalHomeForSync,
  inspectTargetHomeLocal,
  isMacOsSpecificPath,
  planHomeStateSync,
  sanitizeLibraryEntry,
  sanitizeProjectEe,
};
