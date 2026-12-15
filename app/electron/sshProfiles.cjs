const fs = require("node:fs");
const path = require("node:path");
const { randomBytes } = require("node:crypto");
const { writeJsonFileAtomicallySync } = require("./atomicJsonFile.cjs");

const SSH_PROFILES_SCHEMA = "octopus.client.ssh_profiles.v1";
const MAX_SSH_PROFILES = 32;
const DEFAULT_REMOTE_HOME = "~/.octopus";
const DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS = 10;

function stringValue(value) {
  return typeof value === "string" ? value.trim() : "";
}

function hasControlChars(value) {
  return /[\u0000-\u001f\u007f]/.test(value);
}

function normalizeExtraSshArgs(input) {
  let rawList = [];
  if (Array.isArray(input)) {
    rawList = input.map((item) => stringValue(item)).filter(Boolean);
  } else if (typeof input === "string" && input.trim()) {
    rawList = splitShellWords(input);
  }
  if (rawList.length > 24) {
    throw new Error("At most 24 extra SSH arguments are supported.");
  }
  const normalized = [];
  const bareFlags = new Set(["-4", "-6", "-C", "-v"]);
  const withValue = new Set(["-i", "-J", "-l", "-o"]);
  const safeOptions = /^(?:IdentitiesOnly|IdentityFile|UserKnownHostsFile|HostKeyAlias|StrictHostKeyChecking|AddressFamily|Compression)=[^=\r\n]+$/i;
  for (let i = 0; i < rawList.length; i += 1) {
    const token = rawList[i];
    if (bareFlags.has(token)) { normalized.push(token); continue; }
    const flag = token.slice(0, 2);
    const value = token.slice(2) || rawList[++i];
    if (!withValue.has(flag) || !value || value.startsWith("-") || value.length > 512 || hasControlChars(value)
      || (flag === "-o" && !safeOptions.test(value))
      || (flag === "-J" && !/^[A-Za-z0-9_.@:%\[\],-]+$/.test(value))
      || (flag === "-l" && !/^[A-Za-z0-9_.-]+$/.test(value))) {
      throw new Error("Unsupported extra SSH argument. Use -i, -J, -l, -4, -6, -C, -v or a supported -o option.");
    }
    normalized.push(flag, value);
  }
  return normalized;
}

function splitShellWords(text) {
  const words = [];
  let current = "";
  let quote = null;
  let escape = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (escape) {
      current += ch;
      escape = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escape = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current) {
        words.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (escape || quote) {
    throw new Error("Extra SSH arguments have an unterminated quote or escape.");
  }
  if (current) words.push(current);
  return words;
}

function validateSshHost(hostValue) {
  const host = stringValue(hostValue);
  if (!host) throw new Error("SSH host or ~/.ssh/config alias is required.");
  if (host.length > 256 || !/^[A-Za-z0-9_.@:%\[\]-]+$/.test(host)) {
    throw new Error("SSH host must not contain spaces or control characters.");
  }
  if (host.startsWith("-")) {
    throw new Error("SSH host must not start with '-'.");
  }
  return host;
}

function validateRemoteHome(value) {
  const raw = stringValue(value) || DEFAULT_REMOTE_HOME;
  if (raw.length > 512 || hasControlChars(raw)) {
    throw new Error("Remote Octopus Home path is invalid.");
  }
  if (!(raw === "~" || raw.startsWith("~/") || raw.startsWith("/"))) {
    throw new Error("Remote Octopus Home path must start with '~/' or '/'.");
  }
  return raw.replace(/\/+$/, "") || "/";
}

function validatePort(value) {
  if (value === undefined || value === null || value === "") return null;
  const num = typeof value === "number" ? value : Number(String(value).trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new Error("SSH port must be an integer between 1 and 65535.");
  }
  return num;
}

function validateNodePath(value) {
  const raw = stringValue(value);
  if (!raw) return null;
  if (raw.length > 512 || hasControlChars(raw) || /\s/.test(raw)) {
    throw new Error("Remote Node path must not contain spaces or control characters.");
  }
  if (raw.startsWith("-")) {
    throw new Error("Remote Node path must not start with '-'.");
  }
  return raw;
}

function validateSshProfileDraft(draft) {
  if (!draft || typeof draft !== "object" || Array.isArray(draft)) {
    throw new Error("SSH profile details are required.");
  }
  const id = stringValue(draft.id);
  if (id && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)) {
    throw new Error("SSH profile id is invalid.");
  }
  const host = validateSshHost(draft.host);
  const name = stringValue(draft.name) || host;
  if (name.length > 80 || hasControlChars(name)) {
    throw new Error("SSH target name must be 1 to 80 printable characters.");
  }
  const remoteHome = validateRemoteHome(draft.remoteHome);
  const port = validatePort(draft.port);
  const nodePath = validateNodePath(draft.nodePath ?? draft.remoteNodePath);
  const extraSshArgs = normalizeExtraSshArgs(draft.extraSshArgs);
  return {
    ...(id ? { id } : {}),
    name,
    host,
    remoteHome,
    port,
    nodePath,
    extraSshArgs,
  };
}

function buildSshBaseArgs(profile, { tty = false, connectTimeoutSeconds = DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS } = {}) {
  const args = [
    tty ? "-tt" : "-T",
    "-o", "BatchMode=yes",
    "-o", `ConnectTimeout=${Math.max(3, Math.min(60, Number(connectTimeoutSeconds) || DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS))}`,
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=3",
    "-o", "ClearAllForwardings=yes",
    "-o", "ForwardAgent=no",
    "-o", "PermitLocalCommand=no",
    "-o", "RemoteCommand=none",
  ];
  if (profile.port) {
    args.push("-p", String(profile.port));
  }
  if (Array.isArray(profile.extraSshArgs) && profile.extraSshArgs.length > 0) {
    args.push(...profile.extraSshArgs);
  }
  return args;
}

function parseRemoteSshStartupOptions(argv = process.argv, env = process.env) {
  const args = Array.isArray(argv) ? argv : [];
  let host = stringValue(env?.OCTOPUS_REMOTE_SSH);
  let remoteHome = stringValue(env?.OCTOPUS_REMOTE_HOME);
  let port = stringValue(env?.OCTOPUS_REMOTE_PORT);
  let nodePath = stringValue(env?.OCTOPUS_REMOTE_NODE);
  const extraSshArgs = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (typeof arg !== "string") continue;
    if (arg === "--remote-ssh" && typeof args[i + 1] === "string") {
      host = args[++i];
    } else if (arg.startsWith("--remote-ssh=")) {
      host = arg.slice("--remote-ssh=".length);
    } else if (arg === "--remote-home" && typeof args[i + 1] === "string") {
      remoteHome = args[++i];
    } else if (arg.startsWith("--remote-home=")) {
      remoteHome = arg.slice("--remote-home=".length);
    } else if (arg === "--remote-port" && typeof args[i + 1] === "string") {
      port = args[++i];
    } else if (arg.startsWith("--remote-port=")) {
      port = arg.slice("--remote-port=".length);
    } else if (arg === "--remote-node" && typeof args[i + 1] === "string") {
      nodePath = args[++i];
    } else if (arg.startsWith("--remote-node=")) {
      nodePath = arg.slice("--remote-node=".length);
    } else if (arg === "--remote-ssh-arg" && typeof args[i + 1] === "string") {
      extraSshArgs.push(args[++i]);
    } else if (arg.startsWith("--remote-ssh-arg=")) {
      extraSshArgs.push(arg.slice("--remote-ssh-arg=".length));
    }
  }

  if (!host) return null;
  const validated = validateSshProfileDraft({
    id: "ssh_cli_startup",
    name: `${host} (CLI)`,
    host,
    remoteHome: remoteHome || DEFAULT_REMOTE_HOME,
    port: port || null,
    nodePath: nodePath || null,
    extraSshArgs,
  });
  return {
    ...validated,
    id: "ssh_cli_startup",
    ephemeral: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    lastConnectedAt: null,
  };
}

function createSshProfileStore({ filePath }) {
  if (!filePath || typeof filePath !== "string") {
    throw new Error("SSH profile store requires a filePath.");
  }

  function readAll() {
    let raw;
    try {
      raw = fs.readFileSync(filePath, "utf8");
    } catch (error) {
      if (error?.code === "ENOENT") return [];
      throw error;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return [];
    }
    if (parsed?.schema !== SSH_PROFILES_SCHEMA || !Array.isArray(parsed.profiles)) {
      return [];
    }
    const valid = [];
    for (const item of parsed.profiles) {
      try {
        const clean = validateSshProfileDraft(item);
        if (!clean.id) continue;
        valid.push({
          ...clean,
          createdAt: typeof item.createdAt === "string" ? item.createdAt : new Date().toISOString(),
          updatedAt: typeof item.updatedAt === "string" ? item.updatedAt : new Date().toISOString(),
          lastConnectedAt: typeof item.lastConnectedAt === "string" ? item.lastConnectedAt : null,
        });
      } catch {
        // Ignore malformed legacy/corrupted rows safely.
      }
    }
    return valid;
  }

  function writeAll(profiles) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    writeJsonFileAtomicallySync(filePath, {
      schema: SSH_PROFILES_SCHEMA,
      profiles,
    }, { mode: 0o600 });
  }

  function list() {
    return readAll();
  }

  function get(id) {
    const cleanId = stringValue(id);
    if (!cleanId) return null;
    return readAll().find((entry) => entry.id === cleanId) ?? null;
  }

  function save(draft) {
    const clean = validateSshProfileDraft(draft);
    const profiles = readAll();
    const now = new Date().toISOString();
    const existingIndex = clean.id ? profiles.findIndex((entry) => entry.id === clean.id) : -1;
    let saved;
    if (existingIndex >= 0) {
      const existing = profiles[existingIndex];
      saved = {
        ...existing,
        ...clean,
        id: existing.id,
        createdAt: existing.createdAt,
        updatedAt: now,
      };
      profiles[existingIndex] = saved;
    } else {
      if (profiles.length >= MAX_SSH_PROFILES) {
        throw new Error(`At most ${MAX_SSH_PROFILES} SSH remote targets can be saved.`);
      }
      saved = {
        ...clean,
        id: clean.id || `ssh_${randomBytes(8).toString("hex")}`,
        createdAt: now,
        updatedAt: now,
        lastConnectedAt: null,
      };
      profiles.push(saved);
    }
    writeAll(profiles);
    return { profile: saved, profiles };
  }

  function markConnected(id) {
    const cleanId = stringValue(id);
    if (!cleanId) return null;
    const profiles = readAll();
    const index = profiles.findIndex((entry) => entry.id === cleanId);
    if (index < 0) return null;
    profiles[index] = {
      ...profiles[index],
      lastConnectedAt: new Date().toISOString(),
    };
    writeAll(profiles);
    return profiles[index];
  }

  function remove(id) {
    const cleanId = stringValue(id);
    const profiles = readAll();
    const next = profiles.filter((entry) => entry.id !== cleanId);
    const removed = next.length !== profiles.length;
    if (removed) writeAll(next);
    return { removed, profiles: next };
  }

  return {
    filePath,
    list,
    get,
    save,
    markConnected,
    remove,
  };
}

module.exports = {
  DEFAULT_REMOTE_HOME,
  SSH_PROFILES_SCHEMA,
  buildSshBaseArgs,
  createSshProfileStore,
  normalizeExtraSshArgs,
  parseRemoteSshStartupOptions,
  validateSshProfileDraft,
};
