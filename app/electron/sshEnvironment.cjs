const { execFileSync } = require("node:child_process");

const LOOKUP_TIMEOUT_MS = 350;
const SOCKET_CACHE_MS = 30_000;
const MISS_CACHE_MS = 5_000;

function createSshEnvironmentResolver({
  platform = process.platform,
  lookup = execFileSync,
  now = Date.now,
} = {}) {
  let cached = "";
  let expiresAt = 0;
  return function sshEnvironment(env = process.env) {
    // An explicitly supplied value (including an empty one) is authoritative.
    if (platform !== "darwin" || Object.hasOwn(env, "SSH_AUTH_SOCK")) return env;
    const time = now();
    if (time >= expiresAt) {
      cached = "";
      try {
        const value = lookup("/bin/launchctl", ["getenv", "SSH_AUTH_SOCK"], {
          encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, killSignal: "SIGKILL",
          maxBuffer: 4096, stdio: ["ignore", "pipe", "ignore"], env,
        }).trim();
        if (value.startsWith("/") && !/[\x00-\x1f\x7f]/.test(value)) cached = value;
      } catch { /* An absent agent must not stop SSH from trying other identities. */ }
      expiresAt = now() + (cached ? SOCKET_CACHE_MS : MISS_CACHE_MS);
    }
    return cached ? { ...env, SSH_AUTH_SOCK: cached } : env;
  };
}

module.exports = { createSshEnvironmentResolver, sshEnvironment: createSshEnvironmentResolver() };
