// This is an allowlist, not a fallback to the operator's local Home.
const RPC = Object.freeze({
  "projection-read": "projection.read",
  "workspace-setup-state": "workspace.setupState",
  "operator-chat-artifacts-read": "chat.readArtifacts",
  "submit-operator-turn-control": "chat.submitTurnControl",
  "update-chat-pins": "chat.updatePins",
  "submit-interface-artifact": "artifact.submit",
  "os-files-roots": "files.os.roots",
  "os-files-list": "files.os.list",
  "os-file-read": "files.os.read",
  "os-file-write": "files.os.write",
  "worker-environment-files-list": "files.workerEnv.list",
  "worker-environment-file-read": "files.workerEnv.read",
  "worker-environment-file-preview": "files.workerEnv.readPreview",
  "worker-environment-file-write": "files.workerEnv.write",
});
const LOCAL_UI = new Set([
  "app-info", "access-status", "access-configure", "access-unlock", "access-lock",
  "touch-id-status", "touch-id-unlock", "ssh-targets", "clipboard-write",
  "client-window-ready", "client-window-close-register", "client-window-close-unregister",
  "client-window-close-resolve", "client-log", "client-context-menu", "client-context-menu-cancel",
  "window-state", "runtime-events-unsubscribe", "terminal-write", "terminal-resize", "terminal-close",
  "power-save-blocker",
]);
// These operations use local draft data or already-read bytes, not Local Home.
// login-item-settings only toggles the local macOS app's own open-at-login flag.
const AUTHENTICATED_LOCAL_UI = new Set([
  "attachment-stage-begin", "attachment-stage-append", "attachment-stage-finalize",
  "attachment-stage-abort", "attachment-stages-discard", "client-attachment-preview",
  "client-attachments-select", "stage-dropped-attachments",
  "client-file-save", "client-file-download-copy", "client-file-open",
  "client-file-open-targets", "client-file-open-with", "login-item-settings",
]);
// Open the replacement first so Electron cannot quit on a last-window close.
function switchClientTarget({ open, retire, previous, next }) {
  const replacement = open(next);
  if (previous && previous !== replacement) retire(previous);
  return replacement;
}

const DEFAULT_RPC_TIMEOUT_MS = 30_000;
const ARTIFACT_SUBMIT_TIMEOUT_MS = 90_000;
const CHAT_ARTIFACTS_DEFAULT_WAIT_MS = 30_000;
const CHAT_ARTIFACTS_MAX_WAIT_MS = 60_000;
const CHAT_ARTIFACTS_TIMEOUT_HEADROOM_MS = 30_000;

function rpcTimeoutMs(operation, request) {
  if (operation === "submit-interface-artifact") return ARTIFACT_SUBMIT_TIMEOUT_MS;
  if (operation === "operator-chat-artifacts-read") {
    const raw = Number(request?.waitMs);
    const waitMs = Number.isFinite(raw) && raw > 0
      ? Math.min(CHAT_ARTIFACTS_MAX_WAIT_MS, Math.floor(raw))
      : CHAT_ARTIFACTS_DEFAULT_WAIT_MS;
    return waitMs + CHAT_ARTIFACTS_TIMEOUT_HEADROOM_MS;
  }
  return DEFAULT_RPC_TIMEOUT_MS;
}

module.exports = { RPC, LOCAL_UI, AUTHENTICATED_LOCAL_UI, switchClientTarget, rpcTimeoutMs };
