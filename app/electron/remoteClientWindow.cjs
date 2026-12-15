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
// Open the replacement first so Electron cannot quit on a last-window close.
function switchClientTarget({ open, retire, previous, next }) {
  const replacement = open(next);
  if (previous && previous !== replacement) retire(previous);
  return replacement;
}

module.exports = { RPC, LOCAL_UI, switchClientTarget };
