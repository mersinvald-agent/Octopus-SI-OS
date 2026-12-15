import { useEffect, useState } from "react";
import { OcButton, OcCard, OcGroup, OcStatus } from "../../design-system/components";
import type { OctopusRuntimeHostState, SshTargetDraft, SshTargetRequest, SshTargetResponse } from "../../electron";
import "./sshTargets.css";

const blank: SshTargetDraft = { name: "", host: "", remoteHome: "~/.octopus", port: "", nodePath: "", extraSshArgs: "" };
const fields = [
  ["name", "Display name"], ["host", "SSH host or alias"], ["remoteHome", "Remote Octopus Home"],
  ["port", "Port (optional)"], ["nodePath", "Remote Node (optional)"], ["extraSshArgs", "Extra SSH options (optional)"],
] as const;

function argsText(value: string | string[] | undefined) {
  return Array.isArray(value) ? value.map(arg => /[\\s"'\\\\]/.test(arg) ? "'" + arg.replaceAll("'", "'\\\\''") + "'" : arg).join(" ") : value ?? "";
}

export function supportsSshTargets() {
  return Boolean(window.octopusTransport?.sshTargets) && /Mac/.test(navigator.platform);
}

export function SshTargetsPanel({ runtime }: { runtime?: OctopusRuntimeHostState }) {
  const [profiles, setProfiles] = useState<SshTargetDraft[]>([]);
  const [separateLocalHome, setSeparateLocalHome] = useState(false);
  const [isolated, setIsolated] = useState(false);
  const [active, setActive] = useState<SshTargetDraft | null>(null);
  const [draft, setDraft] = useState<SshTargetDraft>(blank);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [preview, setPreview] = useState<SshTargetResponse | null>(null);
  const [report, setReport] = useState<SshTargetResponse | null>(null);
  const connection = runtime?.remote?.connectionState;
  useEffect(() => {
    let cancelled = false;
    void window.octopusTransport?.sshTargets?.({ action: "list" }).then(result => {
      if (cancelled) return;
      setProfiles(result.profiles ?? []);
      setActive(result.active ?? null);
      setIsolated(Boolean(result.isolated));
      setSeparateLocalHome(Boolean(result.separateLocalHome));
      if (result.active?.host) setDraft(result.active);
    }).catch(err => { if (!cancelled) setError(String(err.message ?? err)); });
    return () => { cancelled = true; };
  }, []);

  async function perform(request: SshTargetRequest) {
    const bridge = window.octopusTransport?.sshTargets;
    if (!bridge || busy) return;
    setBusy(true); setError(""); setMessage("");
    if (request.action === "sync-preview") { setPreview(null); setReport(null); }
    try {
      const result = await bridge(request);
      if (result.profiles) setProfiles(result.profiles);
      if (request.action === "remove") { setDraft(blank); setMessage("Saved target removed."); }
      if (result.profile) { setDraft(result.profile); setMessage("Target saved."); }
      if (request.action === "test") {
        if (!result.ok) throw new Error(result.error || "SSH test failed.");
        setMessage(result.hostname + ": " + result.remoteHome + (result.runtimeReady ? " · Runtime ready" : " · " + (result.runtimeError || "Runtime not ready")));
      }
      if (request.action === "sync-preview") setPreview(result);
      if (request.action === "sync-apply" && !result.cancelled) {
        setPreview(null); setReport(result);
        if (!result.runtimeAfter?.ready) setError("Post-sync runtime health check did not report ready.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      if (request.action === "sync-apply") setPreview(null);
    } finally { setBusy(false); }
  }

  return <OcGroup title="Home connection" description="Switch between Local Home and named SSH Remote targets.">
    <OcCard className="ssh-targets">
      <div className="ssh-target-actions">
        <OcStatus label={active ? ((active.name || "SSH Remote") + (active.host ? " · " + active.host : "")) : "Local Home"} detail={connection} />
        {active && !isolated ? <OcButton disabled={busy} onClick={() => void perform({ action: "local" })}>{separateLocalHome ? "Switch to Remote app’s Local Home" : "Switch to Local Home"}</OcButton> : null}
        {active?.host ? <OcButton disabled={busy} onClick={() => void perform({ action: "reconnect" })}>Reconnect</OcButton> : null}
      </div>
      <label>Saved SSH targets
        <select value={profiles.some(profile => profile.id === draft.id) ? draft.id : ""} disabled={busy}
          onChange={event => setDraft(profiles.find(profile => profile.id === event.target.value) ?? blank)}>
          <option value="">New target</option>
          {profiles.map(profile => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
        </select>
      </label>
      <div className="ssh-target-fields">
        {fields.map(([field, title]) => <label key={field}>{title}
          <input disabled={busy} autoComplete="off" value={field === "extraSshArgs" ? argsText(draft.extraSshArgs) : draft[field] ?? ""}
            onChange={event => setDraft(current => ({ ...current, [field]: event.target.value }))} />
        </label>)}
      </div>
      <div className="ssh-target-actions">
        <OcButton disabled={busy || !draft.host.trim()} onClick={() => void perform({ action: "save", draft })}>Save</OcButton>
        <OcButton disabled={busy || !draft.host.trim()} onClick={() => void perform({ action: "test", draft })}>Test</OcButton>
        <OcButton disabled={busy || !profiles.some(profile => JSON.stringify(profile) === JSON.stringify(draft))}
          onClick={() => draft.id && void perform({ action: "connect", id: draft.id })}>Switch to SSH target</OcButton>
        <OcButton disabled={busy} onClick={() => setDraft(blank)}>New target</OcButton>
        <OcButton disabled={busy || !draft.id} onClick={() => setDraft(({ id: _id, ...current }) => ({ ...current, name: current.name + " copy" }))}>Duplicate</OcButton>
        <OcButton disabled={busy || !profiles.some(profile => profile.id === draft.id)}
          onClick={() => draft.id && window.confirm("Remove this saved SSH profile?") && void perform({ action: "remove", id: draft.id })}>Remove profile</OcButton>
      </div>
      {active?.host && !isolated ? <div>
        <h3>Sync Local State to Remote</h3>
        <p>{separateLocalHome ? "Preview a read-only import from ~/.octopus. Existing remote entries are not replaced." : "Preview portable state first. Existing remote entries are not replaced."}</p>
        <OcButton disabled={busy || connection !== "connected"} onClick={() => void perform({ action: "sync-preview" })}>Preview sync</OcButton>
        {preview?.plan ? <>
          <p role="status">{preview.plan.summary.totalWrites} proposed writes. {preview.runtimeBefore?.ready ? "Remote runtime ready." : "Remote runtime not ready."}</p>
          {preview.plan.warnings.map(warning => <p key={warning}>{warning}</p>)}
          <details><summary>Entries, conflicts, and skips</summary><pre>{JSON.stringify(preview.plan.items, null, 2)}</pre></details>
          <OcButton disabled={busy || !preview.runtimeBefore?.ready || !preview.plan.summary.totalWrites}
            onClick={() => preview.previewDigest && void perform({ action: "sync-apply", digest: preview.previewDigest })}>Review and confirm sync</OcButton>
        </> : null}
        {report ? <p role="status">{report.applied?.created.length ?? 0} created, {report.applied?.skipped.length ?? 0} skipped, {report.applied?.failed.length ?? 0} failed.
          {report.applied?.failed.length ? <pre>{JSON.stringify(report.applied.failed, null, 2)}</pre> : null}</p> : null}
      </div> : null}
      {busy ? <p role="status">Working…</p> : null}
      {message ? <p role="status">{message}</p> : null}
      {error || runtime?.error ? <p role="alert">{error || runtime?.error}</p> : null}
    </OcCard>
  </OcGroup>;
}
