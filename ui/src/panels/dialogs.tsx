import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { api, type AiProviderConfig, type JobRecord, type Snapshot, type VolatilityCheck } from "../api";
import { Choice, Dialog } from "../components/ui";
import { DATASETS, JOBS, VOL2_PROFILES, combinedStatus, jobLabel, vol2Blocked } from "../lib/catalog";
import { ago, count, duration, message } from "../lib/format";
import { leavesComputer } from "../views/Report";

const RESULT: Record<string, string> = {
  running: "Running", failed: "Failed last time", interrupted: "Interrupted", stopped: "Stopped", unsupported: "Not supported", partly: "Partly checked", outdated: "Read by an older version", empty: "None found", not_run: "Not run",
};

export function RunDialog({ snap, initial, volatility2, onRun, onClose }: {
  snap: Snapshot; initial: string[]; volatility2: string | null; onRun: (kinds: string[]) => void; onClose: () => void;
}) {
  const blocked = vol2Blocked(snap, volatility2);
  const results = (id: string) => snap.coverage.filter((item) => DATASETS[item.key]?.job === id || (id === "connscan" && item.key === "network"));
  const [chosen, setChosen] = useState(() => new Set(
    initial.length ? initial : JOBS.filter((job) => !job.vol2 && !job.slow && !job.secret && (["failed", "interrupted", "stopped", "outdated"].includes(combinedStatus(results(job.id))) || results(job.id).some((item) => item.status === "not_run"))).map((job) => job.id)));
  const ready = JOBS.filter((job) => chosen.has(job.id) && !(job.vol2 && blocked)).map((job) => job.id);
  const group = (vol2: boolean) => JOBS.filter((job) => Boolean(job.vol2) === vol2).map((job) => {
    const items = results(job.id);
    const status = combinedStatus(items);
    const total = items.reduce((sum, item) => sum + item.count, 0);
    const off = vol2 && blocked != null;
    return (
      <label key={job.id} className="job" data-off={off}>
        <input
          type="checkbox" disabled={off} checked={chosen.has(job.id) && !off}
          onChange={(event) => setChosen((old) => {
            const next = new Set(old);
            if (event.target.checked) next.add(job.id); else next.delete(job.id);
            return next;
          })}
        />
        <span><strong>{job.label}</strong><small>{job.about}{job.slow && ". Takes several minutes"}{job.secret && ". Stores credentials in the case"}</small></span>
        <span className="result" data-status={status}>{RESULT[status] ?? count(total, "row")}</span>
      </label>
    );
  });
  return (
    <Dialog
      title="Run analysis" onClose={onClose}
      footer={<>
        <p>Plugins run one after another. If one fails, the rest still run.</p>
        <button type="button" className="primary" disabled={!ready.length} onClick={() => onRun(ready)}>{ready.length ? `Run ${count(ready.length, "plugin group")}` : "Choose a plugin"}</button>
      </>}
    >
      <fieldset><legend>Volatility 3</legend>{group(false)}</fieldset>
      <fieldset><legend>Volatility 2</legend>{blocked && <p className="hint">{blocked}</p>}{group(true)}</fieldset>
    </Dialog>
  );
}

export function ReplaceDialog({ path, onReplace, onClose }: { path: string; onReplace: () => void; onClose: () => void }) {
  return (
    <Dialog
      title="Use a different image?" onClose={onClose}
      footer={<><button type="button" onClick={onClose}>Keep current image</button><button type="button" className="danger" onClick={onReplace}>Replace image</button></>}
    >
      <p>This file is not the image the case was built from:</p>
      <p className="mono">{path}</p>
      <p>Replacing it clears every table and Trace, because those rows describe the old image. Stored plugin output, threads and the audit log are kept.</p>
      <p>To keep both sets of results, make a new case instead.</p>
    </Dialog>
  );
}

const JOB_STATUS: Record<string, string> = { succeeded: "Finished", unsupported: "Not supported" };

export function ActivityDialog({ jobs, running, onStop, onClose }: {
  jobs: JobRecord[]; running: JobRecord | null; onStop: () => void; onClose: () => void;
}) {
  const [stopping, setStopping] = useState(false);
  const [failedOnly, setFailedOnly] = useState(false);
  const bad = (job: JobRecord) => job.status === "failed" || job.status === "interrupted";
  const list = [...jobs].reverse().filter((job) => !failedOnly || bad(job));
  return (
    <Dialog title="Activity" onClose={onClose} wide>
      {running && (
        <div className="stop-row">
          <p>{jobLabel(running.kind)} is running. Stopping keeps results that are already stored and skips the plugins still waiting.</p>
          <button type="button" className="danger" disabled={stopping} onClick={() => { setStopping(true); onStop(); }}>{stopping ? "Stopping" : "Stop"}</button>
        </div>
      )}
      <Choice
        label="Show" value={failedOnly ? "failed" : "all"} onChange={(id) => setFailedOnly(id === "failed")}
        options={[{ id: "all", label: "All", count: jobs.length }, { id: "failed", label: "Failed", count: jobs.filter(bad).length }]}
      />
      {list.length === 0 && <p className="hint">Nothing to show.</p>}
      {list.map((job, at) => (
        <details key={job.id} className="activity" open={at === 0}>
          <summary data-status={job.status === "succeeded" ? "found" : job.status}>
            <i aria-hidden="true" /><strong>{jobLabel(job.kind)}</strong>
            <span>{JOB_STATUS[job.status] ?? job.status.charAt(0).toUpperCase() + job.status.slice(1)}</span>
            <span>{ago(job.startedAt)}</span><span>{duration(job.elapsedMs)}</span>
          </summary>
          {job.command && <pre>{job.command}</pre>}
          <pre>{job.log?.trim() || "No log."}</pre>
        </details>
      ))}
    </Dialog>
  );
}

/** Lists only what is missing, so a complete install takes one line. */
function FeatureCheck({ executable }: { executable: string }) {
  const [result, setResult] = useState<VolatilityCheck | string | null>(null);
  useEffect(() => {
    let current = true;
    setResult(null);
    api.checkVolatility().then((found) => current && setResult(found), (error) => current && setResult(message(error)));
    return () => { current = false; };
  }, [executable]);
  if (result == null) return <p className="hint" role="status">Checking which features it has</p>;
  if (typeof result === "string") return <p className="caution" role="status">{result}</p>;
  const missing = result.features.filter((feature) => !feature.available);
  return (
    <div className="features" role="status">
      <p>{result.version}. {missing.length ? `${result.features.length - missing.length} of ${result.features.length} features available.` : "All features available."}</p>
      {missing.length > 0 && <dl>{missing.map((feature) => <div key={feature.label}><dt>{feature.label}</dt><dd>{feature.note}</dd></div>)}</dl>}
    </div>
  );
}

export type Appearance = { theme: "system" | "light" | "dark"; density: "compact" | "comfortable" };

/** Volatility 2 lists its guesses on a "Suggested Profile(s)" line. */
function suggestedProfiles(snap: Snapshot | null): string[] {
  const log = [...(snap?.jobs ?? [])].reverse().find((job) => job.kind === "suggest")?.log ?? "";
  const line = log.split(/\r?\n/).find((text) => /suggested profile/i.test(text)) ?? "";
  return [...new Set(line.split(":").slice(1).join(":").replace(/\([^)]*\)/g, "").split(",").map((name) => name.trim()).filter((name) => /^\w+$/.test(name)))];
}

export function SettingsDialog({ dir, snap, volatility, volatility2, config, hasKey, appearance, version, busy, onAppearance, onChanged, onSuggest, onClose }: {
  dir: string | null; snap: Snapshot | null; volatility: string | null; volatility2: string | null; config: AiProviderConfig | null; hasKey: boolean;
  appearance: Appearance; version: string; busy: boolean;
  onAppearance: (next: Appearance) => void; onChanged: () => Promise<void>; onSuggest: () => void; onClose: () => void;
}) {
  const [draft, setDraft] = useState(config);
  const [key, setKey] = useState("");
  const [profile, setProfile] = useState(snap?.vol2Profile ?? "");
  const [note, setNote] = useState<{ bad: boolean; text: string } | null>(null);
  const attempt = async (work: () => Promise<string>) => {
    try { setNote({ bad: false, text: await work() }); } catch (error) { setNote({ bad: true, text: message(error) }); }
  };
  const choose = (save: (path: string) => Promise<void>) => attempt(async () => {
    const picked = await open({ directory: false, multiple: false });
    if (typeof picked !== "string") return "Nothing changed.";
    await save(picked);
    await onChanged();
    return "Saved.";
  });
  const full = (): AiProviderConfig => ({ ...draft!, mode: leavesComputer(draft!) ? "cloud" : "local", apiKey: key.trim() || null });
  const saveProfile = (name: string) => attempt(async () => {
    setProfile(name);
    await api.setVol2Profile(dir!, name);
    await onChanged();
    return "Profile saved.";
  });
  return (
    <Dialog
      title="Settings" onClose={onClose}
      footer={<><p role="status" className={note?.bad ? "caution" : undefined}>{note?.text ?? `VolTrace DFIR ${version}`}</p><button type="button" onClick={onClose}>Done</button></>}
    >
      <fieldset>
        <legend>Appearance</legend>
        <div className="setting"><span>Theme</span><Choice label="Theme" value={appearance.theme} onChange={(theme) => onAppearance({ ...appearance, theme })} options={[{ id: "system", label: "System" }, { id: "light", label: "Light" }, { id: "dark", label: "Dark" }]} /></div>
        <div className="setting"><span>Table rows</span><Choice label="Table rows" value={appearance.density} onChange={(density) => onAppearance({ ...appearance, density })} options={[{ id: "compact", label: "Compact" }, { id: "comfortable", label: "Comfortable" }]} /></div>
      </fieldset>
      <fieldset>
        <legend>Volatility 3</legend>
        <p className="mono path">{volatility ?? "Not set"}</p>
        <button type="button" onClick={() => choose(api.setVolatilityPath)}>Choose executable</button>
        {volatility && <FeatureCheck executable={volatility} />}
      </fieldset>
      <fieldset>
        <legend>Volatility 2 (optional)</legend>
        <p className="hint">Needed for clipboard, shellbags and Windows XP connections. For files, window titles, account hashes and the timeline, it is used only when Volatility 3 cannot read the image.</p>
        <p className="mono path">{volatility2 ?? "Not set"}</p>
        <button type="button" onClick={() => choose(api.setVolatility2Path)}>Choose executable</button>
        {dir && (
          <>
            <label>Profile for this case
              <input list="profiles" value={profile} placeholder="Win7SP1x64" onChange={(event) => setProfile(event.target.value)} />
            </label>
            <datalist id="profiles">{VOL2_PROFILES.map((name) => <option key={name} value={name} />)}</datalist>
            <div className="actions">
              <button type="button" disabled={!profile.trim() || profile.trim() === snap?.vol2Profile} onClick={() => saveProfile(profile.trim())}>Save profile</button>
              <button type="button" disabled={busy || !snap?.image || !volatility2} onClick={onSuggest}>Suggest a profile</button>
              {suggestedProfiles(snap).map((name) => <button key={name} type="button" className="link" onClick={() => saveProfile(name)}>Use {name}</button>)}
            </div>
          </>
        )}
      </fieldset>
      {draft && (
        <fieldset>
          <legend>Report writer</legend>
          <label>Endpoint<input value={draft.endpoint} onChange={(event) => setDraft({ ...draft, endpoint: event.target.value })} /></label>
          <label>Model<input value={draft.model} onChange={(event) => setDraft({ ...draft, model: event.target.value })} /></label>
          <label>API key<input type="password" autoComplete="off" value={key} placeholder={hasKey ? "Saved. Type to replace it" : "Only if the service needs one"} onChange={(event) => setKey(event.target.value)} /></label>
          <p className={leavesComputer(draft) ? "caution" : "hint"}>{leavesComputer(draft) ? "This service is on another computer. You will be shown the data before it is sent." : "This service is on this computer."}</p>
          <div className="actions">
            <button type="button" onClick={() => attempt(async () => { await api.setAiConfig(full()); setKey(""); await onChanged(); return "Report writer saved."; })}>Save</button>
            <button type="button" onClick={() => attempt(() => api.testAi(full()))}>Test connection</button>
          </div>
        </fieldset>
      )}
    </Dialog>
  );
}
