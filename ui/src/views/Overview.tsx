import { useMemo } from "react";
import type { CaseBrief, ProcessRow, Snapshot, TraceState } from "../api";
import { Empty, Facts, FlagChip } from "../components/ui";
import { DATASETS, statusText } from "../lib/catalog";
import { ago, bytes, count, duration, fileName } from "../lib/format";
import { coverageTitle, partial } from "./TableView";
import { suspicious, type EvidenceIndex, type Place } from "./tables";

export function Overview({ snap, index, brief, trace, busy, needsVolatility, onImage, onRun, onJob, onSettings, onReprocess, onOpen, onTrace }: {
  snap: Snapshot; index: EvidenceIndex; brief: CaseBrief | null; trace: TraceState | null; busy: boolean; needsVolatility: boolean;
  onImage: () => void; onRun: () => void; onJob: (kind: string) => void; onSettings: () => void; onReprocess: () => void;
  onOpen: (place: Place) => void; onTrace: () => void;
}) {
  const image = snap.image;
  const flagged = useMemo(
    () => (index.entries.get("processes") ?? [])
      .map((entry) => ({ id: entry.id, row: entry.row as ProcessRow }))
      .filter(({ row }) => suspicious(row.flags))
      .sort((a, b) => b.row.score - a.row.score),
    [index]);

  if (!image) {
    return (
      <Empty title="Choose a memory image">
        <p>VolTrace reads the file and records its SHA-256. It never changes the image.</p>
        <button type="button" className="primary" disabled={busy} onClick={onImage}>{busy ? "Hashing image" : "Choose image"}</button>
      </Empty>
    );
  }
  const outdated = snap.coverage.some((item) => item.outdated);
  const started = snap.processes.length > 0;
  return (
    <div className="overview">
      {outdated && (
        <div className="callout">
          <p><strong>Some rows were read by an older version.</strong> Read the stored plugin output again to apply the current parsers. Volatility is not run.</p>
          <button type="button" disabled={busy} onClick={onReprocess}>Read stored output again</button>
        </div>
      )}
      <section>
        <div className="heading">
          <h2>Image</h2>
          <button type="button" className="link" disabled={busy} onClick={onImage}>Change image</button>
        </div>
        <Facts rows={[
          ["File", fileName(image.path)], ["Path", image.path, "mono"], ["Size", bytes(image.size)],
          ["System", image.osBanner ?? (started ? "Not reported by Volatility" : "Known after processes are read")],
          ["SHA-256", image.sha256, "mono"],
        ]} />
      </section>

      <section>
        <h2>Flagged processes</h2>
        {!started ? (
          <div className="next-step">
            <p>{needsVolatility ? "Set the Volatility 3 executable to start." : "Read the process list first. Other plugins build on it."}</p>
            {needsVolatility
              ? <button type="button" className="primary" onClick={onSettings}>Open settings</button>
              : <button type="button" className="primary" disabled={busy} onClick={() => onJob("processes")}>Read processes</button>}
          </div>
        ) : flagged.length === 0 ? (
          <p className="hint">No process is flagged by the plugins run so far. That does not show the system is clean.</p>
        ) : (
          <>
            <ul className="priority">
              {flagged.slice(0, 8).map(({ id, row }) => (
                <li key={id}>
                  <button type="button" onClick={() => onOpen({ view: "processes", id })}>
                    <span className="who"><strong>{row.name ?? "(no name)"}</strong><span className="mono">{row.pid}</span></span>
                    <span className="chips">{row.flags.filter((flag) => flag.severity !== "info").map((flag) => <FlagChip key={flag.label + flag.reason} flag={flag} />)}</span>
                    <span className="why">{row.flags.find((flag) => flag.severity !== "info")?.reason}</span>
                  </button>
                </li>
              ))}
            </ul>
            <p className="hint">{count(flagged.length, "process", "processes")} flagged. Flags are leads to check, not verdicts.</p>
          </>
        )}
      </section>

      <section>
        <div className="heading">
          <h2>What has been checked</h2>
          <button type="button" className="link" disabled={busy} onClick={onRun}>Run analysis</button>
        </div>
        <table className="coverage">
          <thead><tr><th scope="col">Evidence</th><th scope="col">Result</th><th scope="col">Plugin</th><th scope="col">Last run</th><th scope="col">Took</th></tr></thead>
          <tbody>
            {snap.coverage.map((item) => (
              <tr key={item.key} data-status={item.outdated || partial(item) ? "outdated" : item.status} title={coverageTitle(item)}>
                <th scope="row">{DATASETS[item.key]?.label ?? item.key}</th>
                <td><i aria-hidden="true" />{statusText(item)}{item.earlierRows && `, ${item.count.toLocaleString("en-US")} rows from an earlier run`}{item.outdated && ", older version"}{partial(item) && ", may be incomplete"}</td>
                <td className="mono">{item.plugin}</td><td>{ago(item.lastRunAt)}</td><td>{duration(item.elapsedMs)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {started && (
        <section>
          <h2>Trace</h2>
          <p>{trace?.state === "current" ? "Trace is up to date." : trace?.state === "stale" ? `${trace.reason ?? "Trace is out of date."} Build it again to include them.` : "Trace links processes to their evidence."}</p>
          <button type="button" disabled={busy} onClick={onTrace}>{trace?.state === "current" ? "Open Trace" : "Build Trace"}</button>
          {trace?.state === "current" && brief && brief.gaps.length > 0 && (
            <ul className="gaps">{brief.gaps.map((gap) => <li key={gap.id}>{gap.message}</li>)}</ul>
          )}
        </section>
      )}
    </div>
  );
}
