import { useEffect, useState } from "react";
import { api, type AiNarrative, type AiProviderConfig, type GenerateNarrativeResult, type RedactionManifest, type TraceGraph } from "../api";
import { Empty, Section } from "../components/ui";
import { bytes, message, time } from "../lib/format";
import type { EvidenceIndex } from "./tables";

/** Mirrors the backend check, which is the one that is enforced. */
export function leavesComputer(config: AiProviderConfig): boolean {
  let host = "";
  try {
    host = new URL(config.endpoint).hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    return true;
  }
  const local = host === "localhost" || host === "::1" || /^127(\.\d{1,3}){3}$/.test(host);
  return !local || /[-:]cloud$/i.test(config.model.trim());
}

const OUTCOMES: Record<string, string> = {
  provider_success: "Written by the model from the cited evidence",
  provider_unavailable: "The model did not answer, so fixed rules built this from the evidence",
  validation_failed: "The model's answer did not match the evidence, so fixed rules built this instead",
};

export function Report({ dir, graph, narrative, index, config, hasKey, stale, onCite, onSettings, onDone, busy }: {
  dir: string; graph: TraceGraph | null; narrative: AiNarrative | null; index: EvidenceIndex; config: AiProviderConfig | null;
  hasKey: boolean; stale: boolean; onCite: (id: string) => void; onSettings: () => void;
  onDone: (result: GenerateNarrativeResult) => void; busy: boolean;
}) {
  const [consoles, setConsoles] = useState(false);
  const [preview, setPreview] = useState<[unknown, RedactionManifest] | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [working, setWorking] = useState<"preview" | "report" | null>(null);
  const [error, setError] = useState("");
  const away = config ? leavesComputer(config) : false;

  // A confirmation covers exactly what was previewed.
  useEffect(() => { setPreview(null); setConfirmed(false); }, [consoles, config, graph?.graphHash]);

  if (!graph) return <Empty title="Build Trace first"><p>The report is written from Trace, so that each statement can cite evidence.</p></Empty>;

  async function attempt(kind: "preview" | "report", work: () => Promise<void>) {
    setWorking(kind);
    setError("");
    try { await work(); } catch (reason) { setError(message(reason)); } finally { setWorking(null); }
  }

  const generate = () => attempt("report", async () => {
    if (!config) return;
    onDone(await api.generateAiNarrative(dir, {
      useCloud: away, includeConsoleExcerpts: consoles, confirmRedaction: !away || confirmed,
      endpoint: config.endpoint, model: config.model, apiKey: null,
    }));
  });

  return (
    <div className="report">
      <section className="panel">
        <h2>Write a report</h2>
        {config && (
          <p>
            Uses <strong>{config.model}</strong> at <span className="mono">{config.endpoint}</span>.{" "}
            {away ? "This sends case data to another computer. Addresses and usernames are masked first." : "Case data stays on this computer."}{" "}
            <button type="button" className="link" onClick={onSettings}>Change</button>
          </p>
        )}
        {stale && <p className="caution">Trace is out of date, so the report would miss newer evidence.</p>}
        <label className="check"><input type="checkbox" checked={consoles} onChange={(event) => setConsoles(event.target.checked)} />Include short pieces of console text</label>
        {away && (
          <>
            <button type="button" disabled={working != null} onClick={() => attempt("preview", async () => setPreview(await api.previewAiRedaction(dir, consoles)))}>
              {working === "preview" ? "Preparing" : "Show what would be sent"}
            </button>
            {preview && (
              <>
                <p>{bytes(preview[1].payloadBytes)}. Removed: {preview[1].strippedFields.join(", ") || "nothing"}. Masked: {preview[1].tokenized.join(", ") || "nothing"}.</p>
                <pre>{JSON.stringify(preview[0], null, 2)}</pre>
                <label className="check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />I have read this and agree to send it to {config?.endpoint}</label>
              </>
            )}
          </>
        )}
        <button type="button" className="primary" disabled={busy || working != null || !config || (away && !confirmed)} onClick={generate}>
          {working === "report" ? "Writing report" : "Write report"}
        </button>
        {away && !hasKey && <p className="hint">No API key is saved. Add one in Settings if this service needs it.</p>}
        {error && <p className="caution" role="alert">{error}</p>}
      </section>
      {narrative && <Narrative narrative={narrative} graph={graph} index={index} onCite={onCite} />}
    </div>
  );
}

function Narrative({ narrative, graph, index, onCite }: {
  narrative: AiNarrative; graph: TraceGraph; index: EvidenceIndex; onCite: (id: string) => void;
}) {
  const label = (id: string) => {
    const found = index.byId.get(id);
    return graph.nodes.find((node) => node.id === id || node.legacyId === id)?.label ?? (found ? found.spec.title(found.row) : id.slice(0, 16));
  };
  const cites = (ids: string[]) => ids.map((id) => <button key={id} type="button" className="cite" onClick={() => onCite(id)}>{label(id)}</button>);
  return (
    <article className="panel">
      <h2>Latest report</h2>
      <p className="hint">{narrative.model}, {time(narrative.createdAt)} UTC. {OUTCOMES[narrative.outcome ?? ""] ?? "Built from the evidence by fixed rules, without a model"}.</p>
      {narrative.stale && <p className="caution">The evidence has changed since this was written.</p>}
      <p className="caution">Check every statement against its evidence before you rely on it.</p>
      <Section title="Summary">
        {narrative.summary.map((item, at) => <p key={at}>{item.text} {cites(item.citations)}</p>)}
      </Section>
      {narrative.theories.length > 0 && (
        <Section title="Theories to test" count={narrative.theories.length}>
          {narrative.theories.map((theory, at) => (
            <div key={at} className="theory">
              <h3>{theory.title}</h3>
              <p className="hint">{theory.confidence} confidence{theory.mitre ? `, MITRE ${theory.mitre}` : ""}{theory.unverified ? ", not verified" : ""}</p>
              {theory.observedActivity && <p>{theory.observedActivity}</p>}
              {theory.supportingEvidence?.length
                ? <ul>{theory.supportingEvidence.map((item) => <li key={item.id}>{cites([item.id])} {item.reason}</li>)}</ul>
                : <p>{cites(theory.citations)}</p>}
              {(theory.nextSteps?.length ?? 0) > 0 && <ol>{theory.nextSteps!.map((step) => <li key={step}>{step}</li>)}</ol>}
            </div>
          ))}
        </Section>
      )}
      {narrative.limitations.length > 0 && <Section title="Limits"><ul>{narrative.limitations.map((line) => <li key={line}>{line}</li>)}</ul></Section>}
    </article>
  );
}
