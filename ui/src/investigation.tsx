import { useEffect, useRef } from "react";
import type { AiNarrative, CaseBrief, EvidenceRecord, TraceGraph } from "./api";

export function InvestigationSummary({
  narrative,
  brief,
  graph,
  onCite,
}: {
  narrative: AiNarrative | null;
  brief: CaseBrief | null;
  graph: TraceGraph | null;
  onCite: (id: string) => void;
}) {
  if (!narrative && !brief) {
    return (
      <div>
        <p className="kicker">Investigation</p>
        <p className="muted">Build Trace, then generate an AI report or review the case brief gaps.</p>
      </div>
    );
  }

  const stale = narrative?.stale;
  const outcome = narrative?.outcome ?? "none";
  const requiresVerification =
    stale ||
    outcome !== "provider_success" ||
    (narrative?.theories.some((t) => t.unverified) ?? true) ||
    (narrative?.limitations.length ?? 0) > 0;

  const statusLabel = stale
    ? "Stale — rebuild or regenerate"
    : requiresVerification
      ? "Requires verification"
      : "Structurally grounded";

  const citations = new Set<string>();
  for (const s of narrative?.summary ?? []) for (const c of s.citations) citations.add(c);
  for (const t of narrative?.theories ?? []) for (const c of t.citations) citations.add(c);

  const edgeKinds: Record<string, number> = {};
  if (graph) {
    for (const id of citations) {
      for (const e of graph.edges) {
        if (e.from === id || e.to === id) {
          edgeKinds[e.kind] = (edgeKinds[e.kind] ?? 0) + 1;
        }
      }
    }
  }

  const nodeLabel = (id: string) => {
    const node = graph?.nodes.find((n) => n.id === id || n.legacyId === id);
    return node ? `${node.label}` : shortId(id);
  };

  return (
    <div className="investigation-summary">
      <p className="kicker">Investigation summary</p>
      <span className="status-chip" data-warn={requiresVerification || stale ? "true" : "false"}>
        {statusLabel}
      </span>
      {narrative && (
        <p className="mono faint" style={{ marginTop: 8 }}>
          outcome {outcome}
          {narrative.model ? ` · ${narrative.model}` : ""}
        </p>
      )}

      {narrative && (narrative.theories?.length ?? 0) > 0 && (
        <>
          <p className="kicker" style={{ marginTop: 16 }}>
            Working theories (unverified)
          </p>
          <div className="theory-cards">
            {(narrative.theories ?? []).map((theory, i) => {
              const evidence =
                theory.supportingEvidence && theory.supportingEvidence.length > 0
                  ? theory.supportingEvidence
                  : (theory.citations ?? []).map((id) => ({ id, reason: "Cited in theory" }));
              const rich = Boolean(theory.observedActivity || (theory.nextSteps?.length ?? 0) > 0);
              return (
                <div key={i} className="theory-card">
                  <strong>
                    {theory.title}{" "}
                    <span className="faint">
                      ({theory.confidence}
                      {theory.mitre ? ` · MITRE ${theory.mitre}` : ""})
                    </span>
                  </strong>
                  {rich ? (
                    <>
                      {theory.observedActivity ? (
                        <p className="muted" style={{ marginTop: 6 }}>
                          {theory.observedActivity}
                        </p>
                      ) : null}
                      <p className="kicker" style={{ marginTop: 10 }}>
                        Supporting evidence
                      </p>
                      <ul className="dll-list">
                        {evidence.map((ev) => (
                          <li key={ev.id}>
                            <button type="button" className="cite-chip" onClick={() => onCite(ev.id)}>
                              {nodeLabel(ev.id)}
                            </button>
                            {ev.reason ? <span className="faint"> — {ev.reason}</span> : null}
                          </li>
                        ))}
                      </ul>
                      {(theory.nextSteps?.length ?? 0) > 0 ? (
                        <>
                          <p className="kicker" style={{ marginTop: 10 }}>
                            Next steps
                          </p>
                          <ol className="thread-rail">
                            {theory.nextSteps!.map((step, n) => (
                              <li key={n}>
                                {n + 1}. {step}
                              </li>
                            ))}
                          </ol>
                        </>
                      ) : null}
                    </>
                  ) : (
                    <p style={{ marginTop: 6 }}>
                      {theory.citations.map((c) => (
                        <button key={c} type="button" className="cite-chip" onClick={() => onCite(c)}>
                          {nodeLabel(c)}
                        </button>
                      ))}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}

      <p className="kicker" style={{ marginTop: 16 }}>
        Verified observations
      </p>
      <p className="muted">
        Deterministic from source fields only — not AI prose.
        {brief
          ? ` ${brief.processCount} processes · ${brief.findingCount} injections · ${brief.connectionCount} connections.`
          : ""}
      </p>
      {brief?.gaps?.length ? (
        <ul className="dll-list">
          {brief.gaps.slice(0, 6).map((gap) => (
            <li key={gap.id}>{gap.message}</li>
          ))}
        </ul>
      ) : (
        <p className="muted">No investigation gaps recorded.</p>
      )}

      {narrative && (
        <>
          <p className="kicker" style={{ marginTop: 16 }}>
            AI synthesis
          </p>
          <p className="muted">Model-generated. Cite chips jump to evidence.</p>
          <ul className="dll-list">
            {(narrative.summary ?? []).map((sentence, i) => (
              <li key={i}>
                {sentence.text}{" "}
                {sentence.citations.map((c) => (
                  <button key={c} type="button" className="cite-chip" onClick={() => onCite(c)}>
                    {nodeLabel(c)}
                  </button>
                ))}
              </li>
            ))}
          </ul>

          <p className="kicker" style={{ marginTop: 16 }}>
            Supporting evidence
          </p>
          <ul className="dll-list">
            {[...citations].slice(0, 12).map((id) => {
              const node = graph?.nodes.find((n) => n.id === id || n.legacyId === id);
              return (
                <li key={id}>
                  <button type="button" className="ghost" onClick={() => onCite(id)}>
                    {node ? `${node.kind}: ${node.label}` : id}
                  </button>
                </li>
              );
            })}
            {Object.entries(edgeKinds).map(([kind, count]) => (
              <li key={kind} className="faint">
                {count} {kind} relationship(s)
              </li>
            ))}
          </ul>

          {(narrative.limitations?.length ?? 0) > 0 && (
            <>
              <p className="kicker" style={{ marginTop: 16 }}>
                Limitations
              </p>
              <ul className="dll-list">
                {narrative.limitations.map((line, i) => (
                  <li key={i}>{line}</li>
                ))}
              </ul>
            </>
          )}
        </>
      )}

      <p className="kicker" style={{ marginTop: 16 }}>
        Recommended next steps
      </p>
      <ol className="thread-rail">
        {(brief?.gaps ?? [])
          .filter((g) => g.suggestPlugin)
          .slice(0, 4)
          .map((gap, i) => (
            <li key={gap.id}>
              {i + 1}. {gap.message}
            </li>
          ))}
        <li>Review supporting evidence before classifying activity as malicious.</li>
      </ol>
    </div>
  );
}

export function EvidenceDrawer({
  record,
  onClose,
  onOpenTab,
}: {
  record: EvidenceRecord | null;
  onClose: () => void;
  onOpenTab: (tab: string) => void;
}) {
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!record) return;
    rootRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [record]);

  if (!record) return null;
  return (
    <div className="evidence-drawer" ref={rootRef}>
      <div className="evidence-drawer-bar">
        <p className="kicker">Source evidence</p>
        <button type="button" className="ghost" onClick={onClose}>
          Close
        </button>
      </div>
      <span className="badge">{record.resolutionStatus}</span>
      {record.stale && <span className="badge">Stale</span>}
      {record.node?.sourcePlugin && (
        <p className="mono faint">plugin {record.node.sourcePlugin}</p>
      )}
      {record.derivationRationale && (
        <p className="muted">Derivation: {record.derivationRationale}</p>
      )}
      {record.sourceRun && (
        <p className="mono faint">
          run #{record.sourceRun.id} · {record.sourceRun.kind} · {record.sourceRun.outcome}
        </p>
      )}
      {record.sourceArtifact && (
        <p className="mono faint">
          {record.sourceArtifact.relativePath}
          <br />
          sha256 {record.sourceArtifact.sha256.slice(0, 16)}…
        </p>
      )}
      {record.tab && (
        <button type="button" className="brass" style={{ marginTop: 8 }} onClick={() => onOpenTab(record.tab!)}>
          Open in {record.tab}
        </button>
      )}
      {record.rawJson && (
        <>
          <p className="kicker" style={{ marginTop: 12 }}>
            Source / normalized row
          </p>
          <pre className="report-preview mono">{pretty(record.rawJson)}</pre>
        </>
      )}
    </div>
  );
}

function shortId(id: string) {
  if (id.startsWith("obs:")) return id.slice(0, 12) + "…";
  return id.length > 18 ? id.slice(0, 16) + "…" : id;
}

function pretty(json: string) {
  try {
    return JSON.stringify(JSON.parse(json), null, 2).slice(0, 4000);
  } catch {
    return json.slice(0, 4000);
  }
}
