import { useEffect, useState } from "react";
import type { EvidenceThread, EvidenceThreadStep, TraceGraph } from "../api";
import { Dialog, Empty } from "../components/ui";
import { count, time } from "../lib/format";
import type { EvidenceIndex } from "./tables";

const DECISIONS: Record<string, string> = { open: "Open", verified: "Verified", rejected: "Rejected" };

export function parseSteps(json: string): EvidenceThreadStep[] {
  try {
    return (JSON.parse(json) as (EvidenceThreadStep & { evidence_id?: string })[])
      .map((step) => ({ evidenceId: step.evidenceId ?? step.evidence_id ?? "", note: step.note ?? null, status: step.status ?? "active" }))
      .filter((step) => step.evidenceId);
  } catch {
    return [];
  }
}

export function Threads({ threads, active, onActive, graph, index, onOpen, onSave, onDelete }: {
  threads: EvidenceThread[]; active: number | null; onActive: (id: number) => void; graph: TraceGraph | null; index: EvidenceIndex;
  onOpen: (id: string) => void;
  onSave: (thread: EvidenceThread, steps: EvidenceThreadStep[], decision: string, reason: string | null) => void;
  onDelete: (thread: EvidenceThread) => void;
}) {
  const thread = threads.find((item) => item.id === active) ?? threads[0];
  if (!thread) {
    return (
      <Empty title="No threads yet">
        <p>A thread is a list of linked evidence that you follow, note and decide on. Select a row or a Trace node and choose Start thread.</p>
      </Empty>
    );
  }
  return (
    <div className="threads">
      <ul>
        {threads.map((item) => (
          <li key={item.id}>
            <button type="button" aria-pressed={item.id === thread.id} onClick={() => onActive(item.id)}>
              <strong>{item.title}</strong>
              <span>{DECISIONS[item.disposition ?? "open"] ?? item.disposition}, {count(parseSteps(item.stepsJson).length, "step")}</span>
            </button>
          </li>
        ))}
      </ul>
      <ThreadEditor key={thread.id} {...{ thread, graph, index, onOpen, onSave, onDelete }} />
    </div>
  );
}

function ThreadEditor({ thread, graph, index, onOpen, onSave, onDelete }: {
  thread: EvidenceThread; graph: TraceGraph | null; index: EvidenceIndex; onOpen: (id: string) => void;
  onSave: (thread: EvidenceThread, steps: EvidenceThreadStep[], decision: string, reason: string | null) => void;
  onDelete: (thread: EvidenceThread) => void;
}) {
  const [title, setTitle] = useState(thread.title);
  const [notes, setNotes] = useState(thread.notes ?? "");
  const [reason, setReason] = useState("");
  const [asking, setAsking] = useState(false);
  useEffect(() => { setTitle(thread.title); setNotes(thread.notes ?? ""); setReason(""); }, [thread.updatedAt, thread.title, thread.notes]);
  const steps = parseSteps(thread.stepsJson);
  const decision = thread.disposition ?? "open";
  const save = (next: string) => onSave({ ...thread, title: title.trim() || thread.title, notes: notes.trim() || null }, steps, next, reason.trim() || null);
  const name = (id: string) => {
    const found = index.byId.get(id);
    return graph?.nodes.find((node) => node.id === id || node.legacyId === id)?.label ?? (found ? found.spec.title(found.row) : id);
  };
  return (
    <div className="thread">
      <label>Title<input value={title} onChange={(event) => setTitle(event.target.value)} /></label>
      <p className="hint">{DECISIONS[decision] ?? decision}. Saved {time(thread.updatedAt)} UTC. Every save keeps the earlier version.</p>
      <h3>Evidence</h3>
      <ol>
        {steps.map((step, at) => (
          <li key={`${step.evidenceId}${at}`}>
            <button type="button" className="row-link" onClick={() => onOpen(step.evidenceId)}>{name(step.evidenceId)}</button>
            {step.note && <p>{step.note}</p>}
          </li>
        ))}
      </ol>
      <label>Notes<textarea rows={6} value={notes} onChange={(event) => setNotes(event.target.value)} /></label>
      <label>Reason for your decision<input value={reason} placeholder="Recorded with the decision" onChange={(event) => setReason(event.target.value)} /></label>
      <div className="actions">
        <button type="button" className="primary" onClick={() => save(decision)}>Save</button>
        <button type="button" onClick={() => save("verified")}>Mark verified</button>
        <button type="button" onClick={() => save("rejected")}>Reject</button>
        {decision !== "open" && <button type="button" onClick={() => save("open")}>Reopen</button>}
        <button type="button" className="danger" onClick={() => setAsking(true)}>Delete</button>
      </div>
      {asking && (
        <Dialog
          title="Delete thread" onClose={() => setAsking(false)}
          footer={<><button type="button" onClick={() => setAsking(false)}>Keep thread</button><button type="button" className="danger" onClick={() => { setAsking(false); onDelete(thread); }}>Delete thread</button></>}
        >
          <p>“{thread.title}” leaves this list. Its history stays in the case's audit log.</p>
        </Dialog>
      )}
    </div>
  );
}
