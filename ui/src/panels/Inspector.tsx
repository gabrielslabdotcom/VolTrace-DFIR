import { useEffect, useState } from "react";
import { api, type DllRow, type EvidenceRecord, type ProcessLink, type ProcessRow, type Snapshot, type VadRow } from "../api";
import { Choice, Facts, Reasons, Section } from "../components/ui";
import { NAV } from "../lib/catalog";
import { fileName, message, pretty } from "../lib/format";
import { tableFor, type AnySpec, type EvidenceIndex, type Place, type Related } from "../views/tables";

export function Inspector({ dir, snap, index, id, onOpen, onLoadRanges, onStartThread, busy, revision }: {
  dir: string;
  snap: Snapshot;
  index: EvidenceIndex;
  id: string | null;
  onOpen: (place: Place) => void;
  onLoadRanges: (pid: number) => void;
  onStartThread: (id: string, title: string) => void;
  busy: boolean;
  revision: string;
}) {
  const found = id ? index.byId.get(id) : undefined;
  if (!id || !found) return <p className="hint">Select an item to see its details, its process and where it came from.</p>;
  const { spec, row } = found;
  const flags = spec.flags?.(row) ?? [];
  const link = spec.link?.(row) ?? null;
  const evidence = spec.key?.(row) ?? null;
  const isProcess = spec.view === "processes";
  return (
    <div key={id}>
      <header className="inspector-head">
        <p>{NAV.flatMap((group) => group.items).find((item) => item.id === spec.view)?.label}</p>
        <h2>{spec.title(row)}</h2>
        {evidence && <button type="button" onClick={() => onStartThread(evidence, spec.title(row))}>Start thread</button>}
      </header>
      {flags.length > 0 && <Section title="Why flagged"><Reasons flags={flags} /></Section>}
      <Section title="Details">
        <Facts rows={spec.facts(row)} />
        {spec.body?.(row)}
      </Section>
      {isProcess
        ? <ProcessSections {...{ dir, snap, index, id, onOpen, onLoadRanges, busy, revision }} row={row as ProcessRow} />
        : spec.link && <Section title="Process"><ProcessCard link={link} index={index} onOpen={onOpen} /></Section>}
      <Source dir={dir} spec={spec} evidence={evidence} rowId={spec.rowId?.(row) ?? null} />
    </div>
  );
}

function ProcessCard({ link, index, onOpen }: { link: ProcessLink | null; index: EvidenceIndex; onOpen: (place: Place) => void }) {
  const row = link ? index.byId.get(link.id)?.row as ProcessRow | undefined : undefined;
  if (!link || !row) return <p className="hint">No stored process fits this row's PID and time.</p>;
  return (
    <>
      <button type="button" className="row-link" onClick={() => onOpen({ view: "processes", id: link.id })}>
        <span>{row.name ?? "(no name)"}</span><span className="mono">{row.pid}</span>
      </button>
      {link.confidence === "candidate" && <p className="caution">Uncertain match. {link.note ?? "Check it before relying on it."}</p>}
      {row.flags.length > 0 && <Reasons flags={row.flags} />}
    </>
  );
}

const GROUPS = ["network", "injections", "tampering", "loader", "persistence", "history", "consoles", "windows"] as const;

function ProcessSections({ dir, snap, index, id, row, onOpen, onLoadRanges, busy, revision }: {
  dir: string; snap: Snapshot; index: EvidenceIndex; id: string; row: ProcessRow;
  onOpen: (place: Place) => void; onLoadRanges: (pid: number) => void; busy: boolean; revision: string;
}) {
  const related = index.related.get(id) ?? [];
  const parent = row.parentId ? index.byId.get(row.parentId)?.row as ProcessRow | undefined : undefined;
  const children = (index.entries.get("processes") ?? []).filter((entry) => (entry.row as ProcessRow).parentId === id);
  const samePid = snap.processes.filter((other) => other.pid === row.pid).length;
  return (
    <>
      <Section title="Family">
        {parent ? (
          <button type="button" className="row-link" onClick={() => onOpen({ view: "processes", id: row.parentId! })}>
            <span>Parent: {parent.name}</span><span className="mono">{parent.pid}</span>
          </button>
        ) : (
          <p className="hint">{row.ppid ? `No stored process fits parent PID ${row.ppid}. It may have exited.` : "No parent."}</p>
        )}
        {children.slice(0, 50).map((child) => (
          <button key={child.id} type="button" className="row-link" onClick={() => onOpen({ view: "processes", id: child.id })}>
            <span>Child: {(child.row as ProcessRow).name}</span><span className="mono">{(child.row as ProcessRow).pid}</span>
          </button>
        ))}
        {children.length > 50 && <p className="hint">{children.length - 50} more children in the tree view.</p>}
      </Section>
      {GROUPS.map((view) => {
        // Loader rows are mostly normal DLLs, so only flagged ones belong here.
        const items = related.filter((item) => item.view === view && (view !== "loader" || item.flagged));
        return items.length > 0 && <RelatedList key={view} view={view} items={items} onOpen={onOpen} />;
      })}
      {row.pid != null && (
        <>
          <Modules dir={dir} pid={row.pid} shared={samePid} revision={revision} />
          <Ranges dir={dir} pid={row.pid} shared={samePid} revision={revision} busy={busy} onLoad={onLoadRanges} />
        </>
      )}
    </>
  );
}

function RelatedList({ view, items, onOpen }: { view: (typeof GROUPS)[number]; items: Related[]; onOpen: (place: Place) => void }) {
  const [all, setAll] = useState(false);
  const label = NAV.flatMap((group) => group.items).find((item) => item.id === tableFor(view)?.view)?.label ?? view;
  return (
    <Section title={label} count={items.length}>
      {items.slice(0, all ? undefined : 12).map((item) => (
        <button key={item.id} type="button" className="row-link" onClick={() => onOpen(item)} title={item.note ?? undefined}>
          <span className="mono">{item.text}</span>{item.candidate && <span className="caution-tag">Uncertain</span>}
        </button>
      ))}
      {!all && items.length > 12 && <button type="button" className="link" onClick={() => setAll(true)}>Show all {items.length}</button>}
    </Section>
  );
}

/** Rows fetched for one process. `null` while loading. */
function useRows<T>(load: () => Promise<T[]>, key: string) {
  const [state, setState] = useState<{ key: string; rows: T[] | null; error: string | null }>({ key: "", rows: null, error: null });
  useEffect(() => {
    let stop = false;
    load().then(
      (rows) => { if (!stop) setState({ key, rows, error: null }); },
      (error: unknown) => { if (!stop) setState({ key, rows: null, error: message(error) }); });
    return () => { stop = true; };
    // `key` names everything the request depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return state.key === key ? state : { rows: null, error: null };
}

const sharedNote = (pid: number, shared: number) => shared > 1 && (
  <p className="caution">PID {pid} was used by {shared} processes. Volatility lists these by PID, so they may belong to another one.</p>
);

function Modules({ dir, pid, shared, revision }: { dir: string; pid: number; shared: number; revision: string }) {
  const { rows, error } = useRows<DllRow>(() => api.processDlls(dir, pid), `${dir}|${pid}|${revision}`);
  return (
    <Section title="DLLs" count={rows?.length} open={false}>
      {error && <p className="caution">{error}</p>}
      {sharedNote(pid, shared)}
      {rows?.length === 0 && <p className="hint">None stored for this process.</p>}
      <ul className="plain">
        {rows?.map((dll) => (
          <li key={`${dll.rowId}`} title={dll.path ?? undefined}>
            <span>{dll.name ?? (dll.path ? fileName(dll.path) : "(no name)")}</span><span className="mono">{dll.base}</span>
          </li>
        ))}
      </ul>
    </Section>
  );
}

type RangeFilter = "executable" | "private" | "all";

function Ranges({ dir, pid, shared, revision, busy, onLoad }: {
  dir: string; pid: number; shared: number; revision: string; busy: boolean; onLoad: (pid: number) => void;
}) {
  const { rows, error } = useRows<VadRow>(() => api.processVads(dir, pid), `${dir}|${pid}|${revision}`);
  const [filter, setFilter] = useState<RangeFilter>("all");
  const tests: Record<RangeFilter, (row: VadRow) => boolean> = {
    all: () => true,
    private: (row) => row.privateMemory === true,
    executable: (row) => /EXECUTE/i.test(row.protection ?? ""),
  };
  const shown = rows?.filter(tests[filter]) ?? [];
  return (
    <Section title="Memory ranges" count={rows?.length} open={false}>
      {error && <p className="caution">{error}</p>}
      {sharedNote(pid, shared)}
      {rows && rows.length > 0 && (
        <Choice
          label="Ranges" value={filter} onChange={setFilter}
          options={(["all", "private", "executable"] as const).map((id) => ({
            id, label: id.charAt(0).toUpperCase() + id.slice(1), count: rows.filter(tests[id]).length,
          }))}
        />
      )}
      <ul className="plain">
        {shown.slice(0, 500).map((range) => (
          <li key={`${range.rowId}`} title={range.file ?? undefined}>
            <span className="mono">{range.startVpn}</span><span className="mono">{range.protection}</span>
          </li>
        ))}
      </ul>
      {shown.length > 500 && <p className="hint">Showing the first 500 of {shown.length}.</p>}
      <button type="button" disabled={busy} onClick={() => onLoad(pid)}>{rows?.length ? "Read again" : "Read memory ranges"}</button>
    </Section>
  );
}

function Source({ dir, spec, evidence, rowId }: { dir: string; spec: AnySpec; evidence: string | null; rowId: number | null }) {
  const [record, setRecord] = useState<EvidenceRecord | null>(null);
  const [raw, setRaw] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    const keep = <T,>(set: (value: T) => void) => (value: T) => { if (!stop) set(value); };
    const fail = (reason: unknown) => { if (!stop) setError(message(reason)); };
    setRecord(null); setRaw(null); setError("");
    if (evidence) api.resolveEvidence(dir, evidence).then(keep(setRecord), fail);
    if (spec.raw && rowId != null) api.rawRow(dir, spec.raw, rowId).then(keep(setRaw), fail);
    return () => { stop = true; };
  }, [dir, spec, evidence, rowId]);
  const run = record?.sourceRun;
  const file = record?.sourceArtifact;
  const original = raw ?? record?.rawJson ?? null;
  return (
    <Section title="Source" open={false}>
      {error && <p className="caution">{error}</p>}
      {record && !file && <p className="hint">No stored plugin output for this row. An older version may have read it.</p>}
      <Facts rows={[
        ["Plugin", run?.plugin, "mono"], ["Run", run ? `#${run.id}, ${run.outcome}` : null],
        ["Stored output", file?.relativePath, "mono"], ["SHA-256 of output", file?.sha256, "mono"], ["Evidence ID", evidence, "mono"],
      ]} />
      {original && <><h4>Row as the plugin wrote it</h4><pre>{pretty(original)}</pre></>}
      {!original && !evidence && <p className="hint">This row is built from stored values and has no single source row.</p>}
    </Section>
  );
}
