import { Fragment, useDeferredValue, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, type Flag, type MemoryHit, type MemoryHits, type Snapshot } from "../api";
import { Empty, FlagChip } from "../components/ui";
import { DATASETS, type ViewId } from "../lib/catalog";
import { count, message } from "../lib/format";
import { matchedField, searchAll, termsOf } from "../lib/search";
import { suspicious, type EvidenceIndex, type Place } from "./tables";

const FIRST = 6;

export function Search({ dir, snap, index, query, revision, onOpen, onTable }: {
  dir: string; snap: Snapshot; index: EvidenceIndex; query: string; revision: string;
  onOpen: (place: Place) => void; onTable: (view: ViewId, query: string) => void;
}) {
  const deferred = useDeferredValue(query.trim());
  const ready = deferred.length >= 2;
  const terms = useMemo(() => termsOf(deferred), [deferred]);
  const groups = useMemo(() => (ready ? searchAll(index, deferred) : []), [index, deferred, ready]);
  const memory = useMemorySearch(dir, query.trim(), revision);
  const total = groups.reduce((sum, group) => sum + group.hits.length, 0) + (memory.hits?.dlls.total ?? 0) + (memory.hits?.ranges.total ?? 0);

  // "Nothing found" is only true for what has been read from the image.
  const unread = snap.coverage.filter((item) => item.count === 0 && !["found", "empty"].includes(item.status))
    .map((item) => DATASETS[item.key]?.label ?? item.key);

  if (!ready) {
    return (
      <Empty title="Search all evidence">
        <p>Type a name, path, address, PID or hash. A row must contain every word.</p>
      </Empty>
    );
  }
  return (
    <div className="results">
      <p role="status" className="hint">
        {memory.error ? `${count(total, "result")}, without DLLs and memory ranges` : memory.hits ? count(total, "result") : `${count(total, "result")} so far. Searching DLLs and memory ranges`}
      </p>
      {memory.error && <p className="caution">DLLs and memory ranges could not be searched: {memory.error}</p>}
      {groups.map(({ spec, label, hits }) => (
        <section key={spec.view}>
          <div className="heading">
            <h2>{label}<span className="count">{hits.length.toLocaleString("en-US")}</span></h2>
            <button type="button" className="link" onClick={() => onTable(spec.view, deferred)}>Show in table</button>
          </div>
          <ul>
            {hits.slice(0, FIRST).map(({ id, row }) => {
              const title = spec.view === "processes" ? spec.summary(row) : spec.title(row);
              const field = matchedField(spec, row, title, terms);
              const flags: Flag[] = spec.flags?.(row) ?? [];
              return (
                <li key={id}>
                  <button type="button" onClick={() => onOpen({ view: spec.view, id })}>
                    <span className="hit"><strong><Marked text={title} terms={terms} /></strong>
                      {suspicious(flags) && <FlagChip flag={flags.find((flag) => flag.severity !== "info")!} />}</span>
                    {field && <small>{field.label}: <Marked text={field.text} terms={terms} /></small>}
                  </button>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
      <MemoryGroup label="DLLs" hits={memory.hits?.dlls} terms={terms} onOpen={onOpen} />
      <MemoryGroup label="Memory ranges" hits={memory.hits?.ranges} terms={terms} onOpen={onOpen} />
      {total === 0 && memory.hits && <p><strong>Nothing in this case contains "{deferred}".</strong></p>}
      {unread.length > 0 && <p className="hint">Not searched, because there are no results from them yet: {unread.join(", ")}.</p>}
    </div>
  );
}

/** These have no table of their own, so a result opens its process. */
function MemoryGroup({ label, hits, terms, onOpen }: {
  label: string; hits: MemoryHits["dlls"] | undefined; terms: string[]; onOpen: (place: Place) => void;
}) {
  const [all, setAll] = useState(false);
  if (!hits?.total) return null;
  const shown = all ? hits.rows : hits.rows.slice(0, FIRST);
  return (
    <section>
      <div className="heading">
        <h2>{label}<span className="count">{hits.total.toLocaleString("en-US")}</span></h2>
        {hits.rows.length > FIRST && (
          <button type="button" className="link" aria-expanded={all} onClick={() => setAll(!all)}>
            {all ? "Show fewer" : hits.rows.length < hits.total ? `Show the first ${hits.rows.length}` : "Show all"}
          </button>
        )}
      </div>
      <ul>
        {shown.map((hit, at) => (
          <li key={at}>
            <button type="button" disabled={!hit.link} title={hit.link ? "Open the process" : "No stored process fits this PID"}
              onClick={() => hit.link && onOpen({ view: "processes", id: hit.link.id })}>
              <span className="hit"><strong><Marked text={hit.title} terms={terms} /></strong>
                <span><Marked text={owner(hit)} terms={terms} /></span>
                {hit.link?.confidence === "candidate" && <span className="caution-tag" title={hit.link.note ?? undefined}>Uncertain</span>}</span>
              {hit.detail && <small><Marked text={hit.detail} terms={terms} /></small>}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

const owner = (hit: MemoryHit) => `in ${hit.process ?? "unknown process"} (${hit.pid ?? "?"})`;

function Marked({ text, terms }: { text: string; terms: string[] }): ReactNode {
  const pattern = terms.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).sort((a, b) => b.length - a.length).join("|");
  // Splitting on a group puts the matches at the odd positions.
  return text.split(new RegExp(`(${pattern})`, "gi")).map((part, at) => (at % 2 ? <mark key={at}>{part}</mark> : <Fragment key={at}>{part}</Fragment>));
}

function useMemorySearch(dir: string, query: string, revision: string) {
  const key = `${dir}|${revision}|${query}`;
  const [state, setState] = useState<{ key: string; hits: MemoryHits | null; error: string | null }>({ key: "", hits: null, error: null });
  useEffect(() => {
    if (query.length < 2) return;
    let stale = false;
    const timer = window.setTimeout(() => {
      api.searchMemory(dir, query).then(
        (hits) => { if (!stale) setState({ key, hits, error: null }); },
        (error) => { if (!stale) setState({ key, hits: null, error: message(error) }); });
    }, 200);
    return () => { stale = true; window.clearTimeout(timer); };
  }, [key, dir, query]);
  return state.key === key ? state : { hits: null, error: null };
}
