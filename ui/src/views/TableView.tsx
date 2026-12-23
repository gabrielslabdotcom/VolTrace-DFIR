import { useDeferredValue, useMemo, useRef, type RefObject } from "react";
import type { Coverage, ProcessRow, Snapshot } from "../api";
import { DataTable, type Entry } from "../components/DataTable";
import { Choice, Empty, Icon } from "../components/ui";
import { DATASETS, combinedStatus, coverageFor, statusText } from "../lib/catalog";
import { ago, count } from "../lib/format";
import { rowText, termsOf } from "../lib/search";
import { processTree, type AnySpec } from "./tables";

export type Filter = { query: string; facet: string; tree: boolean };

export function TableView({ spec, snap, entries, filter, onFilter, selected, onSelect, rowHeight, searchRef, onRun, onActivity, onSave, busy }: {
  spec: AnySpec;
  snap: Snapshot;
  entries: Entry<unknown>[];
  filter: Filter;
  onFilter: (change: Partial<Filter>) => void;
  selected: string | null;
  onSelect: (id: string) => void;
  rowHeight: number;
  searchRef: RefObject<HTMLInputElement>;
  onRun: () => void;
  onActivity: () => void;
  onSave: (rows: Entry<unknown>[], filter: string) => void;
  busy: boolean;
}) {
  const order = useRef<Entry<unknown>[]>([]);
  const coverage = coverageFor(snap, spec.datasets);
  const query = useDeferredValue(filter.query);
  const facet = spec.facets?.find((item) => item.id === filter.facet) ?? spec.facets?.[0];

  const matching = useMemo(() => {
    const terms = termsOf(query);
    return terms.length ? entries.filter(({ row }) => terms.every((term) => rowText(spec, row).includes(term))) : entries;
  }, [entries, query, spec]);

  const shown = useMemo(() => {
    const passed = facet ? matching.filter(({ row }) => facet.test(row)) : matching;
    if (spec.view !== "processes" || !filter.tree) return passed;
    const keep = new Set(passed.map(({ row }) => row));
    return processTree(entries as Entry<ProcessRow>[], (row) => keep.has(row));
  }, [matching, facet, filter.tree, entries, spec.view]);

  const facets = useMemo(
    () => spec.facets?.map(({ id, label, test }) => ({ id, label, count: matching.filter(({ row }) => test(row)).length })),
    [spec, matching]);

  return (
    <div className="view">
      <CoverageLine items={coverage} onRun={onRun} onActivity={onActivity} busy={busy} />
      {entries.length > 0 && (
        <div className="toolbar">
          <label className="search">
            <Icon name="search" />
            <input
              ref={searchRef} type="search" value={filter.query} placeholder="Filter rows" aria-label="Filter rows"
              autoCorrect="off" autoCapitalize="off" spellCheck={false}
              onChange={(event) => onFilter({ query: event.target.value })}
            />
            <kbd>/</kbd>
          </label>
          {facets && facet && <Choice label="Show" value={facet.id} options={facets} onChange={(id) => onFilter({ facet: id })} />}
          {spec.view === "processes" && (
            <Choice
              label="Layout" value={filter.tree ? "tree" : "table"} onChange={(id) => onFilter({ tree: id === "tree" })}
              options={[{ id: "table", label: "Table" }, { id: "tree", label: "Tree" }]}
            />
          )}
          <span className="tally" role="status">
            {shown.length.toLocaleString("en-US")} of {count(entries.length, "row")}
          </span>
          <button type="button" disabled={busy || !shown.length} title="Save these rows, in this order, with the run they came from"
            onClick={() => onSave(order.current, [filter.query.trim(), facet && facet.id !== "all" ? facet.label : ""].filter(Boolean).join(" · "))}>Save CSV</button>
        </div>
      )}
      {entries.length === 0 ? <NoRows items={coverage} timeline={spec.view === "timeline"} onRun={onRun} busy={busy} /> : shown.length === 0 ? (
        <Empty title="No rows match">
          <p>{count(entries.length, "row")} hidden by the filter.</p>
          <button type="button" onClick={() => onFilter({ query: "", facet: "all" })}>Clear filter</button>
        </Empty>
      ) : (
        <DataTable
          key={`${spec.view}${filter.tree}`} label={spec.view} columns={spec.columns} entries={shown} selected={selected}
          onSelect={onSelect} rowHeight={rowHeight} sortable={!(spec.view === "processes" && filter.tree)} initialSort={spec.sort ?? null} order={order}
        />
      )}
    </div>
  );
}

function CoverageLine({ items, onRun, onActivity, busy }: {
  items: Coverage[]; onRun: () => void; onActivity: () => void; busy: boolean;
}) {
  const failed = items.some((item) => ["failed", "interrupted", "stopped", "unsupported"].includes(item.status));
  if (!items.length || items.every((item) => item.status === "not_run")) return null;
  return (
    <div className="coverage-line">
      {items.map((item) => (
        <span key={item.key} data-status={item.outdated || partial(item) ? "outdated" : item.status} title={coverageTitle(item)}>
          <i aria-hidden="true" />
          {DATASETS[item.key]?.label ?? item.key}: {statusText(item)}
          {item.earlierRows && `, showing ${item.count.toLocaleString("en-US")} from an earlier run`}
          {item.outdated && ", read by an older version"}
          {partial(item) && ". netscan gave no rows on this image, so active and closed connections may be missing"}
        </span>
      ))}
      {failed && !busy && (
        <>
          <button type="button" className="link" onClick={onActivity}>See why</button>
          {items.some((item) => ["failed", "interrupted", "stopped"].includes(item.status)) && <button type="button" className="link" onClick={onRun}>Run again</button>}
        </>
      )}
    </div>
  );
}

/** netstat stands in when netscan gives nothing, and it can see much less. */
export const partial = (item: Coverage) => item.count > 0 && item.key === "network" && Boolean(item.plugin?.endsWith("netstat"));

export function coverageTitle(item: Coverage): string {
  return [item.plugin, item.toolVersion, ago(item.lastRunAt)].filter(Boolean).join(" · ") || "This plugin has not been run";
}

/** An empty table must say why it is empty. */
function NoRows({ items, timeline, onRun, busy }: { items: Coverage[]; timeline: boolean; onRun: () => void; busy: boolean }) {
  if (timeline) return <Empty title="No events yet"><p>Events appear here as plugins run.</p></Empty>;
  const names = items.map((item) => DATASETS[item.key]?.label.toLowerCase()).join(", ");
  switch (combinedStatus(items)) {
    case "running": return <Empty title="Running"><p>Rows appear when the plugin finishes.</p></Empty>;
    case "empty": return <Empty title="None found"><p>The plugin ran and returned no rows.</p></Empty>;
    case "partly":
      return (
        <Empty title="None found so far">
          <p>Some of these checks have not run, or do not support this image. The line above shows which.</p>
          {items.some((item) => item.status === "not_run") && <button type="button" disabled={busy} onClick={onRun}>Choose plugins</button>}
        </Empty>
      );
    case "unsupported":
      return (
        <Empty title="Not supported for this image">
          <p>The plugin cannot read this version of Windows, so nothing was checked. This does not mean there is nothing to find.</p>
        </Empty>
      );
    case "failed": case "interrupted": case "stopped":
      return (
        <Empty title="The plugin did not finish">
          <p>This does not mean there is nothing to find.</p>
          <button type="button" disabled={busy} onClick={onRun}>Run again</button>
        </Empty>
      );
    case "outdated":
      return (
        <Empty title="No rows stored by an older version">
          <p>That version could miss rows. Run the plugin again to be sure.</p>
          <button type="button" disabled={busy} onClick={onRun}>Run again</button>
        </Empty>
      );
    default:
      return (
        <Empty title="Not run yet">
          <p>Nothing has looked for {names} in this image.</p>
          <button type="button" className="primary" disabled={busy} onClick={onRun}>Choose plugins</button>
        </Empty>
      );
  }
}
