import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { api, type AiProviderConfig, type LdrModuleRow } from "./api";
import { Empty, Icon, Section, Splitter } from "./components/ui";
import { useCase } from "./hooks/useCase";
import { DATASETS, NAV, combinedStatus, coverageFor, jobLabel, type NavItem, type ViewId } from "./lib/catalog";
import { count, fileName, message } from "./lib/format";
import { useStored } from "./lib/stored";
import { ActivityDialog, ReplaceDialog, RunDialog, SettingsDialog, type Appearance } from "./panels/dialogs";
import { Inspector } from "./panels/Inspector";
import { Overview } from "./views/Overview";
import { Report } from "./views/Report";
import { Search } from "./views/Search";
import { TableView, type Filter } from "./views/TableView";
import { Threads } from "./views/Threads";
import { NodeLinks, Trace } from "./views/Trace";
import { Welcome } from "./views/Welcome";
import type { Entry } from "./components/DataTable";
import { buildIndex, suspicious, tableFor, viewRows, type AnySpec, type Place } from "./views/tables";

type Notice = { kind: "ok" | "warn" | "error"; text: string; path?: string };
type OpenDialog = { kind: "run"; jobs: string[] } | { kind: "settings" } | { kind: "activity" } | { kind: "replace"; path: string } | null;
const NO_FILTER: Filter = { query: "", facet: "", tree: false };

export default function App() {
  const [theme, setTheme] = useStored<Appearance["theme"]>("theme", "system");
  const [density, setDensity] = useStored<Appearance["density"]>("density", "compact");
  /** Undefined until we know whether a case was passed at launch. */
  const [dir, setDir] = useState<string | null | undefined>(undefined);
  const [setup, setSetup] = useState<{ vol3: string | null; vol2: string | null; ai: AiProviderConfig | null; hasKey: boolean; version: string }>(
    { vol3: null, vol2: null, ai: null, hasKey: false, version: "" });
  /** Stays true after a choice, so the result of its check can be read. */
  const [firstSetup, setFirstSetup] = useState(false);
  const [dialog, setDialog] = useState<OpenDialog>(null);

  useEffect(() => {
    if (theme === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
  }, [theme]);

  const loadSetup = useCallback(async () => {
    const [vol3, vol2, ai, hasKey, version] = await Promise.all([
      api.volatilityPath(), api.volatility2Path(), api.getAiConfig(), api.hasAiKey(), api.appVersion(),
    ]);
    setSetup({ vol3, vol2, ai, hasKey, version });
  }, []);

  useEffect(() => {
    api.volatilityPath().then((path) => setFirstSetup(!path), () => {});
    loadSetup().catch(() => { /* The settings dialog shows what is missing. */ });
    api.launchCase().then(setDir, () => setDir(null));
  }, [loadSetup]);

  const shared = { setup, loadSetup, dialog, setDialog, appearance: { theme, density }, setAppearance: (next: Appearance) => { setTheme(next.theme); setDensity(next.density); } };
  if (dir === undefined) return null;
  if (!dir) return <Welcome onOpen={setDir} needsVolatility={firstSetup} volatility={setup.vol3} onChanged={loadSetup} />;
  return <CaseWindow key={dir} dir={dir} onClose={() => { setDialog(null); setDir(null); }} {...shared} />;
}

function CaseWindow({ dir, onClose, setup, loadSetup, dialog, setDialog, appearance, setAppearance }: {
  dir: string; onClose: () => void;
  setup: { vol3: string | null; vol2: string | null; ai: AiProviderConfig | null; hasKey: boolean; version: string };
  loadSetup: () => Promise<void>; dialog: OpenDialog; setDialog: (dialog: OpenDialog) => void;
  appearance: Appearance; setAppearance: (next: Appearance) => void;
}) {
  const { snap, status, graph, brief, threads, narrative, loadError, reload, refresh } = useCase(dir);
  const [view, setView] = useState<ViewId>("overview");
  const [selected, setSelected] = useState<Partial<Record<ViewId, string>>>({});
  const [filters, setFilters] = useState<Partial<Record<ViewId, Filter>>>({});
  const [history, setHistory] = useState<Place[]>([]);
  const [thread, setThread] = useState<number | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [working, setWorking] = useState<string | null>(null);
  const [width, setWidth] = useStored<number>("details", 380);
  const search = useRef<HTMLInputElement>(null);
  const everywhere = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");

  const index = useMemo(() => buildIndex(snap), [snap]);
  const busy = Boolean(status?.busy);
  const revision = status?.revision ?? "";
  const spec = tableFor(view);
  const needsVolatility = !setup.vol3;
  const rowHeight = appearance.density === "compact" ? 28 : 36;

  const go = useCallback((next: ViewId, id?: string) => {
    setHistory((old) => [...old.slice(-49), { view, id: selected[view] ?? "" }]);
    setView(next);
    if (id) {
      setSelected((old) => ({ ...old, [next]: id }));
      // A filter must not hide the row the analyst asked for.
      setFilters((old) => ({ ...old, [next]: { ...(old[next] ?? NO_FILTER), query: "", facet: "all" } }));
    }
  }, [view, selected]);

  const back = useCallback(() => {
    const last = history.at(-1);
    if (!last) return;
    setHistory((old) => old.slice(0, -1));
    setView(last.view);
    if (last.id) setSelected((old) => ({ ...old, [last.view]: last.id }));
  }, [history]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (document.querySelector("dialog[open]")) return;
      const typing = event.target instanceof HTMLElement && event.target.matches("input, textarea, select");
      if ((event.metaKey || event.ctrlKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") {
        event.preventDefault();
        everywhere.current?.select();
      } else if (event.key === "/" && !typing && search.current) {
        event.preventDefault();
        search.current.focus();
      } else if (event.key === "Escape" && (event.target === search.current || event.target === everywhere.current)) {
        (event.target as HTMLElement).blur();
      } else if (event.key === "ArrowLeft" && event.altKey && !typing) {
        event.preventDefault();
        back();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [back]);

  useEffect(() => {
    if (notice?.kind !== "ok" || notice.path) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function attempt(label: string | null, work: () => Promise<Notice | void>) {
    setNotice(null);
    setWorking(label);
    try {
      const result = await work();
      if (result) setNotice(result);
    } catch (error) {
      setNotice({ kind: "error", text: message(error) });
    } finally {
      setWorking(null);
      refresh();
    }
  }

  const run = (kinds: string[]) => attempt(null, () => api.analyzeMany(dir, kinds));
  const runFor = (datasets: string[]) => setDialog({ kind: "run", jobs: [...new Set(datasets.map((key) => DATASETS[key].job))] });

  // The backend compares hashes first and refuses to replace evidence unasked.
  const pending = useRef<string | null>(null);
  const useImage = (path: string, replace: boolean) => attempt("Hashing image", async () => { await api.ingestLocal(dir, path, replace); });
  const pickImage = () => attempt(null, async () => {
    const picked = await open({ directory: false, multiple: false });
    if (typeof picked !== "string") return;
    pending.current = picked;
    await api.ingestLocal(dir, picked, false);
  });
  const lastError = status?.lastError ?? null;
  useEffect(() => {
    if (lastError && pending.current && /image_replace_unconfirmed|different image/i.test(lastError)) {
      setDialog({ kind: "replace", path: pending.current });
      pending.current = null;
      void api.dismissError(dir).then(refresh);
    }
  }, [lastError, dir, refresh, setDialog]);

  const buildTrace = () => attempt("Building Trace", async () => {
    await api.buildTraceGraph(dir);
    await reload();
    setView("trace");
  });
  const exportCase = () => attempt("Exporting", async () => {
    const result = await api.exportCase(dir);
    const check = await api.verifyExport(dir);
    const problems = [...result.warnings, ...check.missing.map((name) => `missing ${name}`), ...check.changed.map((name) => `changed ${name}`), ...check.unexpected.map((name) => `unexpected ${name}`)];
    return check.ok && !problems.length
      ? { kind: "ok", text: "Case exported. Every file matches its recorded hash.", path: result.dest }
      : { kind: "warn", text: `${check.ok ? "Case exported and verified, with warnings" : "Case exported, but verification failed"}: ${problems.join("; ") || "the manifest does not match"}`, path: result.dest };
  });
  const saveView = (table: AnySpec, rows: Entry<unknown>[], filter: string) => attempt(null, async () => {
    const dest = await save({ defaultPath: `${fileName(dir).replace(/\.voltrace$/, "")}-${table.view}.csv`, filters: [{ name: "CSV", extensions: ["csv"] }] });
    if (!dest) return;
    await api.saveView(dir, dest, { view: table.view, filter, revision, ...viewRows(table, rows) });
    return table.view === "accounts"
      ? { kind: "warn", text: `Saved ${count(rows.length, "row")}. This file contains credentials.`, path: dest }
      : { kind: "ok", text: `Saved ${count(rows.length, "row")} to ${fileName(dest)}.`, path: dest };
  });
  const startThread = (id: string, title: string) => attempt(null, async () => {
    if (!graph || status?.trace.state === "stale") await api.buildTraceGraph(dir);
    const made = await api.startEvidenceThread(dir, id, title);
    await reload();
    setThread(made.id);
    go("threads");
  });

  /** Open evidence where it is easiest to read: its own table, else Trace. */
  const openEvidence = (id: string) => {
    const node = graph?.nodes.find((item) => item.legacyId === id);
    const target = index.byId.has(id) ? id : node?.id ?? id;
    const found = index.byId.get(target);
    if (found) go(found.spec.view, target);
    else if (graph?.nodes.some((item) => item.id === target)) go("trace", target);
    else setNotice({ kind: "warn", text: "That evidence is not in the current results. It may come from an earlier run or image." });
  };

  const current = selected[view] ?? null;
  const showDetails = Boolean(snap) && (view === "trace" ? graph != null : spec != null && (index.entries.get(view)?.length ?? 0) > 0);
  const traceNode = view === "trace" && graph && graph.nodes.some((node) => node.id === current) ? current : null;

  return (
    <div className="app" style={{ ["--row" as string]: `${rowHeight}px` }}>
      <header className="topbar">
        <button type="button" className="case" onClick={onClose} title={`${dir}\nBack to cases`}>
          <Icon name="folder" /><strong>{fileName(dir).replace(/\.voltrace$/, "")}</strong>
        </button>
        <button type="button" className="icon-button" onClick={back} disabled={!history.length} aria-label="Back" title="Back (Alt+Left)">←</button>
        <button type="button" className="activity-button" data-busy={busy || working != null} onClick={() => setDialog({ kind: "activity" })}>
          <i aria-hidden="true" />
          <span role="status">{working ?? (busy ? (status?.running ? `${jobLabel(status.running.kind)} running` : "Working") : "Idle")}</span>
          {busy && status?.running?.log && <small>{status.running.log.trim().split(/[\r\n]+/).at(-1)}</small>}
        </button>
        <span className="spacer" />
        <label className="search everywhere">
          <Icon name="search" />
          <input ref={everywhere} type="search" value={query} placeholder="Search all evidence" aria-label="Search all evidence" autoCorrect="off" autoCapitalize="off" spellCheck={false} disabled={!snap}
            onChange={(event) => { setQuery(event.target.value); if (view !== "search") go("search"); }}
            onKeyDown={(event) => { if (event.key === "Enter" && view !== "search") go("search"); }} />
          <kbd>{/Mac/.test(navigator.userAgent) ? "⌘K" : "Ctrl K"}</kbd>
        </label>
        <button type="button" disabled={busy || working != null || !snap?.processes.length} onClick={exportCase}>Export case</button>
        <button type="button" className="primary" disabled={busy || !snap?.image || needsVolatility} onClick={() => setDialog({ kind: "run", jobs: [] })}
          title={needsVolatility ? "Set the Volatility 3 executable in Settings first" : undefined}><Icon name="play" />Run analysis</button>
        <button type="button" className="icon-button" onClick={() => setDialog({ kind: "settings" })} aria-label="Settings" title="Settings"><Icon name="gear" /></button>
      </header>

      <div className="banners">
        {loadError && <Banner notice={{ kind: "error", text: loadError }} />}
        {lastError && <Banner notice={{ kind: "error", text: lastError }} onDismiss={() => void api.dismissError(dir).then(refresh)} />}
        {notice && <Banner notice={notice} onDismiss={() => setNotice(null)} />}
      </div>

      <div className="workspace">
        <nav aria-label="Evidence">
          {NAV.map((group) => (
            <div key={group.group || "top"}>
              {group.group && <h2>{group.group}</h2>}
              {group.items.map((item) => (
                <button key={item.id} type="button" aria-current={view === item.id ? "page" : undefined} onClick={() => view !== item.id && go(item.id)}>
                  <span>{item.label}</span>{badge(item)}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <main>
          {!snap ? <Empty title={loadError ? "This case could not be read" : "Opening case"} />
            : spec ? (
              <TableView
                key={view} spec={spec} snap={snap} entries={index.entries.get(view) ?? []} filter={filters[view] ?? NO_FILTER}
                onFilter={(change) => setFilters((old) => ({ ...old, [view]: { ...(old[view] ?? NO_FILTER), ...change } }))}
                selected={current} onSelect={(id) => setSelected((old) => ({ ...old, [view]: id }))} rowHeight={rowHeight}
                searchRef={search} busy={busy} onRun={() => runFor(spec.datasets)} onActivity={() => setDialog({ kind: "activity" })}
                onSave={(rows, filter) => saveView(spec, rows, filter)}
              />
            ) : view === "search" ? (
              <Search dir={dir} snap={snap} index={index} query={query} revision={revision} onOpen={(place) => go(place.view, place.id)}
                onTable={(next, text) => { go(next); setFilters((old) => ({ ...old, [next]: { ...NO_FILTER, query: text, facet: "all" } })); }} />
            ) : view === "trace" ? (
              <Trace graph={graph} state={status?.trace ?? null} index={index} selected={current} busy={busy || working != null}
                onSelect={(id) => setSelected((old) => ({ ...old, trace: id }))} onBuild={buildTrace} />
            ) : view === "threads" ? (
              <Threads threads={threads} active={thread} onActive={setThread} graph={graph} index={index} onOpen={openEvidence}
                onSave={(item, steps, decision, reason) => attempt(null, async () => {
                  await api.saveEvidenceThreadRevision(dir, { title: item.title, seedId: item.seedId, steps, notes: item.notes }, item.id, decision, reason);
                  await reload();
                  return { kind: "ok", text: "Thread saved." };
                })}
                onDelete={(item) => attempt(null, async () => { await api.deleteEvidenceThread(dir, item.id); await reload(); })} />
            ) : view === "report" ? (
              <Report dir={dir} graph={graph} narrative={narrative} index={index} config={setup.ai} hasKey={setup.hasKey} busy={busy}
                stale={status?.trace.state === "stale"} onCite={openEvidence} onSettings={() => setDialog({ kind: "settings" })}
                onDone={(result) => { setNotice({ kind: "ok", text: "Report saved in the case folder.", path: result.reportPath }); void reload(); }} />
            ) : (
              <Overview snap={snap} index={index} brief={brief} trace={status?.trace ?? null} busy={busy || working != null} needsVolatility={needsVolatility}
                onImage={pickImage} onRun={() => setDialog({ kind: "run", jobs: [] })} onJob={(kind) => run([kind])} onSettings={() => setDialog({ kind: "settings" })}
                onReprocess={() => attempt(null, () => api.reprocess(dir))} onOpen={(place) => go(place.view, place.id)}
                onTrace={status?.trace.state === "current" ? () => go("trace") : buildTrace} />
            )}
        </main>
        {showDetails && snap && (
          <>
            <Splitter width={width} min={280} max={620} onWidth={setWidth} />
            <aside aria-label="Details" style={{ width }}>
              {traceNode && graph && <Section title="Links in Trace"><NodeLinks graph={graph} id={traceNode} onSelect={(id) => setSelected((old) => ({ ...old, trace: id }))} /></Section>}
              <Inspector dir={dir} snap={snap} index={index} id={current} busy={busy} revision={revision} onOpen={(place) => go(place.view, place.id)}
                onLoadRanges={(pid) => attempt(null, () => api.analyzePid(dir, "vadinfo", pid))} onStartThread={startThread} />
            </aside>
          </>
        )}
      </div>

      {dialog?.kind === "run" && snap && <RunDialog snap={snap} initial={dialog.jobs} volatility2={setup.vol2} onClose={() => setDialog(null)} onRun={(kinds) => { setDialog(null); void run(kinds); }} />}
      {dialog?.kind === "activity" && <ActivityDialog jobs={snap?.jobs ?? []} running={busy ? status?.running ?? null : null} onStop={() => attempt(null, async () => { if (await api.stopJob(dir)) return; setDialog(null); throw new Error("This job was not started from this window, so it cannot be stopped here."); })} onClose={() => setDialog(null)} />}
      {dialog?.kind === "replace" && <ReplaceDialog path={dialog.path} onClose={() => setDialog(null)} onReplace={() => { setDialog(null); void useImage(dialog.path, true); }} />}
      {dialog?.kind === "settings" && (
        <SettingsDialog dir={dir} snap={snap} volatility={setup.vol3} volatility2={setup.vol2} config={setup.ai} hasKey={setup.hasKey} version={setup.version} busy={busy}
          appearance={appearance} onAppearance={setAppearance} onChanged={async () => { await Promise.all([loadSetup(), reload()]); }}
          onSuggest={() => run(["suggest"])} onClose={() => setDialog(null)} />
      )}
    </div>
  );

  /** A count, or the reason there is none. */
  function badge(item: NavItem) {
    if (!snap) return null;
    if (item.id === "trace") {
      const state = status?.trace.state;
      return state === "stale" ? <em data-status="outdated">Out of date</em> : state === "missing" ? <em data-status="not_run">Not built</em> : null;
    }
    if (item.id === "threads") return threads.length ? <b>{threads.length}</b> : null;
    if (item.id === "timeline") return snap.timeline.length ? <b>{snap.timeline.length.toLocaleString("en-US")}</b> : null;
    if (item.id === "report") return narrative?.stale ? <em data-status="outdated">Out of date</em> : null;
    if (!item.datasets.length) return null;
    const state = combinedStatus(coverageFor(snap, item.datasets));
    const text = { running: "Running", failed: "Failed", interrupted: "Interrupted", stopped: "Stopped", unsupported: "Unsupported", partly: "Partial", not_run: "Not run", empty: "None", outdated: "", found: "" }[state];
    const flagged = item.id === "loader" || item.id === "tampering" ? (index.entries.get(item.id) ?? []).filter(({ row }) => suspicious((row as LdrModuleRow).flags)).length : null;
    const total = index.entries.get(item.id)?.length ?? 0;
    return (
      <>
        {text && <em data-status={state} title={state === "partly" ? "Some of these checks have not run, or do not support this image" : undefined}>{text}</em>}
        {state === "outdated" && <em data-status="outdated" title="Read by an older version">Older</em>}
        {total > 0 && <b title={flagged == null ? undefined : `${flagged} flagged of ${total}`}>{(flagged ?? total).toLocaleString("en-US")}</b>}
      </>
    );
  }
}

function Banner({ notice, onDismiss }: { notice: Notice; onDismiss?: () => void }) {
  return (
    <div className="banner" data-kind={notice.kind} role={notice.kind === "error" ? "alert" : "status"}>
      <Icon name="alert" /><p>{notice.text}</p>
      {notice.path && <button type="button" onClick={() => void api.revealPath(notice.path!)}>Show folder</button>}
      {onDismiss && <button type="button" className="icon-button" onClick={onDismiss} aria-label="Dismiss" title="Dismiss"><Icon name="close" /></button>}
    </div>
  );
}
