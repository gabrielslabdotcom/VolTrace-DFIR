import { useEffect, useMemo, useRef, useState, type MouseEvent, type PointerEvent, type ReactNode } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  api,
  type AccountRow,
  type AiNarrative,
  type AiProviderConfig,
  type CaseBrief,
  type ClipboardRow,
  type ConnectionRow,
  type ConsoleTextRow,
  type DllRow,
  type EvidenceRecord,
  type EvidenceThread,
  type FindingRow,
  type JobRecord,
  type LdrModuleRow,
  type ModuleRow,
  type PersistenceRow,
  type ProcessRow,
  type RedactionManifest,
  type Snapshot,
  type TimelineRow,
  type TraceGraph,
  type TraceNode,
  type VadRow,
} from "./api";
import { EvidenceDrawer, InvestigationSummary } from "./investigation";

type View = "trace" | "processes" | "network" | "injections" | "loader" | "modules" | "timeline" | "persistence" | "clipboard" | "consoles" | "accounts" | "files" | "windows" | "shellbags";

const VOL2_PROFILES = ["WinXPSP2x86", "WinXPSP3x86", "Win7SP1x86", "Win7SP1x64", "Win10x64_14393"];
const PLUGIN_CHOICES = [
  { id: "network", label: "Network", vol2: false },
  { id: "connscan", label: "connscan", vol2: true },
  { id: "injections", label: "Injections", vol2: false },
  { id: "ldrmodules", label: "Loader anomalies", vol2: false },
  { id: "modules", label: "Modules", vol2: false },
  { id: "dlls", label: "DLLs", vol2: false },
  { id: "consoles", label: "Console text", vol2: false },
  { id: "persistence", label: "Persistence", vol2: false },
  { id: "clipboard", label: "Clipboard", vol2: true },
  { id: "sam", label: "SAM hashes", vol2: true },
  { id: "lsa", label: "LSA secrets", vol2: true },
  { id: "cached", label: "Cached domain hashes", vol2: true },
  { id: "filescan", label: "filescan", vol2: true },
  { id: "timeliner", label: "timeliner", vol2: true },
  { id: "wndscan", label: "wndscan", vol2: true },
  { id: "shellbags", label: "Shellbags", vol2: true },
];

export default function App() {
  const [casesDir, setCasesDir] = useState("");
  const [caseDir, setCaseDir] = useState<string | null>(null);
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [name, setName] = useState("");
  const [view, setView] = useState<View>("processes");
  const [tree, setTree] = useState(false);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [statusBanner, setStatusBanner] = useState<{
    kind: "info" | "ok" | "warn" | "error" | "busy";
    message: string;
    path?: string | null;
  } | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [volatility, setVolatility] = useState<string | null>(null);
  const [volatility2, setVolatility2] = useState<string | null>(null);
  const [checked, setChecked] = useState<Record<string, boolean>>({});
  const [profileDraft, setProfileDraft] = useState("");
  const [dlls, setDlls] = useState<DllRow[]>([]);
  const [vads, setVads] = useState<VadRow[]>([]);
  const [vadFilter, setVadFilter] = useState<"all" | "vads" | "private" | "execute">("vads");
  const [loaderAll, setLoaderAll] = useState(false);
  const [appVersion, setAppVersion] = useState("0.3.0");
  const [graph, setGraph] = useState<TraceGraph | null>(null);
  const [brief, setBrief] = useState<CaseBrief | null>(null);
  const [threads, setThreads] = useState<EvidenceThread[]>([]);
  const [activeThreadId, setActiveThreadId] = useState<number | null>(null);
  const [traceNodeId, setTraceNodeId] = useState<string | null>(null);
  const [reportMd, setReportMd] = useState("");
  const [narrative, setNarrative] = useState<AiNarrative | null>(null);
  const [evidenceRecord, setEvidenceRecord] = useState<EvidenceRecord | null>(null);
  const [aiConfig, setAiConfig] = useState<AiProviderConfig | null>(null);
  const [useCloud, setUseCloud] = useState(false);
  const [includeConsole, setIncludeConsole] = useState(false);
  const [redactionManifest, setRedactionManifest] = useState<RedactionManifest | null>(null);
  const [confirmRedaction, setConfirmRedaction] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);
  const [traceFocus, setTraceFocus] = useState(false);
  const [showNodeList, setShowNodeList] = useState(true);
  const [traceKindFilter, setTraceKindFilter] = useState<string>("all");
  const [traceMinScore, setTraceMinScore] = useState(0);
  const [traceLayoutMode, setTraceLayoutMode] = useState<"tree" | "focus">("tree");
  const [nodeListPage, setNodeListPage] = useState(0);
  const workspaceRef = useRef<HTMLDivElement | null>(null);
  const [railPx, setRailPx] = useState(() => readStoredPx("voltrace.railPx", 240, 180, 520));
  const [detailPx, setDetailPx] = useState(() => readStoredPx("voltrace.detailPx", 280, 200, 640));
  const [colSplitting, setColSplitting] = useState<"rail" | "detail" | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem("voltrace.railPx", String(railPx));
    } catch {
      /* ignore */
    }
  }, [railPx]);

  useEffect(() => {
    try {
      localStorage.setItem("voltrace.detailPx", String(detailPx));
    } catch {
      /* ignore */
    }
  }, [detailPx]);

  function onColSplitPointerDown(side: "rail" | "detail", event: PointerEvent<HTMLButtonElement>) {
    if (event.button !== 0) return;
    const workspace = workspaceRef.current;
    const handle = event.currentTarget;
    if (!workspace) return;
    event.preventDefault();
    event.stopPropagation();
    handle.setPointerCapture(event.pointerId);
    setColSplitting(side);
    const pointerId = event.pointerId;
    const onMove = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const rect = workspace.getBoundingClientRect();
      if (side === "rail") {
        const maxRail = Math.max(180, rect.width - detailPx - 8 - 8 - 320);
        setRailPx(Math.min(maxRail, Math.max(180, ev.clientX - rect.left)));
      } else {
        const railTaken = traceFocus && view === "trace" ? 0 : railPx + 8;
        const maxDetail = Math.max(200, rect.width - railTaken - 8 - 320);
        setDetailPx(Math.min(maxDetail, Math.max(200, rect.right - ev.clientX)));
      }
    };
    const onUp = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      setColSplitting(null);
      handle.removeEventListener("pointermove", onMove);
      handle.removeEventListener("pointerup", onUp);
      handle.removeEventListener("pointercancel", onUp);
      try {
        handle.releasePointerCapture(ev.pointerId);
      } catch {
        /* already released */
      }
    };
    handle.addEventListener("pointermove", onMove);
    handle.addEventListener("pointerup", onUp);
    handle.addEventListener("pointercancel", onUp);
  }

  useEffect(() => {
    api.casesDir().then(setCasesDir).catch((err: unknown) => setError(String(err)));
    api.launchCase().then((dir) => {
      if (dir) setCaseDir(dir);
    }).catch(() => {});
    api.volatilityPath().then(setVolatility).catch(() => {});
    api.volatility2Path().then(setVolatility2).catch(() => {});
    api.appVersion().then(setAppVersion).catch(() => {});
    api.getAiConfig().then(setAiConfig).catch(() => {});
  }, []);

  useEffect(() => {
    setProfileDraft(snap?.vol2Profile ?? "");
  }, [caseDir, snap?.vol2Profile]);

  useEffect(() => {
    if (view !== "trace" && traceFocus) setTraceFocus(false);
  }, [view, traceFocus]);

  useEffect(() => {
    if (!traceFocus) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setTraceFocus(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [traceFocus]);

  const running = snap?.jobs.some((job) => job.status === "running") ?? false;
  const latest = snap?.jobs.at(-1) ?? null;

  useEffect(() => {
    if (!caseDir) {
      setGraph(null);
      setBrief(null);
      setThreads([]);
      setNarrative(null);
      setEvidenceRecord(null);
      return;
    }
    api.getTraceGraph(caseDir).then(setGraph).catch((err: unknown) => {
      setGraph(null);
      setError(String(err));
    });
    api.getCaseBrief(caseDir).then(setBrief).catch(() => setBrief(null));
    api.listEvidenceThreads(caseDir).then(setThreads).catch(() => setThreads([]));
    api.getLatestNarrative(caseDir).then(setNarrative).catch(() => setNarrative(null));
  }, [caseDir, latest?.id, latest?.status]);

  async function navigateToEvidence(id: string) {
    if (!caseDir) return;
    setTraceNodeId(id);
    setView("trace");
    try {
      const record = await api.resolveEvidence(caseDir, id);
      setEvidenceRecord(record);
      if (record.resolutionStatus === "unresolved_legacy") {
        setNotice(`Legacy evidence id could not be fully resolved: ${id}`);
      } else {
        const label = record.node?.label ?? id;
        setNotice(`Opened source evidence for ${label}`);
      }
      const node = graph?.nodes.find((n) => n.id === id || n.legacyId === id || n.id === record.node?.id);
      if (node?.pid != null) {
        const proc = snap?.processes.find((p) => p.pid === node.pid);
        if (proc) setSelected(processKey(proc));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  useEffect(() => {
    if (!caseDir) return;
    let stop = false;
    const tick = () => {
      api.snapshot(caseDir).then((next) => {
        if (!stop) setSnap(next);
      }).catch((err: unknown) => {
        if (!stop) setError(String(err));
      });
    };
    tick();
    const id = window.setInterval(tick, running ? 1000 : 5000);
    return () => {
      stop = true;
      window.clearInterval(id);
    };
  }, [caseDir, running]);

  const needsVolatility = snap?.image?.transport !== "ssh" && !volatility;
  const selectedPid = useMemo(() => {
    const row = snap?.processes.find((item) => processKey(item) === selected) ?? snap?.processes[0];
    return row?.pid ?? null;
  }, [snap?.processes, selected]);

  useEffect(() => {
    if (!caseDir || selectedPid == null) {
      setDlls([]);
      setVads([]);
      return;
    }
    let stop = false;
    api.processDlls(caseDir, selectedPid).then((rows) => {
      if (!stop) setDlls(rows);
    }).catch(() => {});
    api.processVads(caseDir, selectedPid).then((rows) => {
      if (!stop) setVads(rows);
    }).catch(() => {});
    return () => {
      stop = true;
    };
  }, [caseDir, selectedPid, latest?.id, latest?.status]);

  async function guard(work: () => Promise<unknown>) {
    setError("");
    setNotice("");
    try {
      await work();
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setError(message);
      setStatusBanner({ kind: "error", message });
    }
  }

  useEffect(() => {
    if (error) {
      setStatusBanner({ kind: "error", message: error });
    }
  }, [error]);

  useEffect(() => {
    if (notice && !exportBusy) {
      setStatusBanner((prev) =>
        prev?.kind === "busy" ? prev : { kind: "ok", message: notice, path: prev?.path }
      );
    }
  }, [notice, exportBusy]);

  if (!caseDir) {
    return (
      <Welcome
        name={name}
        casesDir={casesDir}
        error={error}
        onName={setName}
        onCreate={() =>
          guard(async () => {
            const dir = await api.createCase(casesDir, name);
            setCaseDir(dir);
          })
        }
        onOpen={() =>
          guard(async () => {
            const picked = await open({ directory: true, multiple: false });
            if (typeof picked === "string") setCaseDir(picked);
          })
        }
      />
    );
  }

  return (
    <div className="app" data-view={view} data-trace-focus={traceFocus ? "true" : "false"}>
      <div className="chrome-top">
      <header className="topbar">
        <div className="mark">
          <div className="aperture" />
          <div className="word">Vol<span>Trace</span></div>
        </div>
        <div className="case-name">
          {caseLabel(caseDir)}
          <span className="faint"> · Memory Trace {appVersion}</span>
        </div>
        <div className="top-actions">
          <button className="ghost" onClick={() => { setCaseDir(null); setSnap(null); }}>
            Cases
          </button>
          <button
            className="ghost"
            disabled={!snap?.processes.length || exportBusy}
            onClick={() =>
              guard(async () => {
                setExportBusy(true);
                setStatusBanner({ kind: "busy", message: "Exporting case…" });
                try {
                  const result = await api.exportCase(caseDir);
                  const verify = await api.verifyExport(caseDir).catch(() => null);
                  const warn = result.warnings.length
                    ? ` · ${result.warnings.length} warning(s)`
                    : "";
                  const verifyText = verify
                    ? verify.ok
                      ? " · verified"
                      : " · verify failed"
                    : "";
                  const message =
                    `Exported to ${result.dest} · manifest ${result.manifestSha256.slice(0, 12)}…${warn}${verifyText}`;
                  setNotice(message);
                  setStatusBanner({
                    kind: result.warnings.length || (verify && !verify.ok) ? "warn" : "ok",
                    message,
                    path: result.dest,
                  });
                } finally {
                  setExportBusy(false);
                }
              })
            }
          >
            {exportBusy ? "Exporting…" : "Export case"}
          </button>
          <button
            className="ghost"
            disabled={!snap?.processes.length}
            onClick={() =>
              guard(async () => {
                const next = await api.buildTraceGraph(caseDir);
                setGraph(next);
                const nextBrief = await api.getCaseBrief(caseDir);
                setBrief(nextBrief);
                setView("trace");
                setNotice("Memory Trace graph built.");
              })
            }
          >
            Build Trace
          </button>
          <button
            className="brass"
            disabled={!snap?.image || running || needsVolatility}
            onClick={() => guard(() => api.analyze(caseDir, "processes"))}
          >
            Read processes
          </button>
        </div>
      </header>
      {statusBanner && (
        <div className="status-banner" data-kind={statusBanner.kind} role="status">
          <div className="status-banner-msg mono">{statusBanner.message}</div>
          <div className="status-banner-actions">
            {statusBanner.path ? (
              <button
                type="button"
                className="ghost"
                onClick={() =>
                  guard(async () => {
                    await api.revealPath(statusBanner.path!);
                  })
                }
              >
                Reveal folder
              </button>
            ) : null}
            <button type="button" className="ghost" onClick={() => setStatusBanner(null)}>
              Dismiss
            </button>
          </div>
        </div>
      )}
      </div>
      <div
        className="workspace"
        ref={workspaceRef}
        data-splitting={colSplitting ?? undefined}
        style={{
          gridTemplateColumns:
            traceFocus && view === "trace"
              ? `minmax(0, 1fr) 8px ${Math.round(detailPx)}px`
              : `${Math.round(railPx)}px 8px minmax(0, 1fr) 8px ${Math.round(detailPx)}px`,
        }}
      >
        <aside className="rail">
          <ImageCard
            snap={snap}
            running={running}
            onLocal={() =>
              guard(async () => {
                const picked = await open({ directory: false, multiple: false });
                if (typeof picked === "string") await api.ingestLocal(caseDir, picked);
              })
            }
          />
          <VolatilityCard
            path={volatility}
            onChoose={() =>
              guard(async () => {
                const picked = await open({ directory: false, multiple: false });
                if (typeof picked !== "string") return;
                await api.setVolatilityPath(picked);
                setVolatility(picked);
              })
            }
          />
          <Volatility2Card
            path={volatility2}
            profile={profileDraft}
            suggestion={suggestLog(snap)}
            onChoose={() =>
              guard(async () => {
                const picked = await open({ directory: false, multiple: false });
                if (typeof picked !== "string") return;
                await api.setVolatility2Path(picked);
                setVolatility2(picked);
              })
            }
            onProfile={(value) => {
              setProfileDraft(value);
              if (!caseDir || !value.trim()) return;
              guard(() => api.setVol2Profile(caseDir, value.trim()));
            }}
            onSuggest={() => guard(() => api.analyze(caseDir, "suggest"))}
            suggestDisabled={running || !snap?.image || (snap.image.transport !== "ssh" && !volatility2)}
          />
          {snap?.processes.length ? (
            <PluginCard
              checked={checked}
              blocked={vol2Blocked(snap, volatility2)}
              running={running || needsVolatility}
              onToggle={(id, on) => setChecked((current) => ({ ...current, [id]: on }))}
              onExtended={() => setChecked((current) => ({ ...current, network: true, injections: true, ldrmodules: true }))}
              onFill={() => setChecked((current) => ({ ...current, modules: true, dlls: true }))}
              onRun={() => {
                const blocked = vol2Blocked(snap, volatility2);
                const kinds = PLUGIN_CHOICES.filter((plugin) => checked[plugin.id] && !(plugin.vol2 && blocked)).map((plugin) => plugin.id);
                if (!kinds.length) {
                  setError("Select at least one plugin.");
                  return;
                }
                guard(() => api.analyzeMany(caseDir, kinds));
              }}
            />
          ) : null}
          <AiCard
            config={aiConfig}
            useCloud={useCloud}
            includeConsole={includeConsole}
            confirmRedaction={confirmRedaction}
            manifest={redactionManifest}
            busy={aiBusy}
            disabled={!graph || !caseDir}
            onConfig={(next) => setAiConfig(next)}
            onSave={() =>
              guard(async () => {
                if (!aiConfig) return;
                await api.setAiConfig(aiConfig);
                setNotice("AI settings saved.");
              })
            }
            onTest={() =>
              guard(async () => {
                const msg = await api.testAi(aiConfig ?? undefined);
                setNotice(`AI connection: ${msg}`);
              })
            }
            onToggleCloud={(value) => {
              setUseCloud(value);
              setConfirmRedaction(false);
              setAiConfig((prev) => {
                if (!prev) return prev;
                const localDefault =
                  !prev.model.trim() ||
                  prev.model.trim().toLowerCase() === "llama3.2" ||
                  prev.model.trim().toLowerCase() === "llama3.2:latest";
                const next: AiProviderConfig = value
                  ? {
                      ...prev,
                      mode: "cloud",
                      endpoint: "https://ollama.com/v1",
                      model: localDefault ? "gpt-oss:120b" : prev.model,
                    }
                  : {
                      ...prev,
                      mode: "local",
                      endpoint: "http://127.0.0.1:11434/v1",
                    };
                void api.setAiConfig(next).catch(() => {});
                return next;
              });
            }}
            onToggleConsole={setIncludeConsole}
            onToggleConfirm={setConfirmRedaction}
            onPreview={() =>
              guard(async () => {
                if (!caseDir) return;
                const [, manifest] = await api.previewAiRedaction(caseDir, includeConsole);
                setRedactionManifest(manifest);
                setNotice(`Redaction preview: ${manifest.payloadBytes} bytes, hash ${manifest.promptHash.slice(0, 12)}…`);
              })
            }
            onGenerate={() =>
              guard(async () => {
                if (!caseDir || !aiConfig) return;
                setAiBusy(true);
                try {
                  const result = await api.generateAiNarrative(caseDir, {
                    useCloud,
                    includeConsoleExcerpts: includeConsole,
                    confirmRedaction: useCloud ? confirmRedaction : true,
                    endpoint: aiConfig.endpoint,
                    model: aiConfig.model,
                    apiKey: aiConfig.apiKey,
                  });
                  setReportMd(result.reportMarkdown);
                  setNarrative(result.narrative);
                  setRedactionManifest(result.manifest);
                  setView("trace");
                  setNotice(
                    `Report written (${result.narrative.outcome ?? "unknown"}): ${result.reportPath}`
                  );
                } finally {
                  setAiBusy(false);
                }
              })
            }
          />
          {error && <p className="error">{error}</p>}
          {notice && <p className="mono faint">{notice}</p>}
          <CommandDrawer job={latest} />
        </aside>
        <button
          type="button"
          className="col-split col-split-rail"
          aria-label="Resize left panel"
          title="Drag to resize left panel"
          onPointerDown={(event) => onColSplitPointerDown("rail", event)}
        />
        <main className="stage">
          <div className="stage-bar">
            <div className="tabs">
              <Tab on={view === "trace"} label="Trace" count={graph?.nodes.length ?? 0} click={() => setView("trace")} />
              <Tab on={view === "processes"} label="Processes" count={snap?.processes.length ?? 0} click={() => setView("processes")} />
              <Tab on={view === "network"} label="Network" count={snap?.connections.length ?? 0} click={() => setView("network")} />
              <Tab on={view === "injections"} label="Injections" count={snap?.findings.length ?? 0} click={() => setView("injections")} />
              <Tab on={view === "loader"} label="Loader" count={interestingLdrCount(snap)} click={() => setView("loader")} />
              <Tab on={view === "modules"} label="Modules" count={snap?.modules.length ?? 0} click={() => setView("modules")} />
              <Tab on={view === "timeline"} label="Timeline" count={snap?.timeline.length ?? 0} click={() => setView("timeline")} />
              <Tab on={view === "persistence"} label="Persistence" count={snap?.persistence.length ?? 0} click={() => setView("persistence")} />
              <Tab on={view === "clipboard"} label="Clipboard" count={snap?.clipboard.length ?? 0} click={() => setView("clipboard")} />
              <Tab on={view === "consoles"} label="Consoles" count={consoleSessionCount(snap?.consoleText ?? [])} click={() => setView("consoles")} />
              <Tab on={view === "accounts"} label="Accounts" count={snap?.accounts.length ?? 0} click={() => setView("accounts")} />
              <Tab on={view === "files"} label="Files" count={snap?.files.length ?? 0} click={() => setView("files")} />
              <Tab on={view === "windows"} label="Windows" count={snap?.windows.length ?? 0} click={() => setView("windows")} />
              <Tab on={view === "shellbags"} label="Shellbags" count={shellbagCount(snap)} click={() => setView("shellbags")} />
            </div>
            {view === "processes" && (
              <div className="seg">
                <button data-on={!tree} onClick={() => setTree(false)}>Table</button>
                <button data-on={tree} onClick={() => setTree(true)}>Tree</button>
              </div>
            )}
            {view === "loader" && (
              <div className="seg">
                <button data-on={!loaderAll} onClick={() => setLoaderAll(false)}>Interesting</button>
                <button data-on={loaderAll} onClick={() => setLoaderAll(true)}>Show all</button>
              </div>
            )}
            {view === "trace" && (
              <div className="seg">
                <button data-on={traceFocus} onClick={() => setTraceFocus((on) => !on)}>
                  {traceFocus ? "Exit focus" : "Focus graph"}
                </button>
                <button
                  data-on={showNodeList}
                  disabled={traceFocus}
                  onClick={() => setShowNodeList((on) => !on)}
                >
                  Node list
                </button>
                <button
                  data-on={traceLayoutMode === "tree"}
                  onClick={() => setTraceLayoutMode("tree")}
                >
                  Tree
                </button>
                <button
                  data-on={traceLayoutMode === "focus"}
                  onClick={() => setTraceLayoutMode("focus")}
                >
                  Neighborhood
                </button>
                <select
                  className="search"
                  style={{ width: 120 }}
                  value={traceKindFilter}
                  onChange={(e) => {
                    setTraceKindFilter(e.target.value);
                    setNodeListPage(0);
                  }}
                >
                  <option value="all">All kinds</option>
                  <option value="process">Process</option>
                  <option value="injection">Injection</option>
                  <option value="loader">Loader</option>
                  <option value="connection">Network</option>
                  <option value="persistence">Persistence</option>
                  <option value="console">Console</option>
                  <option value="file">File</option>
                </select>
                <select
                  className="search"
                  style={{ width: 100 }}
                  value={String(traceMinScore)}
                  onChange={(e) => {
                    setTraceMinScore(Number(e.target.value));
                    setNodeListPage(0);
                  }}
                >
                  <option value="0">Score ≥ 0</option>
                  <option value="10">Score ≥ 10</option>
                  <option value="15">Score ≥ 15</option>
                  <option value="20">Score ≥ 20</option>
                </select>
              </div>
            )}
            <input
              className="search"
              placeholder="Filter"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </div>
          <Stage
            view={view}
            tree={tree}
            query={query}
            snap={snap}
            selected={selected}
            onSelect={setSelected}
            needsVolatility={needsVolatility}
            loaderAll={loaderAll}
            graph={graph}
            brief={brief}
            traceNodeId={traceNodeId}
            showNodeList={showNodeList && !traceFocus}
            onTraceNode={(id) => {
              void navigateToEvidence(id);
            }}
            traceKindFilter={traceKindFilter}
            traceMinScore={traceMinScore}
            traceLayoutMode={traceLayoutMode}
            nodeListPage={nodeListPage}
            onNodeListPage={setNodeListPage}
            onStartThread={(seedId) =>
              guard(async () => {
                if (!caseDir) return;
                let currentGraph = graph;
                if (!currentGraph) {
                  currentGraph = await api.buildTraceGraph(caseDir);
                  setGraph(currentGraph);
                }
                const seedLabel = currentGraph.nodes.find((n) => n.id === seedId)?.label;
                const thread = await api.startEvidenceThread(
                  caseDir,
                  seedId,
                  seedLabel ? `Thread from ${seedLabel}` : undefined
                );
                const list = await api.listEvidenceThreads(caseDir);
                setThreads(list);
                setActiveThreadId(thread.id);
                setNotice(`Started thread: ${thread.title}`);
              })
            }
            onBuildGraph={() =>
              guard(async () => {
                if (!caseDir) return;
                const next = await api.buildTraceGraph(caseDir);
                setGraph(next);
                setBrief(await api.getCaseBrief(caseDir));
              })
            }
          />
        </main>
        <button
          type="button"
          className="col-split col-split-detail"
          aria-label="Resize detail panel"
          title="Drag to resize detail panel"
          onPointerDown={(event) => onColSplitPointerDown("detail", event)}
        />
        <aside className="detail">
          {view === "trace" ? (
            <>
            <TraceDetail
              graph={graph}
              brief={brief}
              nodeId={traceNodeId}
              threads={threads}
              activeThreadId={activeThreadId}
              reportMd={reportMd}
              narrative={narrative}
              evidenceRecord={evidenceRecord}
              onCloseEvidence={() => setEvidenceRecord(null)}
              onOpenEvidenceTab={(tab) => setView(tab as View)}
              onStartThread={(seedId) =>
                guard(async () => {
                  if (!caseDir) return;
                  const seedLabel = graph?.nodes.find((n) => n.id === seedId)?.label;
                  const thread = await api.startEvidenceThread(
                    caseDir,
                    seedId,
                    seedLabel ? `Thread from ${seedLabel}` : undefined
                  );
                  setThreads(await api.listEvidenceThreads(caseDir));
                  setActiveThreadId(thread.id);
                  setNotice(`Started thread: ${thread.title}`);
                })
              }
              onSelectThread={setActiveThreadId}
              onJump={(id) => void navigateToEvidence(id)}
              onDeleteThread={(id) =>
                guard(async () => {
                  if (!caseDir) return;
                  await api.deleteEvidenceThread(caseDir, id);
                  setThreads(await api.listEvidenceThreads(caseDir));
                  if (activeThreadId === id) setActiveThreadId(null);
                })
              }
              onSaveThread={(thread, disposition, rationale) =>
                guard(async () => {
                  if (!caseDir) return;
                  const steps = parseThreadSteps(thread.stepsJson);
                  await api.saveEvidenceThreadRevision(
                    caseDir,
                    {
                      title: thread.title,
                      seedId: thread.seedId,
                      steps,
                      notes: thread.notes,
                    },
                    thread.id,
                    disposition,
                    rationale
                  );
                  setThreads(await api.listEvidenceThreads(caseDir));
                  setNotice("Thread revision saved.");
                })
              }
            />
            </>
          ) : (
            <Detail
              snap={snap}
              view={view}
              selected={selected}
              dlls={dlls}
              vads={vads}
              vadFilter={vadFilter}
              onVadFilter={setVadFilter}
              caseDir={caseDir}
              running={running || needsVolatility}
              onLoadVads={(pid) => guard(() => api.analyzePid(caseDir, "vadinfo", pid))}
            />
          )}
        </aside>
      </div>
      <footer className="jobstrip">
        <JobLight job={latest} />
        <div className="job-copy">
          <strong>{jobTitle(latest)}</strong>
          <div className="job-log">{jobLine(latest)}</div>
        </div>
      </footer>
    </div>
  );
}

function Welcome({
  name,
  casesDir,
  error,
  onName,
  onCreate,
  onOpen,
}: {
  name: string;
  casesDir: string;
  error: string;
  onName: (value: string) => void;
  onCreate: () => void;
  onOpen: () => void;
}) {
  return (
    <div className="welcome">
      <div className="welcome-card">
        <p className="kicker">Memory Trace</p>
        <h1>Vol<span>Trace</span></h1>
        <p className="muted">
          Open a Windows raw dump. VolTrace DFIR maps the file, keeps a case, asks Volatility 3
          for triage artifacts, then builds a Memory Trace graph and optional AI report.
        </p>
        <div className="row">
          <input
            className="field"
            value={name}
            placeholder="Case name"
            onChange={(event) => onName(event.target.value)}
          />
          <button className="brass" onClick={onCreate} disabled={!casesDir || !name.trim()}>
            New case
          </button>
          <button className="ghost" onClick={onOpen}>Open</button>
        </div>
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}

function Volatility2Card({
  path,
  profile,
  suggestion,
  onChoose,
  onProfile,
  onSuggest,
  suggestDisabled,
}: {
  path: string | null;
  profile: string;
  suggestion: string;
  onChoose: () => void;
  onProfile: (value: string) => void;
  onSuggest: () => void;
  suggestDisabled: boolean;
}) {
  const listed = VOL2_PROFILES.includes(profile);
  return (
    <div className="card">
      <p className="kicker">Volatility 2</p>
      <p className="muted">
        Optional. Clipboard text and account hashes need Volatility 2.6 and a profile that matches this image.
      </p>
      <p className="mono hash">{path ?? "Not set"}</p>
      <button className="ghost" onClick={onChoose}>
        {path ? "Change Volatility 2" : "Choose Volatility 2"}
      </button>
      <label className="profile-field">
        Profile
        <select value={listed ? profile : ""} onChange={(event) => { if (event.target.value) onProfile(event.target.value); }}>
          <option value="">Choose a profile</option>
          {VOL2_PROFILES.map((name) => (
            <option key={name} value={name}>{name}</option>
          ))}
        </select>
      </label>
      <input
        className="field"
        placeholder="Other profile name"
        value={listed ? "" : profile}
        onChange={(event) => onProfile(event.target.value)}
      />
      <button className="ghost" disabled={suggestDisabled} onClick={onSuggest}>Suggest profile</button>
      {!path ? <p className="faint">Choose Volatility 2 before suggesting a profile.</p> : null}
      {suggestion ? <p className="mono faint suggestion">{suggestion}</p> : null}
      {suggestedNames(suggestion).map((name) => (
        <button key={name} className="ghost" onClick={() => onProfile(name)}>
          Use {name}
        </button>
      ))}
    </div>
  );
}

function PluginCard({
  checked,
  blocked,
  running,
  onToggle,
  onExtended,
  onFill,
  onRun,
}: {
  checked: Record<string, boolean>;
  blocked: string | null;
  running: boolean;
  onToggle: (id: string, on: boolean) => void;
  onExtended: () => void;
  onFill: () => void;
  onRun: () => void;
}) {
  return (
    <div className="card">
      <p className="kicker">After the process list</p>
      <p className="muted">Check the plugins to run. One failure does not skip the rest.</p>
      <div className="plugin-list">
        {PLUGIN_CHOICES.map((plugin) => {
          const disabled = running || (plugin.vol2 && blocked != null);
          return (
            <label key={plugin.id} className={disabled ? "check dim" : "check"}>
              <input
                type="checkbox"
                checked={Boolean(checked[plugin.id]) && !disabled}
                disabled={disabled}
                onChange={(event) => onToggle(plugin.id, event.target.checked)}
              />
              {plugin.label}
            </label>
          );
        })}
      </div>
      {blocked ? <p className="faint">{blocked}</p> : null}
      <div className="row">
        <button className="ghost" disabled={running} onClick={onExtended}>Select extended</button>
        <button className="ghost" disabled={running} onClick={onFill}>Select fill-in</button>
      </div>
      <button className="brass" disabled={running} onClick={onRun}>Run selected</button>
    </div>
  );
}

function VolatilityCard({ path, onChoose }: { path: string | null; onChoose: () => void }) {
  return (
    <div className="card">
      <p className="kicker">Volatility 3</p>
      <p className="muted">
        Local images use the Volatility 3 executable you choose, usually vol.exe. The choice is saved for this machine.
      </p>
      <p className="mono hash">{path ?? "Not set"}</p>
      <button className="ghost" onClick={onChoose}>
        {path ? "Change Volatility 3" : "Choose Volatility 3"}
      </button>
    </div>
  );
}

function AiCard({
  config,
  useCloud,
  includeConsole,
  confirmRedaction,
  manifest,
  busy,
  disabled,
  onConfig,
  onSave,
  onTest,
  onToggleCloud,
  onToggleConsole,
  onToggleConfirm,
  onPreview,
  onGenerate,
}: {
  config: AiProviderConfig | null;
  useCloud: boolean;
  includeConsole: boolean;
  confirmRedaction: boolean;
  manifest: RedactionManifest | null;
  busy: boolean;
  disabled: boolean;
  onConfig: (config: AiProviderConfig) => void;
  onSave: () => void;
  onTest: () => void;
  onToggleCloud: (value: boolean) => void;
  onToggleConsole: (value: boolean) => void;
  onToggleConfirm: (value: boolean) => void;
  onPreview: () => void;
  onGenerate: () => void;
}) {
  if (!config) return null;
  const hasCloudKey = Boolean(config.apiKey?.trim());
  const cloudBlocked = useCloud && (!hasCloudKey || !confirmRedaction);
  return (
    <div className="card">
      <p className="kicker">Memory Trace AI</p>
      <h3>Report narrator</h3>
      <p className="muted">
        Local by default. Cloud uses Ollama Cloud (`https://ollama.com/v1`) with your API key
        (default model `gpt-oss:120b`) — preview redaction, confirm, then generate.
      </p>
      <label className="profile-field">
        Endpoint
        <input
          value={config.endpoint}
          onChange={(event) => onConfig({ ...config, endpoint: event.target.value })}
        />
      </label>
      <label className="profile-field">
        Model
        <input
          value={config.model}
          onChange={(event) => onConfig({ ...config, model: event.target.value })}
        />
      </label>
      <label className="profile-field">
        API key (cloud)
        <input
          type="password"
          value={config.apiKey ?? ""}
          onChange={(event) => onConfig({ ...config, apiKey: event.target.value || null })}
        />
      </label>
      <label className="check">
        <input type="checkbox" checked={useCloud} onChange={(event) => onToggleCloud(event.target.checked)} />
        Use cloud for this report
      </label>
      <label className="check">
        <input type="checkbox" checked={includeConsole} onChange={(event) => onToggleConsole(event.target.checked)} />
        Include console excerpts
      </label>
      {useCloud && (
        <label className="check">
          <input
            type="checkbox"
            checked={confirmRedaction}
            onChange={(event) => onToggleConfirm(event.target.checked)}
          />
          I reviewed the redaction manifest
        </label>
      )}
      {useCloud && !hasCloudKey && (
        <p className="error" style={{ marginTop: 8 }}>Add an Ollama API key to generate with cloud.</p>
      )}
      {useCloud && hasCloudKey && !confirmRedaction && (
        <p className="mono faint" style={{ marginTop: 8 }}>
          Preview redaction → confirm → Generate report
        </p>
      )}
      <div className="stack" style={{ marginTop: 10 }}>
        <button className="ghost" onClick={onSave}>Save AI settings</button>
        <button className="ghost" onClick={onTest}>Test connection</button>
        <button className="ghost" disabled={disabled || busy} onClick={onPreview}>Preview redaction</button>
        <button className="brass" disabled={disabled || busy || cloudBlocked} onClick={onGenerate}>
          {busy ? "Generating…" : "Generate report"}
        </button>
      </div>
      {manifest && (
        <p className="mono faint" style={{ marginTop: 8 }}>
          Manifest {manifest.payloadBytes} B · stripped {manifest.strippedFields.length} · {manifest.promptHash.slice(0, 16)}…
        </p>
      )}
    </div>
  );
}

type TraceViewBox = { x: number; y: number; w: number; h: number };

function TraceCanvas({
  graph,
  brief,
  query,
  selectedId,
  showNodeList,
  onSelect,
  onStartThread,
  onBuild,
  kindFilter = "all",
  minScore = 0,
  layoutMode = "tree",
  nodeListPage = 0,
  onNodeListPage,
}: {
  graph: TraceGraph | null;
  brief: CaseBrief | null;
  query: string;
  selectedId: string | null;
  showNodeList: boolean;
  onSelect: (id: string) => void;
  onStartThread: (seedId: string) => void;
  onBuild: () => void;
  kindFilter?: string;
  minScore?: number;
  layoutMode?: "tree" | "focus";
  nodeListPage?: number;
  onNodeListPage?: (page: number) => void;
}) {
  if (!graph) {
    return (
      <div className="empty">
        <div>
          <h2>Memory Trace</h2>
          <p className="muted">Build a scored graph from the case artifacts, then walk Evidence Threads.</p>
          <button className="brass" style={{ marginTop: 12 }} onClick={onBuild}>Build Trace graph</button>
        </div>
      </div>
    );
  }

  return (
    <TraceCanvasReady
      graph={graph}
      brief={brief}
      query={query}
      selectedId={selectedId}
      showNodeList={showNodeList}
      onSelect={onSelect}
      onStartThread={onStartThread}
      kindFilter={kindFilter}
      minScore={minScore}
      layoutMode={layoutMode}
      nodeListPage={nodeListPage}
      onNodeListPage={onNodeListPage}
    />
  );
}

const NODE_PAGE_SIZE = 80;
const FOCUS_NODE_CAP = 200;

function TraceCanvasReady({
  graph,
  brief,
  query,
  selectedId,
  showNodeList,
  onSelect,
  onStartThread,
  kindFilter = "all",
  minScore = 0,
  layoutMode = "tree",
  nodeListPage = 0,
  onNodeListPage,
}: {
  graph: TraceGraph;
  brief: CaseBrief | null;
  query: string;
  selectedId: string | null;
  showNodeList: boolean;
  onSelect: (id: string) => void;
  onStartThread: (seedId: string) => void;
  kindFilter?: string;
  minScore?: number;
  layoutMode?: "tree" | "focus";
  nodeListPage?: number;
  onNodeListPage?: (page: number) => void;
}) {
  const nodes = useMemo(() => {
    let list = graph.nodes.filter((node) =>
      matchQuery(query, node.label, node.kind, node.id, node.detail, ...(node.badges ?? []))
    );
    if (kindFilter !== "all") list = list.filter((n) => n.kind === kindFilter);
    if (minScore > 0) list = list.filter((n) => n.score >= minScore);
    return list;
  }, [graph.nodes, query, kindFilter, minScore]);

  const adjacency = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const edge of graph.edges) {
      const a = map.get(edge.from) ?? [];
      a.push(edge.to);
      map.set(edge.from, a);
      const b = map.get(edge.to) ?? [];
      b.push(edge.from);
      map.set(edge.to, b);
    }
    return map;
  }, [graph.edges]);

  const layout = useMemo(() => {
    if (layoutMode === "focus" && selectedId) {
      const keep = new Set<string>([selectedId]);
      for (const n of adjacency.get(selectedId) ?? []) keep.add(n);
      let focusNodes = nodes.filter((n) => keep.has(n.id));
      if (focusNodes.length > FOCUS_NODE_CAP) {
        focusNodes = focusNodes.sort((a, b) => b.score - a.score).slice(0, FOCUS_NODE_CAP);
      }
      return layoutFocusNeighborhood(focusNodes, graph, selectedId);
    }
    const processNodes = nodes.filter((node) => node.kind === "process");
    return layoutProcessTree(processNodes, graph);
  }, [nodes, graph, layoutMode, selectedId, adjacency]);

  const wrapRef = useRef<HTMLDivElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const [containerAspect, setContainerAspect] = useState(1.4);
  const [listPx, setListPx] = useState(() => {
    try {
      const raw = localStorage.getItem("voltrace.traceListPx");
      const n = raw ? Number(raw) : 220;
      return Number.isFinite(n) ? Math.min(800, Math.max(120, n)) : 220;
    } catch {
      return 220;
    }
  });
  const [splitting, setSplitting] = useState(false);
  const listPxRef = useRef(listPx);
  listPxRef.current = listPx;

  useEffect(() => {
    try {
      localStorage.setItem("voltrace.traceListPx", String(listPx));
    } catch {
      /* ignore */
    }
  }, [listPx]);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const measure = () => {
      const rect = el.getBoundingClientRect();
      const w = Math.max(rect.width, 1);
      const h = Math.max(rect.height, 1);
      setContainerAspect(w / h);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [showNodeList, graph.graphHash, listPx]);

  const fitView = useMemo(
    () => aspectAwareFit(layout.width, layout.height, containerAspect),
    [layout.width, layout.height, containerAspect]
  );
  const [view, setView] = useState<TraceViewBox>(fitView);
  const viewRef = useRef(view);
  viewRef.current = view;
  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    origin: TraceViewBox;
    moved: boolean;
    hitNodeId: string | null;
  } | null>(null);
  const pannedRef = useRef(false);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    setView(fitView);
  }, [fitView, graph.graphHash]);

  const zoomPct = Math.round((fitView.w / Math.max(view.w, 1)) * 100);

  function clampView(next: TraceViewBox): TraceViewBox {
    const minW = fitView.w * 0.12;
    const maxW = fitView.w;
    const aspect = fitView.h / Math.max(fitView.w, 1);
    const w = Math.min(maxW, Math.max(minW, next.w));
    const h = w * aspect;
    const maxX = fitView.x + fitView.w - w * 0.15;
    const maxY = fitView.y + fitView.h - h * 0.15;
    const minX = fitView.x - w * 0.15;
    const minY = fitView.y - h * 0.15;
    return {
      x: Math.min(maxX, Math.max(minX, next.x)),
      y: Math.min(maxY, Math.max(minY, next.y)),
      w,
      h,
    };
  }

  function zoomAt(factor: number, clientX?: number, clientY?: number) {
    const svg = svgRef.current;
    const current = viewRef.current;
    const rect = svg?.getBoundingClientRect();
    const cx = clientX != null && rect ? clientX - rect.left : (rect?.width ?? 0) / 2;
    const cy = clientY != null && rect ? clientY - rect.top : (rect?.height ?? 0) / 2;
    const width = Math.max(rect?.width ?? 1, 1);
    const height = Math.max(rect?.height ?? 1, 1);
    const svgX = current.x + (cx / width) * current.w;
    const svgY = current.y + (cy / height) * current.h;
    const nextW = current.w / factor;
    const nextH = current.h / factor;
    setView(
      clampView({
        x: svgX - (cx / width) * nextW,
        y: svgY - (cy / height) * nextH,
        w: nextW,
        h: nextH,
      })
    );
  }

  const zoomAtRef = useRef(zoomAt);
  zoomAtRef.current = zoomAt;

  // Non-passive wheel so preventDefault actually blocks page scroll over the graph.
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const handler = (event: globalThis.WheelEvent) => {
      event.preventDefault();
      const factor = event.deltaY < 0 ? 1.12 : 1 / 1.12;
      zoomAtRef.current(factor, event.clientX, event.clientY);
    };
    svg.addEventListener("wheel", handler, { passive: false });
    return () => svg.removeEventListener("wheel", handler);
  }, [graph.graphHash]);

  function onPointerDown(event: PointerEvent<SVGSVGElement>) {
    if (event.button !== 0) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    pannedRef.current = false;
    const hit = (event.target as Element | null)?.closest?.("[data-node-id]");
    const hitNodeId = hit?.getAttribute("data-node-id") ?? null;
    dragRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      origin: viewRef.current,
      moved: false,
      hitNodeId,
    };
    setDragging(true);
  }

  function onPointerMove(event: PointerEvent<SVGSVGElement>) {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const svg = svgRef.current;
    if (!svg) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      drag.moved = true;
      pannedRef.current = true;
    }
    if (!drag.moved) return;
    const rect = svg.getBoundingClientRect();
    const scaleX = drag.origin.w / Math.max(rect.width, 1);
    const scaleY = drag.origin.h / Math.max(rect.height, 1);
    setView(
      clampView({
        x: drag.origin.x - dx * scaleX,
        y: drag.origin.y - dy * scaleY,
        w: drag.origin.w,
        h: drag.origin.h,
      })
    );
  }

  function endDrag(event: PointerEvent<SVGSVGElement>) {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const { moved, hitNodeId } = drag;
    dragRef.current = null;
    setDragging(false);
    try {
      event.currentTarget.releasePointerCapture(event.pointerId);
    } catch {
      /* already released */
    }
    // Pointer capture on the SVG swallows click delivery to node <g> elements.
    // Select on pointerup when the gesture was a tap (not a pan).
    if (!moved && hitNodeId) {
      pannedRef.current = false;
      onSelect(hitNodeId);
    }
  }

  function onNodeClick(nodeId: string, event: MouseEvent) {
    if (pannedRef.current) {
      event.preventDefault();
      event.stopPropagation();
      pannedRef.current = false;
      return;
    }
    onSelect(nodeId);
  }

  function onSplitPointerDown(event: PointerEvent<HTMLButtonElement>) {
    if (event.button !== 0) return;
    const panel = panelRef.current;
    const handle = event.currentTarget;
    if (!panel) return;
    event.preventDefault();
    event.stopPropagation();
    handle.setPointerCapture(event.pointerId);
    setSplitting(true);
    const pointerId = event.pointerId;
    const onMove = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const rect = panel.getBoundingClientRect();
      const handleH = 8;
      const maxList = Math.max(120, rect.height - 160 - handleH);
      // List height = distance from pointer to panel bottom (minus half the handle).
      const next = Math.min(maxList, Math.max(120, rect.bottom - ev.clientY - handleH / 2));
      listPxRef.current = next;
      setListPx(next);
    };
    const onUp = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      setSplitting(false);
      handle.removeEventListener("pointermove", onMove);
      handle.removeEventListener("pointerup", onUp);
      handle.removeEventListener("pointercancel", onUp);
      try {
        handle.releasePointerCapture(ev.pointerId);
      } catch {
        /* already released */
      }
    };
    handle.addEventListener("pointermove", onMove);
    handle.addEventListener("pointerup", onUp);
    handle.addEventListener("pointercancel", onUp);
  }

  return (
    <div className="trace-stage">
      <div className="trace-meta">
        <div>
          <strong>Graph v{graph.traceGraphFormatVersion}</strong>
          <span className="faint"> · {graph.generatedBy} · {graph.nodes.length} nodes · {graph.edges.length} edges</span>
        </div>
        <div className="mono faint">hash {graph.graphHash.slice(0, 16)}…</div>
      </div>
      {brief?.gaps?.length ? (
        <div className="trace-gaps">
          {brief.gaps.slice(0, 4).map((gap) => (
            <span key={gap.id} className="gap-chip">{gap.message}</span>
          ))}
        </div>
      ) : null}
      <div className="trace-body">
        <div
          className="trace-graph-panel"
          ref={panelRef}
          data-list={showNodeList ? "true" : "false"}
          data-splitting={splitting ? "true" : "false"}
          style={
            showNodeList
              ? { gridTemplateRows: `minmax(160px, 1fr) 8px ${Math.round(listPx)}px` }
              : { gridTemplateRows: "minmax(0, 1fr)" }
          }
        >
          <div className="trace-svg-wrap" ref={wrapRef} data-dragging={dragging}>
            <div className="trace-zoom-bar">
              <button type="button" className="ghost" onClick={() => zoomAt(1 / 1.25)} title="Zoom out">−</button>
              <button type="button" className="ghost" onClick={() => zoomAt(1.25)} title="Zoom in">+</button>
              <button type="button" className="ghost" onClick={() => setView(fitView)} title="Fit graph">Fit</button>
              <span className="mono faint">{zoomPct}%</span>
            </div>
            <svg
              ref={svgRef}
              className="trace-svg"
              viewBox={`${view.x} ${view.y} ${view.w} ${view.h}`}
              role="img"
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={endDrag}
              onPointerCancel={endDrag}
            >
              {layout.edges.map((edge) => (
                <line
                  key={edge.id}
                  x1={edge.x1}
                  y1={edge.y1}
                  x2={edge.x2}
                  y2={edge.y2}
                  className="trace-edge"
                />
              ))}
              {layout.nodes.map((node) => (
                <g
                  key={node.id}
                  className="trace-node"
                  data-node-id={node.id}
                  data-on={selectedId === node.id}
                  data-hot={node.score >= 20}
                  onClick={(event) => onNodeClick(node.id, event)}
                  style={{ cursor: "pointer" }}
                >
                  <rect
                    x={node.x}
                    y={node.y}
                    width={node.w}
                    height={node.h}
                    rx={8}
                    className="trace-node-box"
                    style={{ opacity: 0.35 + Math.min(node.score, 50) / 80 }}
                  />
                  <text x={node.x + 10} y={node.y + 18} className="trace-node-label">
                    {truncateLabel(node.label, 28)}
                  </text>
                  <text x={node.x + 10} y={node.y + 34} className="trace-node-score">
                    score {node.score}
                  </text>
                </g>
              ))}
            </svg>
          </div>
          {showNodeList && (
            <button
              type="button"
              className="trace-split"
              aria-label="Resize graph and node list"
              title="Drag to resize graph / node list"
              onPointerDown={onSplitPointerDown}
            />
          )}
          {showNodeList && (
            <div className="trace-list vscroll">
              {nodes.length > FOCUS_NODE_CAP && layoutMode === "focus" && (
                <p className="muted">Neighborhood capped at {FOCUS_NODE_CAP} nodes.</p>
              )}
              {nodes
                .slice(nodeListPage * NODE_PAGE_SIZE, (nodeListPage + 1) * NODE_PAGE_SIZE)
                .map((node) => (
                <button
                  key={node.id}
                  className="module-row"
                  data-on={selectedId === node.id}
                  onClick={() => onSelect(node.id)}
                  onDoubleClick={() => onStartThread(node.id)}
                >
                  <span className="name">
                    <span className="clip">{node.label}</span>
                    {node.badges.map((badge) => (
                      <span key={badge} className="badge">{badge}</span>
                    ))}
                    {node.sourcePlugin && <span className="badge">SRC</span>}
                    {node.legacyId && <span className="badge">LEGACY</span>}
                  </span>
                  <span>{node.kind}</span>
                  <span>{node.score}</span>
                  <span className="cmd">{node.id}</span>
                </button>
              ))}
              <div className="seg" style={{ marginTop: 8 }}>
                <button
                  type="button"
                  disabled={nodeListPage <= 0}
                  onClick={() => onNodeListPage?.(Math.max(0, nodeListPage - 1))}
                >
                  Prev
                </button>
                <span className="mono faint">
                  {nodeListPage + 1}/{Math.max(1, Math.ceil(nodes.length / NODE_PAGE_SIZE))}
                </span>
                <button
                  type="button"
                  disabled={(nodeListPage + 1) * NODE_PAGE_SIZE >= nodes.length}
                  onClick={() => onNodeListPage?.(nodeListPage + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function TraceDetail({
  graph,
  brief,
  nodeId,
  threads,
  activeThreadId,
  reportMd,
  narrative,
  evidenceRecord,
  onCloseEvidence,
  onOpenEvidenceTab,
  onStartThread,
  onSelectThread,
  onJump,
  onDeleteThread,
  onSaveThread,
}: {
  graph: TraceGraph | null;
  brief: CaseBrief | null;
  nodeId: string | null;
  threads: EvidenceThread[];
  activeThreadId: number | null;
  reportMd: string;
  narrative: AiNarrative | null;
  evidenceRecord: EvidenceRecord | null;
  onCloseEvidence: () => void;
  onOpenEvidenceTab: (tab: string) => void;
  onStartThread: (seedId: string) => void;
  onSelectThread: (id: number) => void;
  onJump: (id: string) => void;
  onDeleteThread: (id: number) => void;
  onSaveThread?: (thread: EvidenceThread, disposition: string | null, rationale: string | null) => void;
}) {
  const node = graph?.nodes.find((item) => item.id === nodeId) ?? graph?.nodes[0] ?? null;
  const neighbors = graph && node
    ? graph.edges.filter((edge) => edge.from === node.id || edge.to === node.id).slice(0, 12)
    : [];
  const activeThread = threads.find((thread) => thread.id === activeThreadId) ?? null;
  const steps = activeThread ? parseThreadSteps(activeThread.stepsJson) : [];
  const threadsAnchorRef = useRef<HTMLDivElement | null>(null);
  const threadListRef = useRef<HTMLDivElement | null>(null);
  const lastScrolledThreadRef = useRef<number | null>(null);
  const [threadTitlePct, setThreadTitlePct] = useState(() =>
    readStoredPx("voltrace.threadTitlePct", 58, 30, 80)
  );
  const [threadStack, setThreadStack] = useState(true);
  const [threadColSplitting, setThreadColSplitting] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem("voltrace.threadTitlePct", String(threadTitlePct));
    } catch {
      /* ignore */
    }
  }, [threadTitlePct]);

  useEffect(() => {
    const el = threadListRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => setThreadStack(el.getBoundingClientRect().width < 340);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [threads.length]);

  useEffect(() => {
    if (activeThreadId == null || activeThreadId === lastScrolledThreadRef.current) return;
    lastScrolledThreadRef.current = activeThreadId;
    threadsAnchorRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [activeThreadId]);

  function onThreadColSplitPointerDown(event: PointerEvent<HTMLButtonElement>) {
    if (event.button !== 0) return;
    const list = threadListRef.current;
    const handle = event.currentTarget;
    if (!list) return;
    event.preventDefault();
    event.stopPropagation();
    handle.setPointerCapture(event.pointerId);
    setThreadColSplitting(true);
    const pointerId = event.pointerId;
    const onMove = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const rect = list.getBoundingClientRect();
      const pct = ((ev.clientX - rect.left) / Math.max(rect.width, 1)) * 100;
      setThreadTitlePct(Math.min(80, Math.max(30, pct)));
    };
    const onUp = (ev: globalThis.PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      setThreadColSplitting(false);
      handle.removeEventListener("pointermove", onMove);
      handle.removeEventListener("pointerup", onUp);
      handle.removeEventListener("pointercancel", onUp);
      try {
        handle.releasePointerCapture(ev.pointerId);
      } catch {
        /* already released */
      }
    };
    handle.addEventListener("pointermove", onMove);
    handle.addEventListener("pointerup", onUp);
    handle.addEventListener("pointercancel", onUp);
  }

  if (!graph) {
    return (
      <div>
        <p className="kicker">Trace detail</p>
        <p className="muted">Build the Memory Trace graph to inspect scored evidence.</p>
      </div>
    );
  }

  return (
    <div>
      <p className="kicker">Trace detail</p>
      {node ? (
        <>
          <h2>{node.label}</h2>
          <dl className="facts">
            <dt>Evidence</dt><dd className="mono">{node.id}</dd>
            <dt>Kind</dt><dd>{node.kind}</dd>
            <dt>Score</dt><dd>{node.score}</dd>
            <dt>Badges</dt><dd>{node.badges.length ? node.badges.join(", ") : "—"}</dd>
            <dt>Plugin</dt><dd>{node.sourcePlugin ?? "—"}</dd>
            <dt>Legacy id</dt><dd className="mono">{node.legacyId ?? "—"}</dd>
            <dt>Detail</dt><dd className="mono">{node.detail || "—"}</dd>
          </dl>
          <button className="brass" onClick={() => onStartThread(node.id)}>
            Start thread from this
          </button>
          <button className="ghost" style={{ marginLeft: 8 }} onClick={() => onJump(node.id)}>
            Open source
          </button>
          <EvidenceDrawer
            record={evidenceRecord}
            onClose={onCloseEvidence}
            onOpenTab={onOpenEvidenceTab}
          />
        </>
      ) : (
        <p className="muted">Select a node in the Trace canvas.</p>
      )}
      <div ref={threadsAnchorRef}>
        <p className="kicker" style={{ marginTop: 16 }}>Evidence threads</p>
        {threads.length === 0 && <p className="muted">Double-click a node or use Start thread.</p>}
        {threads.length > 0 && (
          <div
            className="thread-list"
            ref={threadListRef}
            data-stack={threadStack ? "true" : "false"}
            data-splitting={threadColSplitting ? "true" : "false"}
            style={{ ["--thread-title-pct" as string]: `${threadTitlePct}%` }}
          >
            <div className="thread-list-head">
              <span>Title</span>
              <button
                type="button"
                className="thread-col-split"
                aria-label="Resize thread columns"
                title="Drag to resize columns"
                onPointerDown={onThreadColSplitPointerDown}
              />
              <span>Seed</span>
            </div>
            {threads.map((thread) => {
              const seedLabel = graph.nodes.find((item) => item.id === thread.seedId)?.label;
              return (
                <button
                  key={thread.id}
                  className="thread-row"
                  data-on={activeThreadId === thread.id}
                  onClick={() => onSelectThread(thread.id)}
                  title={`${thread.title}\n${thread.seedId}`}
                >
                  <span className="thread-row-title">{thread.title}</span>
                  <span className="thread-row-seed">
                    {seedLabel ? `${seedLabel} · ` : ""}
                    {thread.seedId}
                  </span>
                </button>
              );
            })}
          </div>
        )}
        {activeThread && (
          <>
            <p className="kicker" style={{ marginTop: 16 }}>Active thread</p>
            <h3>{activeThread.title}</h3>
            <p className="mono faint">{steps.length} linked evidence steps</p>
            <div className="seg" style={{ marginTop: 8 }}>
              <button className="brass" onClick={() => onSaveThread?.(activeThread, "open", null)}>
                Save revision
              </button>
              <button className="ghost" onClick={() => onSaveThread?.(activeThread, "verified", "Analyst verified")}>
                Mark verified
              </button>
              <button className="ghost" onClick={() => onSaveThread?.(activeThread, "rejected", "Analyst rejected")}>
                Reject
              </button>
              <button className="ghost" onClick={() => onDeleteThread(activeThread.id)}>Tombstone</button>
            </div>
            {steps.length > 0 && (
              <>
                <p className="kicker" style={{ marginTop: 14 }}>Thread rail</p>
                <ol className="thread-rail">
                  {steps.map((step, index) => (
                    <li key={`${step.evidenceId}-${index}`}>
                      <button className="ghost" onClick={() => onJump(step.evidenceId)}>
                        {index + 1}. {step.evidenceId} ({step.status})
                      </button>
                    </li>
                  ))}
                </ol>
              </>
            )}
          </>
        )}
      </div>
      {node && neighbors.length > 0 && (
        <>
          <p className="kicker" style={{ marginTop: 16 }}>Neighbors</p>
          <ul className="dll-list">
            {neighbors.map((edge) => {
              const other = edge.from === node.id ? edge.to : edge.from;
              const heuristic = edge.derivation === "heuristic_path_match" || edge.confidenceClass === "candidate";
              return (
                <li key={edge.id}>
                  <button className="ghost" onClick={() => onJump(other)}>
                    {edge.kind} → {other}
                    {heuristic ? " (candidate — verify)" : ""}
                  </button>
                  {edge.matchDetail && <span className="faint"> {edge.matchDetail}</span>}
                </li>
              );
            })}
          </ul>
        </>
      )}
      <InvestigationSummary
        narrative={narrative}
        brief={brief}
        graph={graph}
        onCite={onJump}
      />
      {reportMd && (
        <>
          <p className="kicker" style={{ marginTop: 16 }}>Report preview</p>
          <pre className="report-preview mono">{reportMd.slice(0, 2500)}</pre>
        </>
      )}
    </div>
  );
}

function parseThreadSteps(stepsJson: string): Array<{ evidenceId: string; note: string | null; status: string }> {
  try {
    const rows = JSON.parse(stepsJson) as Array<{ evidenceId?: string; evidence_id?: string; note?: string | null; status?: string }>;
    return rows.map((row) => ({
      evidenceId: row.evidenceId ?? row.evidence_id ?? "",
      note: row.note ?? null,
      status: row.status ?? "active",
    })).filter((row) => row.evidenceId);
  } catch {
    return [];
  }
}

function truncateLabel(label: string, max: number) {
  return label.length > max ? `${label.slice(0, max - 1)}…` : label;
}

function readStoredPx(key: string, fallback: number, min: number, max: number) {
  try {
    const raw = localStorage.getItem(key);
    const n = raw ? Number(raw) : fallback;
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
  } catch {
    return fallback;
  }
}

function aspectAwareFit(contentW: number, contentH: number, aspect: number): TraceViewBox {
  const pad = 32;
  const cw = Math.max(contentW + pad * 2, 1);
  const ch = Math.max(contentH + pad * 2, 1);
  const safeAspect = Math.max(aspect, 0.2);
  let w: number;
  let h: number;
  if (cw / ch >= safeAspect) {
    w = cw;
    h = w / safeAspect;
  } else {
    h = ch;
    w = h * safeAspect;
  }
  return {
    x: (contentW - w) / 2,
    y: (contentH - h) / 2,
    w,
    h,
  };
}

type LayoutNode = { x: number; y: number; w: number; h: number; label: string; score: number; id: string };

function layoutFocusNeighborhood(
  focusNodes: TraceNode[],
  graph: TraceGraph,
  seedId: string
) {
  const positions = new Map<string, LayoutNode>();
  const w = 160;
  const h = 44;
  const seed = focusNodes.find((n) => n.id === seedId) ?? focusNodes[0];
  if (seed) {
    positions.set(seed.id, { x: 0, y: 0, w, h, label: seed.label, score: seed.score, id: seed.id });
  }
  const others = focusNodes.filter((n) => n.id !== seed?.id);
  const cols = Math.max(3, Math.ceil(Math.sqrt(others.length || 1)));
  others.forEach((node, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols) + 1;
    positions.set(node.id, {
      x: (col - cols / 2) * 200,
      y: row * 70,
      w,
      h,
      label: node.label,
      score: node.score,
      id: node.id,
    });
  });
  const edges = graph.edges
    .filter((e) => positions.has(e.from) && positions.has(e.to))
    .map((edge) => {
      const a = positions.get(edge.from)!;
      const b = positions.get(edge.to)!;
      return {
        id: edge.id,
        x1: a.x + a.w / 2,
        y1: a.y + a.h / 2,
        x2: b.x + b.w / 2,
        y2: b.y + b.h / 2,
      };
    });
  let maxX = 0;
  let maxY = 0;
  let minX = 0;
  let minY = 0;
  for (const p of positions.values()) {
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x + p.w);
    maxY = Math.max(maxY, p.y + p.h);
  }
  // Normalize to positive coords
  for (const p of positions.values()) {
    p.x -= minX;
    p.y -= minY;
  }
  for (const e of edges) {
    e.x1 -= minX;
    e.y1 -= minY;
    e.x2 -= minX;
    e.y2 -= minY;
  }
  return {
    nodes: [...positions.values()],
    edges,
    width: maxX - minX + 40,
    height: maxY - minY + 40,
  };
}

function layoutProcessTree(processNodes: TraceNode[], graph: TraceGraph) {
  const children = new Map<string, string[]>();
  const roots: string[] = [];
  for (const edge of graph.edges.filter((item) => item.kind === "spawned")) {
    const list = children.get(edge.from) ?? [];
    list.push(edge.to);
    children.set(edge.from, list);
  }
  const processIds = new Set(processNodes.map((node) => node.id));
  for (const node of processNodes) {
    const isChild = graph.edges.some(
      (edge) => edge.kind === "spawned" && edge.to === node.id && processIds.has(edge.from)
    );
    if (!isChild) roots.push(node.id);
  }
  if (!roots.length) roots.push(...processNodes.slice(0, 12).map((node) => node.id));

  const positions = new Map<string, LayoutNode>();
  const depths = new Map<string, number>();
  const rowGap = 48;
  const colGap = 210;
  let leaf = 0;
  function walk(id: string, depth: number) {
    const kids = (children.get(id) ?? []).filter((child) => processIds.has(child));
    depths.set(id, depth);
    if (!kids.length) {
      const node = processNodes.find((item) => item.id === id);
      if (!node) return;
      positions.set(id, {
        id,
        label: node.label,
        score: node.score,
        x: 16 + depth * colGap,
        y: 16 + leaf * rowGap,
        w: 190,
        h: 42,
      });
      leaf += 1;
      return;
    }
    const before = leaf;
    for (const child of kids.slice(0, 8)) walk(child, depth + 1);
    const after = leaf;
    const node = processNodes.find((item) => item.id === id);
    if (!node) return;
    const y = 16 + ((before + Math.max(after - 1, before)) / 2) * rowGap;
    positions.set(id, {
      id,
      label: node.label,
      score: node.score,
      x: 16 + depth * colGap,
      y,
      w: 190,
      h: 42,
    });
  }
  for (const root of roots.slice(0, 10)) walk(root, 0);
  // Orphans with high score
  for (const node of processNodes.filter((item) => item.score >= 15 && !positions.has(item.id)).slice(0, 20)) {
    depths.set(node.id, 0);
    positions.set(node.id, {
      id: node.id,
      label: node.label,
      score: node.score,
      x: 16,
      y: 16 + leaf * rowGap,
      w: 190,
      h: 42,
    });
    leaf += 1;
  }

  const maxDepth = Math.max(0, ...depths.values());
  const depthZeroCount = [...depths.values()].filter((d) => d === 0).length;
  const mostlyFlat = positions.size >= 6 && (maxDepth <= 1 || depthZeroCount / positions.size >= 0.7);

  if (mostlyFlat) {
    reflowAsGrid(positions, 1.4);
  }

  const nodes = [...positions.values()];
  const edges = graph.edges
    .filter((edge) => edge.kind === "spawned" && positions.has(edge.from) && positions.has(edge.to))
    .map((edge) => {
      const from = positions.get(edge.from)!;
      const to = positions.get(edge.to)!;
      return {
        id: edge.id,
        x1: from.x + from.w,
        y1: from.y + from.h / 2,
        x2: to.x,
        y2: to.y + to.h / 2,
      };
    });
  const width = Math.max(800, ...nodes.map((node) => node.x + node.w + 40), 400);
  const height = Math.max(320, ...nodes.map((node) => node.y + node.h + 40), 240);
  return { nodes, edges, width, height };
}

function reflowAsGrid(positions: Map<string, LayoutNode>, targetAspect: number) {
  const ordered = [...positions.values()].sort((a, b) => b.score - a.score || a.label.localeCompare(b.label));
  const n = ordered.length;
  if (n === 0) return;
  const nodeW = 190;
  const nodeH = 42;
  const gapX = 20;
  const gapY = 16;
  const cellW = nodeW + gapX;
  const cellH = nodeH + gapY;
  let cols = Math.max(1, Math.ceil(Math.sqrt(n * targetAspect * (cellH / cellW))));
  cols = Math.min(cols, n);
  let rows = Math.ceil(n / cols);
  // Nudge columns so bounds approach targetAspect
  for (let i = 0; i < 4; i += 1) {
    const w = cols * cellW;
    const h = rows * cellH;
    const aspect = w / Math.max(h, 1);
    if (aspect < targetAspect * 0.85 && cols < n) {
      cols += 1;
      rows = Math.ceil(n / cols);
    } else if (aspect > targetAspect * 1.25 && cols > 1) {
      cols -= 1;
      rows = Math.ceil(n / cols);
    } else {
      break;
    }
  }
  ordered.forEach((node, index) => {
    const col = index % cols;
    const row = Math.floor(index / cols);
    positions.set(node.id, {
      ...node,
      x: 16 + col * cellW,
      y: 16 + row * cellH,
      w: nodeW,
      h: nodeH,
    });
  });
}

function ImageCard({
  snap,
  running,
  onLocal,
}: {
  snap: Snapshot | null;
  running: boolean;
  onLocal: () => void;
}) {
  const image = snap?.image;
  const source = snap?.processes.find((row) => row.source)?.source;
  return (
    <>
      <p className="kicker">Image</p>
      {!image && (
        <div className="stack">
          <button className="brass" disabled={running} onClick={onLocal}>
            Choose a raw dump
          </button>
          <p className="muted">Select a Windows raw physical memory dump on this computer.</p>
        </div>
      )}
      {image && (
        <div className="card">
          <h3>{fileName(image.path)}</h3>
          <p className="mono">{formatBytes(image.size)}</p>
          <p className="mono hash">{image.sha256}</p>
          <p className="muted">{image.osBanner ?? "OS not detected yet"}</p>
          <p className="faint">
            {image.transport === "ssh" ? `via ${image.sshHost}` : "local file"}
            {source ? ` · ${sourceLabel(source)}` : ""}
          </p>
          {image.acquiredAt && <p className="faint">Acquired {image.acquiredAt}</p>}
        </div>
      )}
    </>
  );
}

function Stage({
  view,
  tree,
  query,
  snap,
  selected,
  onSelect,
  needsVolatility,
  loaderAll,
  graph,
  brief,
  traceNodeId,
  showNodeList,
  onTraceNode,
  onStartThread,
  onBuildGraph,
  traceKindFilter = "all",
  traceMinScore = 0,
  traceLayoutMode = "tree",
  nodeListPage = 0,
  onNodeListPage,
}: {
  view: View;
  tree: boolean;
  query: string;
  snap: Snapshot | null;
  selected: string | null;
  onSelect: (id: string) => void;
  needsVolatility: boolean;
  loaderAll: boolean;
  graph: TraceGraph | null;
  brief: CaseBrief | null;
  traceNodeId: string | null;
  showNodeList: boolean;
  onTraceNode: (id: string) => void;
  onStartThread: (seedId: string) => void;
  onBuildGraph: () => void;
  traceKindFilter?: string;
  traceMinScore?: number;
  traceLayoutMode?: "tree" | "focus";
  nodeListPage?: number;
  onNodeListPage?: (page: number) => void;
}) {
  if (!snap?.image) {
    return (
      <div className="empty">
        <div>
          <h2>No image yet</h2>
          <p className="muted">Choose a raw memory dump to begin.</p>
        </div>
      </div>
    );
  }
  if (view === "trace") {
    return (
      <TraceCanvas
        graph={graph}
        brief={brief}
        query={query}
        selectedId={traceNodeId}
        showNodeList={showNodeList}
        onSelect={onTraceNode}
        onStartThread={onStartThread}
        onBuild={onBuildGraph}
        kindFilter={traceKindFilter}
        minScore={traceMinScore}
        layoutMode={traceLayoutMode}
        nodeListPage={nodeListPage}
        onNodeListPage={onNodeListPage}
      />
    );
  }
  if (view === "processes") {
    if (!snap.processes.length) {
      return (
        <div className="empty">
          <div>
            <h2>Process list is empty</h2>
            <p className="muted">
              {needsVolatility
                ? "Choose Volatility in the side panel, then read processes."
                : "Read processes when the hash job finishes. That pass can take several minutes."}
            </p>
          </div>
        </div>
      );
    }
    const table = tree ? (
      <ProcessTree processes={snap.processes} commandLines={snap.commandLines} ldrModules={snap.ldrModules ?? []} query={query} selected={selected} onSelect={onSelect} />
    ) : (
      <ProcessTable
        processes={snap.processes}
        commandLines={snap.commandLines}
        ldrModules={snap.ldrModules ?? []}
        query={query}
        selected={selected}
        onSelect={onSelect}
      />
    );
    return (
      <div className="process-stage">
        {snap.hiddenScan === "clear" ? <p className="scan-note">No hidden processes.</p> : null}
        {table}
      </div>
    );
  }
  if (view === "network") {
    return (
      <SimpleList
        empty="No connections stored."
        hint="Select Network after the process list. Netscan is tried first, then netstat, then connscan when both are empty."
        rows={snap.connections.filter((row) => matchQuery(query, row.owner, row.pid, row.localAddr, row.foreignAddr))}
        render={(row) => (
          <button key={rowKey(row)} className="tree-row" data-on={selected === rowKey(row)} onClick={() => onSelect(rowKey(row))}>
            <span>{row.proto} {row.state}</span>
            <span className="mono">{endpoint(row.localAddr, row.localPort)}</span>
            <span className="mono">{endpoint(row.foreignAddr, row.foreignPort)}</span>
            <span>{row.owner ?? row.pid ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "injections") {
    return (
      <SimpleList
        empty="No injection findings stored."
        hint="Select Injections in the plugin list after the process list exists."
        rows={snap.findings.filter((row) => matchQuery(query, row.process, row.pid, row.protection))}
        render={(row) => (
          <button key={findingKey(row)} className="tree-row" data-on={selected === findingKey(row)} onClick={() => onSelect(findingKey(row))}>
            <span className="name">{row.process ?? "unknown"}</span>
            <span className="mono">{row.pid ?? ""}</span>
            <span>{row.protection ?? ""}</span>
            <span className="mono">{row.startVpn ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "loader") {
    const rows = (snap.ldrModules ?? [])
      .filter((row) => loaderAll || interestingLdr(row))
      .filter((row) => matchQuery(query, row.process, row.pid, row.mappedPath, row.base));
    return (
      <SimpleList
        empty={loaderAll ? "No loader modules stored." : "No interesting loader anomalies."}
        hint="Select Loader anomalies after the process list. Interesting rows are mapped in memory but missing from a loader list, excluding .mui files."
        rows={rows}
        render={(row, index) => (
          <button key={ldrKey(row, index)} className="module-row" data-on={selected === ldrKey(row, index)} onClick={() => onSelect(ldrKey(row, index))}>
            <span className="name">{row.process ?? "unknown"}</span>
            <span className="mono">{row.pid ?? ""}</span>
            <span className="mono">{ldrFlags(row)}</span>
            <span className="faint">{row.mappedPath ?? row.base ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "modules") {
    const rows = snap.modules.filter((row) => matchQuery(query, row.name, row.path, row.base));
    return (
      <SimpleList
        empty="No kernel modules stored."
        hint="Select Modules in the plugin list. Select fill-in also checks DLLs."
        rows={rows}
        render={(row, index) => (
          <button key={moduleKey(row, index)} className="module-row" data-on={selected === moduleKey(row, index)} onClick={() => onSelect(moduleKey(row, index))}>
            <span className="name">{row.name ?? "unknown"}</span>
            <span className="mono">{row.base ?? ""}</span>
            <span className="mono">{row.size ?? ""}</span>
            <span className="faint">{row.path ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "persistence") {
    const rows = (snap?.persistence ?? []).filter((row) =>
      row.kind !== "shellbag" && matchQuery(query, row.kind, row.name, row.path, row.detail, row.pid),
    );
    return (
      <SimpleList
        empty="No persistence entries stored."
        hint="Select Persistence in the plugin list. That runs services, scheduled tasks, Run keys, UserAssist, and Shimcache."
        rows={rows}
        render={(row, index) => (
          <button key={persistenceKey(row, index)} className="module-row" data-on={selected === persistenceKey(row, index)} onClick={() => onSelect(persistenceKey(row, index))}>
            <span>{row.kind}</span>
            <span className="name">{row.name ?? "unknown"}</span>
            <span className="mono">{row.pid ?? ""}</span>
            <span className="faint">{row.path ?? row.detail ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "clipboard") {
    const rows = (snap.clipboard ?? []).filter((row) => matchQuery(query, row.format, row.text, row.session));
    return (
      <SimpleList
        empty="No clipboard text stored."
        hint="Select Clipboard after choosing Volatility 2 and a profile. An empty clipboard is a finished job, not a failure."
        rows={rows}
        render={(row, index) => (
          <button key={clipboardKey(row, index)} className="module-row" data-on={selected === clipboardKey(row, index)} onClick={() => onSelect(clipboardKey(row, index))}>
            <span className="name">{clipboardShown(row)}</span>
            <span>{row.format ?? ""}</span>
            <span className="mono">{row.session ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "consoles") {
    const blocks = consoleBlocks(snap.consoleText ?? []).filter((block) => matchQuery(query, block.text, block.process, block.pid));
    return (
      <SimpleList
        empty="No console text stored."
        hint="Select Console text. With a Volatility 2 profile, this is the consoles command: console process, title, attached process, then each command."
        rows={blocks}
        render={(block) => (
          <button key={block.id} className="module-row console-row" data-on={selected === block.id} onClick={() => onSelect(block.id)}>
            <pre className="mono console-dump">{block.text}</pre>
          </button>
        )}
      />
    );
  }
  if (view === "accounts") {
    const rows = (snap.accounts ?? []).filter((row) => matchQuery(query, row.kind, row.name, row.detail, row.value, lsaDecoded(row)));
    const samOnly = rows.length > 0 && rows.every((row) => row.kind === "sam");
    return (
      <div className="process-stage">
        <div className="module-row head-row">
          {samOnly ? (
            <span className="hashdump-line">username:rid:lmhash:nthash:::</span>
          ) : (
            <>
              <span>Kind</span>
              <span>Secret name</span>
              <span>Detail</span>
              <span>Raw secret bytes</span>
            </>
          )}
        </div>
        <SimpleList
          empty="No account hashes stored."
          hint="Select SAM hashes, LSA secrets, or cached domain hashes. A readable LSA secret is shown as text. Other secrets stay raw hex. Hashes are not cracked."
          rows={rows}
          render={(row, index) => {
            const line = hashdumpLine(row);
            if (line) {
              return (
                <button key={accountKey(row, index)} className="module-row" data-on={selected === accountKey(row, index)} onClick={() => onSelect(accountKey(row, index))}>
                  <span className="mono hashdump-line">{line}</span>
                </button>
              );
            }
            const decoded = lsaDecoded(row);
            return (
              <button key={accountKey(row, index)} className="module-row" data-on={selected === accountKey(row, index)} onClick={() => onSelect(accountKey(row, index))}>
                <span>{accountKind(row.kind)}</span>
                <span className="name">{row.name ?? "—"}</span>
                <span className="mono">{row.detail ?? ""}</span>
                <span className={decoded ? undefined : "mono"}>{decoded ?? row.value ?? ""}</span>
              </button>
            );
          }}
        />
      </div>
    );
  }
  if (view === "files") {
    const rows = (snap.files ?? []).filter((row) => matchQuery(query, row.name, row.offset));
    return (
      <SimpleList
        empty="No files stored."
        hint="filescan stores the file name and offset. Filter for .exe to look for a name such as KB00207877.exe. The file is not dumped."
        rows={rows}
        render={(row, index) => (
          <button key={`file:${index}`} className="module-row" data-on={selected === `file:${index}`} onClick={() => onSelect(`file:${index}`)}>
            <span className="name">{row.name ?? "unknown"}</span>
            <span className="mono">{row.offset ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "windows") {
    const rows = (snap.windows ?? []).filter((row) => matchQuery(query, row.title, row.process, row.pid, row.offset));
    return (
      <SimpleList
        empty="No windows stored."
        hint="wndscan stores the window title, process, and offset."
        rows={rows}
        render={(row, index) => (
          <button key={`win:${index}`} className="module-row" data-on={selected === `win:${index}`} onClick={() => onSelect(`win:${index}`)}>
            <span className="name">{row.title ?? "untitled"}</span>
            <span>{row.process ?? ""}</span>
            <span className="mono">{row.offset ?? ""}</span>
          </button>
        )}
      />
    );
  }
  if (view === "shellbags") {
    const rows = shellbagEntries(snap).filter((entry) => matchQuery(query, entry.row.path, entry.row.name, entry.row.at, entry.row.detail));
    return (
      <div className="process-stage">
        <div className="module-row head-row">
          <span>Path</span>
          <span>Accessed</span>
          <span>Registry</span>
        </div>
        <SimpleList
          empty="No shellbags stored."
          hint="Select Shellbags after choosing Volatility 2 and a profile. Each row is a folder Explorer remembered, with the last access time."
          rows={rows}
          render={(entry) => (
            <button key={entry.id} className="module-row" data-on={selected === entry.id} onClick={() => onSelect(entry.id)}>
              <span className="name">{entry.row.path ?? entry.row.name ?? "unknown"}</span>
              <span className="mono">{entry.row.at ?? ""}</span>
              <span className="faint">{entry.row.detail ?? ""}</span>
            </button>
          )}
        />
      </div>
    );
  }
  const events = snap.timeline.filter((row) => matchQuery(query, row.summary, row.kind, row.pid, row.at));
  return (
    <SimpleList
      empty="No timestamps stored."
      hint="The timeline uses process start times, connection times, and module load times already in the case."
      rows={events}
      render={(row, index) => (
        <button key={timelineKey(row, index)} className="module-row" data-on={selected === timelineKey(row, index)} onClick={() => onSelect(timelineKey(row, index))}>
          <span className="mono">{row.at}</span>
          <span>{row.kind}</span>
          <span>{row.summary}</span>
        </button>
      )}
    />
  );
}

function ProcessTable({
  processes,
  commandLines,
  ldrModules,
  query,
  selected,
  onSelect,
}: {
  processes: ProcessRow[];
  commandLines: Snapshot["commandLines"];
  ldrModules: LdrModuleRow[];
  query: string;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const rows = processes.filter((row) =>
    matchQuery(query, row.name, row.pid, row.ppid, commandFor(commandLines, row.pid)),
  );
  const repeated = singletonRepeats(processes);
  return (
    <div style={{ minHeight: 0, display: "grid", gridTemplateRows: "36px minmax(0, 1fr)" }}>
      <div className="grid-head">
        <span>Name</span><span>Command</span><span>PID</span><span>PPID</span>
        <span>Threads</span><span>Started</span><span>Source</span>
      </div>
      <VirtualRows count={rows.length} rowHeight={40}>
        {(index) => {
          const row = rows[index];
          const id = processKey(row);
          const args = commandFor(commandLines, row.pid);
          return (
            <button className="grid-row" data-on={selected === id} onClick={() => onSelect(id)}>
              <span className="name">
                <span className="clip">{row.name ?? "unknown"}</span>
                {row.hidden ? <span className="badge">HIDDEN</span> : null}
                {ldrModules.some((item) => item.pid === row.pid && interestingLdr(item)) ? <span className="badge">LOADER</span> : null}
                {unexpectedLocation(row.name, args) ? <span className="badge">UNEXPECTED LOCATION</span> : null}
                {repeated.has((row.name ?? "").toLowerCase()) ? <span className="badge">MULTIPLE</span> : null}
                {unusualPath(args) ? <span className="badge">UNUSUAL PATH</span> : null}
                {row.wow64 ? <span className="badge">WOW64</span> : null}
                {row.exitTime ? <span className="badge">EXIT</span> : null}
              </span>
              <span className="cmd" title={commandLine(args, Boolean(row.exitTime))}>{readableCommand(args) || "—"}</span>
              <span className="mono">{dash(row.pid)}</span>
              <span className="mono">{dash(row.ppid)}</span>
              <span className="mono">{dash(row.threads)}</span>
              <span className="mono">{shortTime(row.createTime)}</span>
              <span className="faint">{sourceLabel(row.source)}</span>
            </button>
          );
        }}
      </VirtualRows>
    </div>
  );
}

function ProcessTree({
  processes,
  commandLines,
  ldrModules,
  query,
  selected,
  onSelect,
}: {
  processes: ProcessRow[];
  commandLines: Snapshot["commandLines"];
  ldrModules: LdrModuleRow[];
  query: string;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const nodes = useMemo(() => buildTree(processes), [processes]);
  const flat = useMemo(() => flatten(nodes), [nodes]);
  const repeated = singletonRepeats(processes);
  return (
    <div className="tree-scroll">
      {flat.map(({ row, depth }) => {
        const id = processKey(row);
        const hit = matchQuery(query, row.name, row.pid, row.ppid);
        return (
          <button
            key={id + depth}
            className={hit || !query ? "tree-row" : "tree-row dim"}
            data-on={selected === id}
            onClick={() => onSelect(id)}
            style={{ paddingLeft: 16 + depth * 18 }}
          >
            <span className="name">
              <span className="clip">{row.name ?? "unknown"}</span>
              {row.hidden ? <span className="badge">HIDDEN</span> : null}
              {ldrModules.some((item) => item.pid === row.pid && interestingLdr(item)) ? <span className="badge">LOADER</span> : null}
              {unexpectedLocation(row.name, commandFor(commandLines, row.pid)) ? <span className="badge">UNEXPECTED LOCATION</span> : null}
              {repeated.has((row.name ?? "").toLowerCase()) ? <span className="badge">MULTIPLE</span> : null}
              {unusualPath(commandFor(commandLines, row.pid)) ? <span className="badge">UNUSUAL PATH</span> : null}
            </span>
            <span className="mono">{dash(row.pid)}</span>
            <span className="faint">parent {dash(row.ppid)}</span>
          </button>
        );
      })}
    </div>
  );
}

function Detail({
  snap,
  view,
  selected,
  dlls,
  vads,
  vadFilter,
  onVadFilter,
  caseDir,
  running,
  onLoadVads,
}: {
  snap: Snapshot | null;
  view: View;
  selected: string | null;
  dlls: DllRow[];
  vads: VadRow[];
  vadFilter: "all" | "vads" | "private" | "execute";
  onVadFilter: (value: "all" | "vads" | "private" | "execute") => void;
  caseDir: string;
  running: boolean;
  onLoadVads: (pid: number) => void;
}) {
  if (view === "processes") {
    const row = snap?.processes.find((item) => processKey(item) === selected) ?? snap?.processes[0];
    if (!row) return <p className="muted">Select a process.</p>;
    const args = commandFor(snap?.commandLines ?? [], row.pid);
    const ldrHits = (snap?.ldrModules ?? []).filter((item) => item.pid === row.pid && interestingLdr(item));
    const shownVads = filterVads(vads, vadFilter);
    return (
      <>
        <p className="kicker">Process</p>
        <h2>{row.name ?? "unknown"}</h2>
        <dl>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>Parent</dt><dd className="mono">{dash(row.ppid)}</dd>
          <dt>Command</dt><dd className="mono">{commandLine(args, Boolean(row.exitTime))}</dd>
          {row.hidden ? <><dt>Hidden</dt><dd>Seen by the pool scan and not the process list.</dd></> : null}
          {unexpectedLocation(row.name, args) ? <><dt>Location</dt><dd>Unexpected location</dd></> : null}
          {singletonRepeats(snap?.processes ?? []).has((row.name ?? "").toLowerCase()) ? <><dt>Count</dt><dd>Multiple</dd></> : null}
          {unusualPath(args) ? <><dt>Path</dt><dd>Unusual path</dd></> : null}
          {ldrHits.length ? <><dt>Loader</dt><dd>{ldrHits.length} interesting module{ldrHits.length === 1 ? "" : "s"}</dd></> : null}
          <dt>Offset</dt><dd className="mono">{row.offset ?? "—"}</dd>
          <dt>Threads</dt><dd>{dash(row.threads)}</dd>
          <dt>Handles</dt><dd>{dash(row.handles)}</dd>
          <dt>Session</dt><dd>{dash(row.session)}</dd>
          <dt>Wow64</dt><dd>{row.wow64 == null ? "—" : row.wow64 ? "yes" : "no"}</dd>
          <dt>Started</dt><dd className="mono">{row.createTime ?? "—"}</dd>
          <dt>Exited</dt><dd className="mono">{row.exitTime ?? "—"}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
        <ConsoleLines rows={consoleFor(snap?.consoleText ?? [], row.pid, row.name)} />
        <p className="kicker">DLLs</p>
        {dlls.length === 0 ? (
          <p className="muted">No DLLs stored for this process yet.</p>
        ) : (
          <ul className="dll-list">
            {dlls.map((dll) => (
              <li key={`${dll.base}-${dll.name}`}>
                <span className="name">{dll.name ?? "unknown"}</span>
                <span className="mono faint">{dll.base ?? ""}</span>
              </li>
            ))}
          </ul>
        )}
        <p className="kicker">VADs</p>
        {row.pid != null ? (
          <button className="ghost" disabled={running} onClick={() => onLoadVads(row.pid!)}>
            {vads.length ? "Reload VADs" : "Load VADs"}
          </button>
        ) : null}
        {vads.length === 0 ? (
          <p className="muted">No VAD ranges stored for this process yet.</p>
        ) : (
          <>
            <div className="seg">
              <button data-on={vadFilter === "vads"} onClick={() => onVadFilter("vads")}>VadS</button>
              <button data-on={vadFilter === "private"} onClick={() => onVadFilter("private")}>Private</button>
              <button data-on={vadFilter === "execute"} onClick={() => onVadFilter("execute")}>Execute</button>
              <button data-on={vadFilter === "all"} onClick={() => onVadFilter("all")}>All</button>
            </div>
            <ul className="dll-list">
              {shownVads.slice(0, 80).map((vad, index) => (
                <li key={`${vad.startVpn}-${index}`}>
                  <span className="mono">{vad.startVpn ?? "region"}</span>
                  <span className="faint">{vad.tag ?? ""} {vad.protection ?? ""}</span>
                </li>
              ))}
            </ul>
            {shownVads.length > 80 ? <p className="faint">{shownVads.length - 80} more…</p> : null}
          </>
        )}
      </>
    );
  }
  if (view === "loader") {
    const rows = snap?.ldrModules ?? [];
    const row = rows.find((item, index) => ldrKey(item, index) === selected) ?? rows.find(interestingLdr) ?? rows[0];
    if (!row) return <p className="muted">Run Loader anomalies after the process list exists.</p>;
    return (
      <>
        <p className="kicker">Loader module</p>
        <h2>{row.process ?? "unknown"}</h2>
        <dl>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>Base</dt><dd className="mono">{row.base ?? "—"}</dd>
          <dt>Path</dt><dd className="mono">{row.mappedPath ?? "—"}</dd>
          <dt>InLoad</dt><dd>{row.inLoad == null ? "—" : row.inLoad ? "yes" : "no"}</dd>
          <dt>InInit</dt><dd>{row.inInit == null ? "—" : row.inInit ? "yes" : "no"}</dd>
          <dt>InMem</dt><dd>{row.inMem == null ? "—" : row.inMem ? "yes" : "no"}</dd>
          <dt>Interesting</dt><dd>{interestingLdr(row) ? "yes" : "no"}</dd>
        </dl>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={row.pid} name={row.process} />
      </>
    );
  }
  if (view === "modules") {
    const rows = snap?.modules ?? [];
    const row = rows.find((item, index) => moduleKey(item, index) === selected) ?? rows[0];
    if (!row) return <p className="muted">Fill in the case to list kernel modules.</p>;
    return (
      <>
        <p className="kicker">Module</p>
        <h2>{row.name ?? "unknown"}</h2>
        <dl>
          <dt>Base</dt><dd className="mono">{row.base ?? "—"}</dd>
          <dt>Size</dt><dd className="mono">{row.size ?? "—"}</dd>
          <dt>Path</dt><dd className="mono">{row.path ?? "—"}</dd>
          <dt>Loaded</dt><dd className="mono">{row.loadTime ?? "—"}</dd>
          <dt>Offset</dt><dd className="mono">{row.offset ?? "—"}</dd>
        </dl>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={null} name={row.name} />
      </>
    );
  }
  if (view === "persistence") {
    const rows = (snap?.persistence ?? []).filter((row) => row.kind !== "shellbag");
    const row = rows.find((item, index) => persistenceKey(item, index) === selected) ?? rows[0];
    if (!row) return <p className="muted">Run persistence after the process list exists.</p>;
    return (
      <>
        <p className="kicker">Persistence</p>
        <h2>{row.name ?? "unknown"}</h2>
        <dl>
          <dt>Kind</dt><dd>{persistenceKind(row.kind)}</dd>
          <dt>Path</dt><dd className="mono">{row.path ?? "—"}</dd>
          <dt>Detail</dt><dd>{row.detail ?? "—"}</dd>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>When</dt><dd className="mono">{row.at ?? "—"}</dd>
        </dl>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={row.pid} name={row.name} />
      </>
    );
  }
  if (view === "timeline") {
    const rows = snap?.timeline ?? [];
    const row = rows.find((item, index) => timelineKey(item, index) === selected) ?? rows[0];
    if (!row) return <p className="muted">Timestamps appear after the process list is stored.</p>;
    return (
      <>
        <p className="kicker">Timeline</p>
        <h2>{row.summary}</h2>
        <dl>
          <dt>When</dt><dd className="mono">{row.at}</dd>
          <dt>Kind</dt><dd>{row.kind}</dd>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={row.pid} name={null} />
      </>
    );
  }
  if (view === "network") {
    const row = snap?.connections.find((item) => rowKey(item) === selected);
    if (!row) return <p className="muted">Select a connection, or run extended analysis.</p>;
    return (
      <>
        <p className="kicker">Connection</p>
        <h2>{row.owner ?? "unknown owner"}</h2>
        <dl>
          <dt>Proto</dt><dd>{row.proto ?? "—"}</dd>
          <dt>State</dt><dd>{row.state ?? "—"}</dd>
          <dt>Local</dt><dd className="mono">{endpoint(row.localAddr, row.localPort)}</dd>
          <dt>Remote</dt><dd className="mono">{endpoint(row.foreignAddr, row.foreignPort)}</dd>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>Created</dt><dd className="mono">{row.created ?? "—"}</dd>
          <dt>Offset</dt><dd className="mono">{row.offset ?? "—"}</dd>
        </dl>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={row.pid} name={row.owner} skipConnection={rowKey(row)} />
      </>
    );
  }
  if (view === "consoles") {
    const blocks = consoleBlocks(snap?.consoleText ?? []);
    const block = blocks.find((item) => item.id === selected) ?? blocks[0];
    if (!block) return <p className="muted">Select Console text in the plugin list.</p>;
    return (
      <>
        <p className="kicker">Console</p>
        <pre className="mono console-dump">{block.text}</pre>
        <RelatedProcess snap={snap} caseDir={caseDir} pid={block.pid} name={block.process} />
      </>
    );
  }
  if (view === "clipboard") {
    const rows = snap?.clipboard ?? [];
    const row = rows.find((item, index) => clipboardKey(item, index) === selected) ?? rows[0];
    if (!row) return <p className="muted">Select Clipboard in the plugin list.</p>;
    return (
      <>
        <p className="kicker">Clipboard</p>
        <h2>{clipboardShown(row)}</h2>
        <dl>
          <dt>Format</dt><dd>{row.format ?? "—"}</dd>
          <dt>Session</dt><dd className="mono">{row.session ?? "—"}</dd>
          {clipboardRaw(row) ? <><dt>Raw clipboard</dt><dd className="mono">{clipboardRaw(row)}</dd></> : null}
        </dl>
      </>
    );
  }
  if (view === "accounts") {
    const rows = snap?.accounts ?? [];
    const row = rows.find((item, index) => accountKey(item, index) === selected) ?? rows[0];
    if (!row) return <p className="muted">Select an account plugin. Hashes are not cracked.</p>;
    const line = hashdumpLine(row);
    if (line) {
      return (
        <>
          <p className="kicker">{accountKind(row.kind)}</p>
          <h2 className="mono">{line}</h2>
          <dl>
            <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
          </dl>
        </>
      );
    }
    const decoded = lsaDecoded(row);
    return (
      <>
        <p className="kicker">{accountKind(row.kind)}</p>
        <h2>{row.name ?? "Stored value"}</h2>
        <dl>
          <dt>Detail</dt><dd className="mono">{row.detail ?? "—"}</dd>
          {decoded ? <><dt>Decoded</dt><dd>{decoded}</dd></> : null}
          <dt>{row.kind === "lsa" ? "Raw secret bytes" : "Value"}</dt><dd className="mono">{row.value ?? "—"}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
      </>
    );
  }
  if (view === "files") {
    const rows = snap?.files ?? [];
    const row = rows.find((_, index) => `file:${index}` === selected) ?? rows[0];
    if (!row) return <p className="muted">Run filescan to store file names and offsets.</p>;
    return (
      <>
        <p className="kicker">File</p>
        <h2>{row.name ?? "unknown"}</h2>
        <dl>
          <dt>Offset</dt><dd className="mono">{row.offset ?? "—"}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
      </>
    );
  }
  if (view === "windows") {
    const rows = snap?.windows ?? [];
    const row = rows.find((_, index) => `win:${index}` === selected) ?? rows[0];
    if (!row) return <p className="muted">Run wndscan to store window titles.</p>;
    return (
      <>
        <p className="kicker">Window</p>
        <h2>{row.title ?? row.process ?? "untitled"}</h2>
        <dl>
          <dt>Process</dt><dd>{row.process ?? "—"}</dd>
          <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
          <dt>Offset</dt><dd className="mono">{row.offset ?? "—"}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
      </>
    );
  }
  if (view === "shellbags") {
    const rows = shellbagEntries(snap);
    const row = rows.find((entry) => entry.id === selected)?.row ?? rows[0]?.row;
    if (!row) return <p className="muted">Select Shellbags after choosing a Volatility 2 profile.</p>;
    return (
      <>
        <p className="kicker">{persistenceKind(row.kind)}</p>
        <h2>{row.path ?? row.name ?? "unknown"}</h2>
        <dl>
          <dt>Path</dt><dd className="mono">{row.path ?? "—"}</dd>
          <dt>Accessed</dt><dd className="mono">{row.at ?? "—"}</dd>
          <dt>Created</dt><dd className="mono">{shellbagField(row, "Create") ?? "—"}</dd>
          <dt>Last write</dt><dd className="mono">{shellbagField(row, "LastWrite") ?? "—"}</dd>
          <dt>Registry</dt><dd className="mono">{row.detail ?? "—"}</dd>
          <dt>Source</dt><dd>{sourceLabel(row.source)}</dd>
        </dl>
      </>
    );
  }
  const row = snap?.findings.find((item) => findingKey(item) === selected);
  if (!row) return <p className="muted">Select a finding, or run extended analysis.</p>;
  return (
    <>
      <p className="kicker">Injection</p>
      <h2>{row.process ?? "unknown"}</h2>
      <dl>
        <dt>PID</dt><dd className="mono">{dash(row.pid)}</dd>
        <dt>Start</dt><dd className="mono">{row.startVpn ?? "—"}</dd>
        <dt>End</dt><dd className="mono">{row.endVpn ?? "—"}</dd>
        <dt>Protect</dt><dd>{row.protection ?? "—"}</dd>
        <dt>Tag</dt><dd>{row.tag ?? "—"}</dd>
      </dl>
      {row.preview && <pre className="preview mono">{row.preview}</pre>}
      <RelatedProcess snap={snap} caseDir={caseDir} pid={row.pid} name={row.process} skipFinding={findingKey(row)} />
    </>
  );
}

function unusualPath(args: string) {
  const lower = args.toLowerCase();
  return ["temp", "appdata", "documents and settings", "recycler"].some((part) => lower.includes(part));
}
const LOCATED_BINARIES = ["explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe"];
const SINGLETONS = ["smss.exe", "wininit.exe", "lsass.exe", "services.exe", "lsm.exe"];
function unexpectedLocation(name: string | null, args: string) {
  if (!LOCATED_BINARIES.includes((name ?? "").toLowerCase())) return false;
  if (!/[\\/]/.test(args)) return false;
  const lower = args.toLowerCase();
  return !lower.includes("system32") && !lower.includes("syswow64");
}
function singletonRepeats(processes: ProcessRow[]) {
  const counts = new Map<string, number>();
  for (const row of processes) {
    const name = (row.name ?? "").toLowerCase();
    if (!SINGLETONS.includes(name)) continue;
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return new Set([...counts].filter(([, count]) => count > 1).map(([name]) => name));
}
function clipboardShown(row: ClipboardRow) {
  const format = (row.format ?? "").toLowerCase();
  if (format.includes("locale")) return localeLabel(row.text) ?? row.text;
  const text = format.includes("unicode") ? decodeUtf16Hex(row.text) ?? row.text : row.text;
  return decodeBase32Text(text) ?? text;
}
function clipboardRaw(row: ClipboardRow) {
  const shown = clipboardShown(row);
  return shown !== row.text && row.text.trim() ? row.text : null;
}
function localeLabel(text: string) {
  const compact = text.replace(/\s+/g, "");
  if (!/^[0-9a-fA-F]{8}$/.test(compact)) return null;
  const lcid = Number.parseInt(compact.slice(0, 2), 16) + Number.parseInt(compact.slice(2, 4), 16) * 256;
  if (lcid === 0x0409) return "0x0409 (English, United States)";
  return `Locale 0x${lcid.toString(16)}`;
}
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function decodeBase32Text(text: string) {
  const compact = text.replace(/\s+/g, "").toUpperCase();
  if (!compact.includes("=") || compact.length < 8 || compact.length % 8 !== 0) return null;
  const pad = compact.match(/=*$/)?.[0].length ?? 0;
  if (pad < 1 || pad > 6) return null;
  const body = compact.slice(0, compact.length - pad);
  if (!/^[A-Z2-7]+$/.test(body)) return null;
  const bytes: number[] = [];
  let bits = 0;
  let count = 0;
  for (const char of body) {
    bits = (bits << 5) | BASE32.indexOf(char);
    count += 5;
    if (count >= 8) {
      count -= 8;
      bytes.push((bits >> count) & 0xff);
    }
  }
  let decoded = "";
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
  if (!decoded.trim() || /[\u0000-\u001f\u007f]/.test(decoded)) return null;
  return decoded;
}
function decodeUtf16Hex(text: string) {
  const compact = text.replace(/\s+/g, "");
  if (compact.length < 4 || compact.length % 4 !== 0 || !/^[0-9a-fA-F]+$/.test(compact)) return null;
  const units: number[] = [];
  for (let index = 0; index < compact.length; index += 4) {
    const lo = Number.parseInt(compact.slice(index, index + 2), 16);
    const hi = Number.parseInt(compact.slice(index + 2, index + 4), 16);
    units.push(lo + hi * 256);
  }
  while (units.length > 0 && units[units.length - 1] === 0) units.pop();
  if (units.length === 0) return null;
  return String.fromCharCode(...units);
}
function vol2Blocked(snap: Snapshot | null, volatility2: string | null) {
  const banner = snap?.image?.osBanner ?? "";
  const match = banner.match(/NT build\s+(\d+)/i);
  const build = match ? Number(match[1]) : null;
  if (build != null && build > 14393) return "Volatility 2 has no profile for this image.";
  if (snap?.image?.transport !== "ssh" && !volatility2) return "Choose Volatility 2.";
  if (!snap?.vol2Profile) return "Choose a Volatility 2 profile for this image.";
  return null;
}
function suggestLog(snap: Snapshot | null) {
  const job = [...(snap?.jobs ?? [])].reverse().find((item) => item.kind === "suggest");
  if (!job) return "";
  if (job.status === "running") return "Looking for a matching profile. This can take a few minutes.";
  const log = (job.log ?? "").trim();
  const suggested = log.split(/\r?\n/).filter((line) => /suggested profile/i.test(line));
  if (suggested.length) return suggested.join("\n");
  if (job.status === "failed") return log.split(/\r?\n/).slice(-6).join("\n");
  return log.split(/\r?\n/).slice(-8).join("\n");
}
function suggestedNames(suggestion: string) {
  const names: string[] = [];
  for (const line of suggestion.split(/\r?\n/)) {
    if (!/suggested profile/i.test(line)) continue;
    const after = line.split(":").slice(1).join(":");
    for (const part of after.split(",")) {
      const name = part.replace(/\(.*$/, "").trim();
      if (/^[A-Za-z0-9_]+$/.test(name) && !names.includes(name)) names.push(name);
    }
  }
  return names;
}
function persistenceKind(kind: string) {
  if (kind === "shellbag") return "Shellbag";
  return kind;
}
function shellbagRows(snap: Snapshot | null) {
  return (snap?.persistence ?? [])
    .filter((row) => row.kind === "shellbag")
    .slice()
    .sort((left, right) => (right.at ?? "").localeCompare(left.at ?? ""));
}
function shellbagEntries(snap: Snapshot | null) {
  return shellbagRows(snap).map((row, index) => ({
    row,
    id: `shellbag:${row.path ?? row.name ?? ""}:${row.at ?? ""}:${index}`,
  }));
}
function shellbagCount(snap: Snapshot | null) {
  return (snap?.persistence ?? []).filter((row) => row.kind === "shellbag").length;
}
function shellbagField(row: PersistenceRow, name: string) {
  if (!row.rawJson) return null;
  try {
    const parsed = JSON.parse(row.rawJson) as Record<string, unknown>;
    const hit = Object.entries(parsed).find(([key]) => key.toLowerCase() === name.toLowerCase());
    const value = hit?.[1];
    return typeof value === "string" && value.trim() ? value.trim() : null;
  } catch {
    return null;
  }
}
function accountKind(kind: string) {
  if (kind === "sam") return "SAM hash";
  if (kind === "lsa") return "LSA secret";
  if (kind === "cached") return "Cached domain hash";
  return kind;
}
function lsaDecoded(row: AccountRow) {
  if (row.kind !== "lsa" || !row.value) return null;
  const bytes = hexBytes(row.value);
  if (!bytes) return null;
  const candidates = [bytes, dropLeadingNulls(bytes)];
  const prefixed = lengthPrefixed(bytes);
  if (prefixed) candidates.push(prefixed);
  const prefixedAfterNulls = lengthPrefixed(dropLeadingNulls(bytes));
  if (prefixedAfterNulls) candidates.push(prefixedAfterNulls);
  for (const candidate of candidates) {
    const utf16 = printableSecret(utf16le(candidate));
    if (utf16) return utf16;
    const ascii = printableSecret(asciiText(candidate));
    if (ascii) return ascii;
  }
  return null;
}
function hexBytes(text: string) {
  const compact = text.replace(/[^0-9a-fA-F]/g, "");
  if (compact.length < 2 || compact.length % 2 !== 0) return null;
  const bytes: number[] = [];
  for (let index = 0; index < compact.length; index += 2) {
    bytes.push(Number.parseInt(compact.slice(index, index + 2), 16));
  }
  return bytes;
}
function dropLeadingNulls(bytes: number[]) {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start += 1;
  return bytes.slice(start);
}
function lengthPrefixed(bytes: number[]) {
  if (bytes.length < 6) return null;
  const length = bytes[0] + bytes[1] * 256 + bytes[2] * 65536 + bytes[3] * 16777216;
  if (length < 2 || length > bytes.length - 4) return null;
  return bytes.slice(4, 4 + length);
}
function utf16le(bytes: number[]) {
  if (bytes.length < 2 || bytes.length % 2 !== 0) return null;
  const units: number[] = [];
  for (let index = 0; index < bytes.length; index += 2) {
    units.push(bytes[index] + bytes[index + 1] * 256);
  }
  while (units.length > 0 && units[units.length - 1] === 0) units.pop();
  if (units.length === 0) return null;
  return String.fromCharCode(...units);
}
function asciiText(bytes: number[]) {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end -= 1;
  if (end === 0) return null;
  return String.fromCharCode(...bytes.slice(0, end));
}
function printableSecret(text: string | null) {
  if (!text || text.includes("\u0000")) return null;
  const trimmed = text.trim();
  if (!trimmed || !/[A-Za-z0-9]/.test(trimmed)) return null;
  const chars = [...trimmed];
  const printable = chars.filter((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code === 9 || code === 10 || code === 13 || (code >= 32 && code !== 127);
  }).length;
  if (printable / chars.length < 0.8) return null;
  return trimmed;
}
function hashdumpLine(row: AccountRow) {
  if (row.kind !== "sam") return null;
  const name = row.name?.trim() ?? "";
  const rid = row.detail?.trim() ?? "";
  const parts = (row.value ?? "").split(" / ").map((part) => part.trim());
  const lm = parts[0] ?? "";
  const nt = parts.slice(1).join(" / ").trim();
  if (!name || !rid || !lm || !nt) return null;
  return `${name}:${rid}:${lm}:${nt}:::`;
}
function clipboardKey(row: ClipboardRow, index: number) {
  return `clip:${row.format ?? ""}:${index}`;
}
function accountKey(row: AccountRow, index: number) {
  return `acct:${row.kind}:${row.name ?? ""}:${index}`;
}
function unreadableCommand(args: string) {
  const lower = args.toLowerCase();
  return lower.includes("required memory") && lower.includes("is not valid");
}
function readableCommand(args: string) {
  if (!args.trim() || unreadableCommand(args)) return "";
  return args;
}
function commandLine(args: string, exited = false) {
  if (readableCommand(args)) return args;
  if (exited) return "Command line was not still in memory. The process had already exited.";
  return "Command line was not still in memory.";
}

function consoleSessionCount(rows: ConsoleTextRow[]) {
  const sessions = rows.filter((row) => row.kind === "console").length;
  return sessions > 0 ? sessions : rows.length;
}

function consoleBlocks(rows: ConsoleTextRow[]) {
  const blocks: { id: string; text: string; pid: number | null; process: string | null }[] = [];
  let lines: string[] = [];
  let pid: number | null = null;
  let process: string | null = null;
  const flush = () => {
    if (!lines.length) return;
    blocks.push({ id: `console:${blocks.length}`, text: lines.join("\n"), pid, process });
    lines = [];
    pid = null;
    process = null;
  };
  for (const row of rows) {
    if (row.kind === "console") {
      flush();
      pid = row.pid;
      process = row.process;
      lines.push(row.text);
      continue;
    }
    if (lines.length && row.pid != null && pid != null && row.pid !== pid) flush();
    if (!lines.length) {
      pid = row.pid;
      process = row.process;
      const who = row.process?.trim() || "console";
      lines.push(row.pid != null ? `${who} Pid: ${row.pid}` : who);
    }
    lines.push(row.kind === "history" && !row.text.startsWith("Cmd #") ? `Cmd #${lines.length - 1}: ${row.text}` : row.text);
  }
  flush();
  return blocks;
}

function consoleFor(rows: ConsoleTextRow[], pid: number | null, name: string | null) {
  const needle = name?.trim().toLowerCase();
  return rows.filter((row) => {
    if (pid != null && row.pid === pid) return true;
    return Boolean(needle && row.process?.trim().toLowerCase() === needle);
  });
}

function ConsoleLines({ rows }: { rows: ConsoleTextRow[] }) {
  return (
    <>
      <p className="kicker">Console</p>
      {rows.length === 0 ? (
        <p className="muted">No console text stored. The console host may already have been gone.</p>
      ) : (
        <div className="console-block">
          {rows.map((row, index) => (
            <pre key={`${row.kind}-${row.pid}-${index}`} className="preview mono">{row.text}</pre>
          ))}
        </div>
      )}
    </>
  );
}

function RelatedProcess({
  snap,
  caseDir,
  pid,
  name,
  skipConnection,
  skipFinding,
}: {
  snap: Snapshot | null;
  caseDir: string;
  pid: number | null;
  name: string | null;
  skipConnection?: string;
  skipFinding?: string;
}) {
  const process = snap?.processes.find((row) => pid != null && row.pid === pid)
    ?? snap?.processes.find((row) => name && row.name?.toLowerCase() === name.toLowerCase());
  const [dlls, setDlls] = useState<DllRow[]>([]);
  useEffect(() => {
    if (!caseDir || process?.pid == null) {
      setDlls([]);
      return;
    }
    let stop = false;
    api.processDlls(caseDir, process.pid).then((rows) => {
      if (!stop) setDlls(rows);
    }).catch(() => {});
    return () => {
      stop = true;
    };
  }, [caseDir, process?.pid]);
  if (!process) {
    return <p className="muted">No stored process matches this row.</p>;
  }
  const args = commandFor(snap?.commandLines ?? [], process.pid);
  const connections = (snap?.connections ?? []).filter((row) => row.pid === process.pid && rowKey(row) !== skipConnection);
  const findings = (snap?.findings ?? []).filter((row) => row.pid === process.pid && findingKey(row) !== skipFinding);
  const ldrHits = (snap?.ldrModules ?? []).filter((row) => row.pid === process.pid && interestingLdr(row));
  const consoleRows = consoleFor(snap?.consoleText ?? [], process.pid, process.name);
  return (
    <div className="related">
      <p className="kicker">Process</p>
      <h3>{process.name ?? "unknown"}</h3>
      <dl>
        <dt>PID</dt><dd className="mono">{dash(process.pid)}</dd>
        <dt>Parent</dt><dd className="mono">{dash(process.ppid)}</dd>
        <dt>Command</dt><dd className="mono">{commandLine(args, Boolean(process.exitTime))}</dd>
        <dt>Started</dt><dd className="mono">{process.createTime ?? "—"}</dd>
        <dt>Exited</dt><dd className="mono">{process.exitTime ?? "—"}</dd>
      </dl>
      <ConsoleLines rows={consoleRows} />
      <p className="kicker">DLLs</p>
      {dlls.length === 0 ? <p className="muted">No DLLs stored for this process yet.</p> : (
        <ul className="dll-list">
          {dlls.map((dll) => (
            <li key={`${dll.base}-${dll.name}`}><span className="name">{dll.name ?? "unknown"}</span></li>
          ))}
        </ul>
      )}
      <p className="kicker">Connections</p>
      {connections.length === 0 ? <p className="muted">No other connections for this process.</p> : (
        <ul className="dll-list">
          {connections.map((row) => (
            <li key={rowKey(row)}>
              <span>{row.proto ?? "conn"}</span>
              <span className="mono faint">{endpoint(row.localAddr, row.localPort)} → {endpoint(row.foreignAddr, row.foreignPort)}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="kicker">Injections</p>
      {findings.length === 0 ? <p className="muted">No injection findings for this process.</p> : (
        <ul className="dll-list">
          {findings.map((row) => (
            <li key={findingKey(row)}>
              <span className="mono">{row.startVpn ?? "region"}</span>
              <span className="faint">{row.tag ?? row.protection ?? ""}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="kicker">Loader</p>
      {ldrHits.length === 0 ? <p className="muted">No interesting loader anomalies for this process.</p> : (
        <ul className="dll-list">
          {ldrHits.map((row, index) => (
            <li key={ldrKey(row, index)}>
              <span className="mono">{ldrFlags(row)}</span>
              <span className="faint">{row.mappedPath ?? row.base ?? ""}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function CommandDrawer({ job }: { job: JobRecord | null }) {
  if (!job?.command) return null;
  return (
    <details>
      <summary>Extended analysis command</summary>
      <p className="mono">{job.command}</p>
    </details>
  );
}

function JobLight({ job }: { job: JobRecord | null }) {
  if (!job) return <span className="idle-dot" />;
  if (job.status === "running") return <span className="pulse" />;
  if (job.status === "failed") return <span className="bad-dot" />;
  if (job.status === "succeeded") return <span className="ok-dot" />;
  return <span className="idle-dot" />;
}

function Tab({ on, label, count, click }: { on: boolean; label: string; count: number; click: () => void }) {
  return (
    <button data-on={on} onClick={click}>
      {label} <span className="count">{count}</span>
    </button>
  );
}

function SimpleList<T>({
  rows,
  empty,
  hint,
  action,
  disabled,
  onAction,
  render,
}: {
  rows: T[];
  empty: string;
  hint: string;
  action?: string;
  disabled?: boolean;
  onAction?: () => void;
  render: (row: T, index: number) => ReactNode;
}) {
  if (!rows.length) {
    return (
      <div className="empty">
        <div>
          <h2>{empty}</h2>
          <p className="muted">{hint}</p>
          {action && onAction ? <button className="brass" disabled={disabled} onClick={onAction}>{action}</button> : null}
        </div>
      </div>
    );
  }
  return <div className="tree-scroll">{rows.map((row, index) => render(row, index))}</div>;
}

function VirtualRows({
  count,
  rowHeight,
  children,
}: {
  count: number;
  rowHeight: number;
  children: (index: number) => ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(480);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setHeight(el.clientHeight || 480);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - 6);
  const end = Math.min(count, start + Math.ceil(height / rowHeight) + 12);
  const items = [];
  for (let index = start; index < end; index += 1) {
    items.push(
      <div key={index} style={{ position: "absolute", top: index * rowHeight, left: 0, right: 0, height: rowHeight }}>
        {children(index)}
      </div>,
    );
  }
  return (
    <div className="vscroll" ref={ref} onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}>
      <div style={{ height: count * rowHeight, position: "relative" }}>{items}</div>
    </div>
  );
}

type TreeNode = { row: ProcessRow; children: TreeNode[] };

function buildTree(processes: ProcessRow[]): TreeNode[] {
  const byPid = new Map<number, TreeNode>();
  processes.forEach((row) => {
    if (row.pid != null) byPid.set(row.pid, { row, children: [] });
  });
  const roots: TreeNode[] = [];
  const placed = new Set<number>();
  processes.forEach((row) => {
    const node = row.pid == null ? { row, children: [] } : byPid.get(row.pid);
    if (!node || row.pid == null) {
      roots.push({ row, children: [] });
      return;
    }
    const parent = row.ppid != null ? byPid.get(row.ppid) : undefined;
    if (!parent || parent === node) roots.push(node);
    else parent.children.push(node);
    placed.add(row.pid);
  });
  return roots;
}

function flatten(nodes: TreeNode[], depth = 0, seen = new Set<number>()): { row: ProcessRow; depth: number }[] {
  const out: { row: ProcessRow; depth: number }[] = [];
  nodes.forEach((node) => {
    const pid = node.row.pid;
    if (pid != null && seen.has(pid)) return;
    if (pid != null) seen.add(pid);
    out.push({ row: node.row, depth });
    out.push(...flatten(node.children, depth + 1, seen));
  });
  return out;
}

function processKey(row: ProcessRow) {
  return `${row.pid ?? "x"}-${row.offset ?? row.name ?? ""}`;
}
function rowKey(row: ConnectionRow) {
  return `${row.proto}-${row.pid}-${row.localAddr}-${row.localPort}-${row.foreignAddr}-${row.foreignPort}`;
}
function findingKey(row: FindingRow) {
  return `${row.pid}-${row.startVpn}-${row.endVpn}`;
}
function ldrKey(row: LdrModuleRow, index: number) {
  return `ldr:${row.pid ?? ""}:${row.base ?? ""}:${index}`;
}
function interestingLdr(row: LdrModuleRow) {
  const path = (row.mappedPath ?? "").toLowerCase();
  if (path.endsWith(".mui")) return false;
  return Boolean(row.inMem && (!row.inLoad || !row.inInit));
}
function interestingLdrCount(snap: Snapshot | null) {
  return (snap?.ldrModules ?? []).filter(interestingLdr).length;
}
function ldrFlags(row: LdrModuleRow) {
  return `L${row.inLoad ? "1" : "0"} I${row.inInit ? "1" : "0"} M${row.inMem ? "1" : "0"}`;
}
function filterVads(rows: VadRow[], filter: "all" | "vads" | "private" | "execute") {
  if (filter === "all") return rows;
  if (filter === "vads") return rows.filter((row) => (row.tag ?? "").toLowerCase() === "vads");
  if (filter === "private") return rows.filter((row) => row.privateMemory);
  return rows.filter((row) => (row.protection ?? "").toUpperCase().includes("EXECUTE"));
}
function commandFor(lines: Snapshot["commandLines"], pid: number | null | undefined) {
  if (pid == null) return "";
  return lines.find((line) => line.pid === pid)?.args ?? "";
}
function moduleKey(row: ModuleRow, index: number) {
  return `mod:${row.base ?? ""}:${row.name ?? ""}:${index}`;
}
function timelineKey(row: TimelineRow, index: number) {
  return `time:${row.at}:${row.kind}:${index}`;
}
function persistenceKey(row: PersistenceRow, index: number) {
  return `persist:${row.kind}:${row.name ?? ""}:${index}`;
}
function matchQuery(query: string, ...parts: Array<string | number | null | undefined>) {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return parts.some((part) => String(part ?? "").toLowerCase().includes(needle));
}
function dash(value: number | null | undefined) {
  return value == null ? "—" : String(value);
}
function endpoint(addr: string | null, port: number | null) {
  if (!addr) return "—";
  return port == null ? addr : `${addr}:${port}`;
}
function shortTime(value: string | null) {
  if (!value) return "—";
  return value.replace("T", " ").slice(0, 19);
}
function sourceLabel(source: string | null | undefined) {
  if (source === "volatility3") return "Volatility 3";
  if (source === "volatility2") return "Volatility 2.6";
  return source ?? "";
}
function fileName(path: string) {
  const parts = path.split(/[/\\]/);
  return parts[parts.length - 1] || path;
}
function caseLabel(dir: string) {
  return fileName(dir).replace(/\.voltrace$/, "").replace(/\.lumen$/, "");
}

function formatBytes(size: number) {
  if (size < 1024) return `${size} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[unit]}`;
}
function jobTitle(job: JobRecord | null) {
  if (!job) return "Idle";
  const labels: Record<string, string> = {
    processes: "Reading process list",
    ingest: "Reading image",
    network: "Reading network",
    injections: "Reading injections",
    ldrmodules: "Reading loader modules",
    vadinfo: "Reading VADs",
    cmdline: "Reading command lines",
    modules: "Reading kernel modules",
    dlls: "Reading DLLs",
    services: "Reading services",
    tasks: "Reading scheduled tasks",
    runkeys: "Reading Run keys",
    userassist: "Reading UserAssist",
    shimcache: "Reading Shimcache",
    consoles: "Reading console text",
    clipboard: "Reading clipboard",
    sam: "Reading SAM hashes",
    lsa: "Reading LSA secrets",
    cached: "Reading cached domain hashes",
    suggest: "Suggesting a Volatility 2 profile",
    connscan: "Reading connections",
    filescan: "Reading files",
    timeliner: "Reading timeline",
    wndscan: "Reading windows",
    shellbags: "Reading shellbags",
  };
  const label = labels[job.kind] ?? job.kind;
  if (job.status === "running") return `${label}…`;
  if (job.status === "failed") return `${label} failed`;
  return `${label} finished`;
}
function jobLine(job: JobRecord | null) {
  if (!job) return "No analysis running.";
  const elapsed = job.elapsedMs != null ? ` ${Math.round(job.elapsedMs / 1000)}s` : "";
  const log = (job.log ?? "").trim().split(/\r?\n/).filter(Boolean).at(-1) ?? "";
  return `${job.status}${elapsed} ${log}`.trim();
}
