import { mockIPC } from "@tauri-apps/api/mocks";
import type { AiNarrative, CaseStatus, Coverage, Flag, ProcessLink, ProcessRow, Snapshot, TraceGraph } from "../api";
import { DATASETS } from "../lib/catalog";

/**
 * A made-up case for working on the UI in a browser: `npm run dev`, then
 * open `/?mock`. Add `&empty` for a new case, `&files=50000` for a large one, or
 * `&demo` for a finished case, as in the README and guide screenshots.
 */
export function install() {
  const params = new URLSearchParams(location.search);
  let snap = params.has("empty") ? emptyCase() : fullCase(Number(params.get("files") ?? 400));
  let graph: TraceGraph | null = params.has("empty") ? null : graphOf(snap);
  let trace: CaseStatus["trace"] = { state: graph ? "stale" : "missing", newerRuns: 1, reason: graph ? "Plugins have run since Trace was built." : null };
  if (params.has("demo")) {
    snap = { ...snap, coverage: snap.coverage.map(finished) };
    trace = { state: "current", newerRuns: 0, reason: null };
  }
  let revision = 1;
  let busyUntil = params.has("busy") ? Infinity : 0;
  let volatility = params.has("empty") || params.has("welcome") ? null : "/tools/volatility3/vol";
  let lastError: string | null = null;
  let threads: Record<string, unknown>[] = [];
  let narrative: AiNarrative | null = null;
  const job = (kind: string) => {
    busyUntil = Date.now() + 2500;
    snap = { ...snap, jobs: [...snap.jobs, { id: snap.jobs.length + 1, kind, status: "succeeded", command: `vol windows.${kind}`, log: "Finished", startedAt: new Date().toISOString(), finishedAt: null, elapsedMs: 2500 }] };
    window.setTimeout(() => { revision += 1; }, 2500);
  };
  const vads = [0x10000, 0x7ff00000, 0x100000].sort((a, b) => a - b).map((start, rowId) => ({
    rowId, pid: 4120, process: null, offset: null, startVpn: `0x${start.toString(16)}`, endVpn: null, tag: "VadS",
    protection: rowId ? "PAGE_READWRITE" : "PAGE_EXECUTE_READWRITE", privateMemory: true, parent: null, file: null, commitCharge: 1, source: "volatility3", rawJson: null,
  }));

  mockIPC((command, raw) => {
    const args = (raw ?? {}) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    switch (command) {
      case "launch_case": return params.has("welcome") ? null : snap.dir;
      case "cases_dir": return "/cases";
      case "create_case": return `/cases/${args.name}.voltrace`;
      case "volatility_path": return volatility;
      case "set_volatility_path": volatility = args.executable; return null;
      case "find_volatility": return params.has("found") ? ["/usr/local/bin/vol", "/Users/analyst/.local/bin/vol"] : [];
      case "volatility2_path": return null;
      case "get_latest_narrative": return narrative;
      case "generate_ai_narrative":
        narrative = report(graph?.graphHash ?? "");
        return { narrative, reportMarkdown: "", manifest: null, runId: 1, reportPath: `${snap.dir}/ai/report_20240301T100000Z.md` };
      case "check_volatility": return { version: "Volatility 3 2.28.2", tested: params.has("other") ? "Volatility 3 2.28.2" : null, features: [
        { label: "Processes", available: true, note: null },
        { label: "Account hashes and secrets", available: false, note: "Needs pycryptodome" },
        { label: "File system events in the timeline", available: false, note: "Needs yara-python" },
      ] };
      case "get_app_version": return "development";
      case "get_ai_config": return { endpoint: "http://127.0.0.1:11434/v1", model: "llama3.2", apiKey: null, mode: "local" };
      case "has_ai_key": return false;
      case "open_snapshot": return snap;
      case "case_status": {
        const busy = Date.now() < busyUntil;
        return { revision: `${revision}`, busy, running: busy ? snap.jobs[snap.jobs.length - 1] : null, trace, lastError } satisfies CaseStatus;
      }
      case "stop_job": busyUntil = 0; revision += 1; return true;
      case "dismiss_error": lastError = null; return null;
      case "get_trace_graph": return graph;
      case "build_trace_graph": graph = graphOf(snap); trace = { state: "current", newerRuns: 0, reason: null }; revision += 1; return graph;
      case "get_case_brief": return graph && { gaps: [{ id: "g", message: "The latest Scheduled tasks run did not finish.", suggestPlugin: "persistence" }] };
      case "list_evidence_threads": return threads;
      case "start_evidence_thread": {
        const made = { id: threads.length + 1, title: args.title, seedId: args.seedId, stepsJson: JSON.stringify(linked(graph, args.seedId)), notes: null, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), disposition: null };
        threads = [...threads, made];
        return made;
      }
      case "save_evidence_thread_revision":
        threads = threads.map((item) => (item.id === args.id ? { ...item, ...args.input, disposition: args.disposition, updatedAt: new Date().toISOString() } : item));
        return null;
      case "delete_evidence_thread": threads = threads.filter((item) => item.id !== args.id); return null;
      case "process_dlls": return ["ntdll.dll", "kernel32.dll"].map((name, rowId) => ({ rowId, pid: args.pid, name, base: "0x7ff8a0000000", path: `C:\\Windows\\System32\\${name}` }));
      case "process_vads": return args.pid === 4120 ? vads : [];
      case "search_memory": {
        const rows = [{ pid: 4120, process: "svchost.exe", title: "hook.dll", detail: "C:\\Users\\Public\\hook.dll at 0x7ff810000000", link: { id: "obs:p4120", confidence: "direct" } }]
          .filter((hit) => `${hit.title} ${hit.detail} ${hit.process} ${hit.pid}`.toLowerCase().includes(String(args.query).toLowerCase()));
        return { dlls: { total: rows.length, rows }, ranges: { total: 0, rows: [] } };
      }
      case "save_view": console.log("save_view", JSON.stringify(args)); return null;
      case "plugin:dialog|save": return "/reports/view.csv";
      case "raw_row": return JSON.stringify({ PID: 4120, ImageFileName: "svchost.exe", "Offset(V)": 24576 });
      case "resolve_evidence_cmd":
        return { evidenceId: args.evidenceId, resolutionStatus: "resolved", sourceRun: { id: 3, kind: "processes", plugin: "windows.pslist", command: null, outcome: "succeeded" }, sourceArtifact: { id: 3, relativePath: "jobs/3/pslist.stdout.json", sha256: "b".repeat(64), role: "stdout" }, rawJson: null };
      case "begin_analysis_many": job(args.kinds[0]); return null;
      case "begin_analysis_pid": case "begin_reprocess": job("reprocess"); return null;
      case "begin_ingest_local":
        if (snap.processes.length && !args.replace) lastError = "This is a different image. Confirm before replacing the evidence in this case.";
        else { snap = { ...snap, image: fullCase(1).image }; job("ingest"); }
        return null;
      case "export_case": return { dest: `${snap.dir}/export`, manifestSha256: "c".repeat(64), warnings: [], receipt: {} };
      case "verify_export": return { ok: true, missing: [], changed: [], unexpected: [], manifestOk: true };
      case "plugin:dialog|open": return "/images/other.raw";
      default: return null;
    }
  });
}

/** The seed, what is linked to it, and its parents, as the app collects them. */
function linked(graph: TraceGraph | null, seed: string) {
  const edges = graph?.edges ?? [];
  const near = edges.filter((edge) => edge.from === seed || edge.to === seed);
  const ids = [seed, ...near.map((edge) => (edge.from === seed ? edge.to : edge.from))];
  const parentOf = (id: string) => edges.find((edge) => edge.kind === "spawned" && edge.to === id)?.from;
  for (let at = parentOf(seed); at; at = parentOf(at)) ids.push(at);
  const uncertain = (id: string) => near.some((edge) => edge.confidenceClass === "candidate" && (edge.from === id || edge.to === id));
  return [...new Set(ids)].map((id) => ({ evidenceId: id, status: "active", note: id !== seed && uncertain(id) ? "Uncertain link" : null }));
}

/** A made-up report, written by hand. */
function report(graphHash: string): AiNarrative {
  return {
    aiRunFormatVersion: 1, generatedBy: "mock", model: "llama3.2", providerMode: "local", createdAt: new Date().toISOString(), graphHash, outcome: "provider_success",
    summary: [
      { text: "A program named svchost.exe ran from C:\\Users\\Public, which is not where Windows keeps it.", citations: ["obs:p4120"] },
      { text: "It was started by PowerShell and had an open connection to a public address.", citations: ["obs:p3988", "obs:c1"] },
    ],
    theories: [{
      title: "A program disguised as a Windows service host", confidence: "medium", mitre: "T1036.005", citations: ["obs:p4120"], unverified: true,
      observedActivity: "The program uses the name of a Windows component, runs from a shared folder and starts again through a Run key.",
      supportingEvidence: [
        { id: "obs:p4120", reason: "Runs from an unexpected folder" }, { id: "obs:r1", reason: "Starts the same file at sign-in" },
      ],
      nextSteps: ["Get the file from disk and compare its SHA-1 with the Amcache entry", "Look for the remote address in firewall and proxy logs"],
    }],
    limitations: ["Only the highest-scoring evidence was given to the model."],
  };
}

const flag = (label: string, severity: Flag["severity"], weight: number, reason: string): Flag => ({ label, severity, weight, reason });
const direct = (id: string): ProcessLink => ({ id, confidence: "direct" });
const hex = (value: number) => `0x${value.toString(16)}`;

function coverage(set: Record<string, Partial<Coverage>>): Coverage[] {
  return Object.keys(DATASETS).map((key) => ({
    key, status: "not_run", count: 0, earlierRows: false, outdated: false, runId: null,
    plugin: set[key] ? `windows.${key}` : null, toolVersion: set[key] ? "Volatility 3 2.28.0" : null,
    lastRunAt: set[key] ? new Date(Date.now() - 720_000).toISOString() : null, elapsedMs: set[key] ? 8400 : null,
    ...set[key],
  }));
}

const PLUGINS: Record<string, string> = {
  processes: "windows.pslist", psxview: "windows.malware.psxview", cmdline: "windows.cmdline", owners: "windows.getsids", network: "windows.netscan",
  injections: "windows.malware.malfind", ldrmodules: "windows.malware.ldrmodules", services: "windows.svcscan", tasks: "windows.registry.scheduled_tasks",
  runkeys: "windows.registry.printkey", userassist: "windows.registry.userassist", shimcache: "windows.shimcachemem", amcache: "windows.registry.amcache",
  consoles: "windows.consoles", filescan: "windows.filescan", masquerade: "windows.malware.pebmasquerade", ghosting: "windows.malware.processghosting",
  hollowing: "windows.malware.hollowprocesses", threads: "windows.malware.suspicious_threads", etwpatch: "windows.etwpatch",
  svcdiff: "windows.malware.svcdiff", drivermodule: "windows.malware.drivermodule",
};

/** The same rows, as if every plugin that ran had finished. */
function finished(item: Coverage, at: number): Coverage {
  if (item.key === "modules" || !PLUGINS[item.key]) return { ...item, status: "not_run", plugin: null, lastRunAt: null, elapsedMs: null };
  return {
    ...item, status: item.count ? "found" : "empty", earlierRows: false, outdated: false, plugin: PLUGINS[item.key], toolVersion: "Volatility 3 2.28.2",
    lastRunAt: new Date(Date.now() - 720_000).toISOString(), elapsedMs: 3200 + ((at * 2717) % 9000),
  };
}

function emptyCase(): Snapshot {
  return {
    dir: "/cases/new-case.voltrace", image: null, jobs: [], processes: [], connections: [], findings: [], commandLines: [], modules: [], timeline: [],
    persistence: [], consoleText: [], clipboard: [], accounts: [], files: [], windows: [], ldrModules: [], detections: [], hiddenScan: null, vol2Profile: null,
    coverage: coverage({}), vadPids: [],
  };
}

function fullCase(files: number): Snapshot {
  const process = (pid: number, name: string, parent: number | null, minute: number, extra: Partial<ProcessRow> = {}): ProcessRow => ({
    pid, ppid: parent, name, offset: hex(0xe000 + pid * 64), threads: 4, handles: null, session: 1, wow64: false,
    createTime: `2024-03-01T08:${String(minute).padStart(2, "0")}:00Z`, exitTime: null, source: "volatility3", rawJson: null, hidden: false,
    observationId: `obs:p${pid}`, rowId: pid, flags: [], score: 0, commandLine: `C:\\Windows\\System32\\${name}`, exePath: `C:\\Windows\\System32\\${name}`,
    parentId: parent ? `obs:p${parent}` : null, amcacheSha1: null,
    owner: pid < 2000 ? { sid: "S-1-5-18", name: "Local System", integrity: "System" } : { sid: "S-1-5-21-1004336348-1177238915-682003330-1001", name: "finance", integrity: "Medium" }, ...extra,
  });
  const processes = [
    process(4, "System", null, 0, { commandLine: null, exePath: null }),
    process(388, "smss.exe", 4, 1), process(560, "wininit.exe", 388, 1), process(640, "services.exe", 560, 1), process(660, "lsass.exe", 560, 1),
    ...Array.from({ length: 14 }, (_, at) => process(800 + at * 36, "svchost.exe", 640, 2, { commandLine: `C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Service${at}` })),
    process(2900, "explorer.exe", null, 5, { ppid: 2860, exePath: "C:\\Windows\\explorer.exe", commandLine: "C:\\Windows\\Explorer.EXE" }),
    process(3300, "WINWORD.EXE", 2900, 20, { exePath: "C:\\Program Files\\Microsoft Office\\WINWORD.EXE" }),
    process(3988, "powershell.exe", 3300, 24, {
      flags: [flag("NETWORK", "info", 0, "Connected to a public address")], commandLine: "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
    }),
    process(4120, "svchost.exe", 3988, 26, {
      score: 100, amcacheSha1: "0a4d55a8d778e5022fab701977c5d840bbc486d0", exePath: "C:\\Users\\Public\\svchost.exe", commandLine: "\"C:\\Users\\Public\\svchost.exe\" --silent",
      flags: [
        flag("REPLACED", "high", 35, "The process points to a different main program than the one Windows started, as when it was replaced"),
        flag("UNEXPECTED LOCATION", "high", 30, "svchost.exe normally runs from C:\\Windows\\System32, but this one ran from C:\\Users\\Public\\svchost.exe"),
        flag("INJECTION", "medium", 20, "Private memory that is both writable and executable. .NET, browsers and security tools do this too"),
        flag("UNUSUAL PATH", "medium", 15, "The program ran from a temporary or shared folder: C:\\Users\\Public\\svchost.exe"), flag("NETWORK", "info", 0, "Connected to a public address"),
      ],
    }),
    process(4308, "updater.exe", 4120, 31, { hidden: true, score: 40, commandLine: null, exePath: null, flags: [flag("HIDDEN", "high", 40, "Found by scanning memory but missing from the active process list, with no exit time")] }),
    process(4500, "cmd.exe", 3988, 33, { exitTime: "2024-03-01T08:34:10Z", commandLine: "Required memory at 0x20 is not valid (process exited?)", flags: [flag("EXITED", "info", 0, "The process had ended")] }),
  ];
  const evidence = { source: "volatility3", rawJson: null };
  return {
    ...emptyCase(), dir: "/cases/finance-laptop.voltrace",
    image: { id: 1, path: "/images/finance-laptop-2024-03-01.raw", transport: "local", sshHost: null, size: 17_179_869_184, sha256: "9f2c".repeat(16), osBanner: "Windows 10 or 11, 64-bit · NT build 19045 · system time 2024-03-01 09:12:44 UTC", acquiredAt: null },
    jobs: [
      { id: 1, kind: "processes", status: "succeeded", command: "vol windows.pslist", log: `${processes.length} processes`, startedAt: new Date().toISOString(), finishedAt: null, elapsedMs: 8400 },
      { id: 2, kind: "tasks", status: "failed", command: "vol windows.registry.scheduled_tasks", log: "Volatility 3 exited 1.\nA symbol table is missing.", startedAt: new Date().toISOString(), finishedAt: null, elapsedMs: 3100 },
    ],
    processes,
    connections: [
      { proto: "TCPv4", localAddr: "10.0.0.5", localPort: 50112, foreignAddr: "203.0.113.24", foreignPort: 443, state: "ESTABLISHED", pid: 4120, owner: "svchost.exe", created: "2024-03-01T08:27:04Z", offset: "0x1", observationId: "obs:c1", rowId: 1, link: direct("obs:p4120"), scope: "public", ...evidence },
      { proto: "TCPv6", localAddr: "::", localPort: 445, foreignAddr: "::", foreignPort: 0, state: "LISTENING", pid: 4, owner: "System", created: null, offset: "0x2", observationId: "obs:c2", rowId: 2, link: direct("obs:p4"), scope: "listening", ...evidence },
      { proto: "TCPv4", localAddr: "10.0.0.5", localPort: 50090, foreignAddr: "198.51.100.7", foreignPort: 80, state: "CLOSED", pid: 3988, owner: null, created: null, offset: "0x3", observationId: "obs:c3", rowId: 3, link: { id: "obs:p3988", confidence: "candidate", note: "The connection has no time, and this PID may have been reused." }, scope: "public", ...evidence },
    ],
    findings: [{ pid: 4120, process: "svchost.exe", startVpn: "0x10000", endVpn: "0x10fff", tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", preview: "fc 48 83 e4 f0 e8 c0 00  .H......\n00 00 41 51 41 50 52 51  ..AQAPRQ", disasm: "0x10000:\tcld\n0x10001:\tand\trsp, 0xfffffffffffffff0", notes: null, observationId: "obs:f1", rowId: 1, link: direct("obs:p4120"), flags: [flag("INJECTION", "medium", 20, "Private memory that is both writable and executable. .NET, browsers and security tools do this too")], ...evidence }],
    ldrModules: [
      { pid: 4120, process: "svchost.exe", base: "0x7ff810000000", inLoad: false, inInit: false, inMem: false, mappedPath: "\\Users\\Public\\hook.dll", observationId: "obs:l1", rowId: 1, link: direct("obs:p4120"), flags: [flag("LOADER", "medium", 15, "Mapped in memory but missing from all three module lists, as an unlinked DLL would be")], ...evidence },
      { pid: 4120, process: "svchost.exe", base: "0x7ff8a0000000", inLoad: true, inInit: true, inMem: true, mappedPath: "\\Windows\\System32\\ntdll.dll", observationId: "obs:l2", rowId: 2, link: direct("obs:p4120"), flags: [], ...evidence },
    ],
    detections: [
      { kind: "hollowing", finding: "base", pid: 4120, name: "svchost.exe", address: null, path: null, detail: "The ImageBaseAddress reported from the PEB (0x400000) does not match the process SectionBaseAddress (0x7ff6a0000000)", observationId: "obs:d1", rowId: 1, link: direct("obs:p4120"), flags: [flag("REPLACED", "high", 35, "The process points to a different main program than the one Windows started, as when it was replaced")], ...evidence },
      { kind: "threads", finding: "no_file", pid: 4120, name: "svchost.exe", address: "0x10000", path: null, detail: "Thread 4188 · This thread started execution in the VAD starting at base address (0x10000), which is not backed by a file", observationId: "obs:d2", rowId: 2, link: direct("obs:p4120"), flags: [flag("THREAD", "medium", 20, "A thread started in memory with no file behind it, as injected code does. Some script engines do this too")], ...evidence },
      { kind: "drivermodule", finding: "known", pid: null, name: "RAW", address: "0xe00812345678", path: null, detail: "\\FileSystem\\RAW · Volatility knows this driver to be normal", observationId: "obs:d3", rowId: 3, link: null, flags: [], ...evidence },
    ],
    persistence: [
      { kind: "amcache", name: "svchost.exe", detail: "File", path: "c:\\users\\public\\svchost.exe", pid: null, at: "2024-03-01T08:26:10Z", atMeaning: "Amcache entry written", sha1: "0a4d55a8d778e5022fab701977c5d840bbc486d0", amcacheSha1: null, observationId: "obs:r3", rowId: 3, link: null, ...evidence },
      { kind: "run", name: "Updater", detail: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", path: "C:\\Users\\Public\\svchost.exe", pid: null, at: "2024-03-01T08:28:00Z", atMeaning: "key last written", sha1: null, amcacheSha1: "0a4d55a8d778e5022fab701977c5d840bbc486d0", observationId: "obs:r1", rowId: 1, link: { id: "obs:p4120", confidence: "candidate", note: "Matched by path only." }, ...evidence },
      { kind: "service", name: "Dnscache", detail: "SERVICE_RUNNING, SERVICE_AUTO_START", path: "C:\\Windows\\System32\\svchost.exe", pid: 836, at: null, atMeaning: null, sha1: null, amcacheSha1: null, observationId: "obs:r2", rowId: 2, link: direct("obs:p836"), ...evidence },
    ],
    consoleText: [{ pid: 3988, process: "powershell.exe", kind: "console", text: "PS C:\\Users\\finance> whoami\nfinance-laptop\\finance\nPS C:\\Users\\finance> net user /domain", source: "volatility3", observationId: "obs:t1", link: direct("obs:p3988") }],
    files: Array.from({ length: files }, (_, at) => ({ name: `\\Device\\HarddiskVolume3\\Windows\\System32\\file${at}.dll`, offset: hex(0xbf000000 + ((at * 7919) % files) * 416), source: "volatility2", observationId: `obs:file${at}` })),
    timeline: [
      ...processes.map((row) => ({ at: row.createTime!, sortAt: row.createTime, kind: "process", meaning: "process started", summary: `${row.name} (${row.pid})`, pid: row.pid, source: "volatility3", processId: row.observationId })),
      { at: "", sortAt: null, kind: "injection", meaning: null, summary: "svchost.exe 0x10000", pid: 4120, source: "volatility3", processId: "obs:p4120" },
    ],
    coverage: coverage({
      processes: { status: "found", count: processes.length - 1, plugin: "windows.pslist" }, psxview: { status: "found", count: 1 }, cmdline: { status: "found", count: processes.length - 2 },
      network: { status: "found", count: 3 }, injections: { status: "found", count: 1 }, ldrmodules: { status: "found", count: 2 }, services: { status: "found", count: 1 }, runkeys: { status: "found", count: 1 },
      tasks: { status: "failed" }, hollowing: { status: "found", count: 1 }, masquerade: { status: "empty" }, ghosting: { status: "empty" }, threads: { status: "found", count: 1 }, svcdiff: { status: "unsupported" }, drivermodule: { status: "found", count: 1 }, amcache: { status: "found", count: 1 }, owners: { status: "found", count: processes.length - 1 }, userassist: { status: "empty" }, shimcache: { status: "empty", outdated: true }, consoles: { status: "stopped", count: 1, earlierRows: true }, modules: { status: "unsupported", count: 0 }, filescan: { status: "found", count: files },
    }),
    vadPids: [4120],
  };
}

function graphOf(snap: Snapshot): TraceGraph {
  const node = (id: string, kind: string, label: string, pid: number | null, score: number, badges: string[] = []) => ({ id, kind, label, pid, score, badges, detail: "" });
  const edge = (kind: string, from: string, to: string, confidenceClass = "direct") => ({ id: `${kind}:${from}:${to}`, kind, from, to, label: kind, score: 0, confidenceClass, matchDetail: null });
  return {
    traceGraphFormatVersion: 2, generatedBy: "mock", generatedAt: new Date().toISOString(), graphHash: `${Date.now()}`, notes: ["2 files with ordinary names are left out."],
    nodes: [
      ...snap.processes.map((row) => node(row.observationId!, "process", `${row.name} (${row.pid})`, row.pid, row.score, row.flags.map((item) => item.label))),
      ...snap.connections.map((row) => node(row.observationId!, "connection", `${row.foreignAddr}:${row.foreignPort}`, row.pid, 10)),
      ...snap.findings.map((row) => node(row.observationId!, "injection", row.startVpn!, row.pid, 20)),
      ...snap.persistence.map((row) => node(row.observationId!, "persistence", row.name!, row.pid, 5)),
    ],
    edges: [
      ...snap.processes.filter((row) => row.parentId).map((row) => edge("spawned", row.parentId!, row.observationId!)),
      ...[...snap.connections, ...snap.findings, ...snap.persistence].filter((row) => row.link).map((row) => edge("scope" in row ? "connected" : "kind" in row ? "touched_path" : "injected", row.link!.id, row.observationId!, row.link!.confidence)),
    ],
  };
}
