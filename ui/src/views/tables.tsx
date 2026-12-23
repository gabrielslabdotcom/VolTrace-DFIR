import type { ReactNode } from "react";
import type {
  AccountRow, ClipboardRow, ConnectionRow, DetectionRow, FileRow, FindingRow, Flag, LdrModuleRow, ModuleRow, OwnerRow, PersistenceRow,
  ProcessLink, ProcessRow, Snapshot, TimelineRow, ViewExport, WindowRow,
} from "../api";
import type { Cell, Column, Entry } from "../components/DataTable";
import { FlagChip, sentence, type Fact } from "../components/ui";
import type { ViewId } from "../lib/catalog";
import {
  clipboardRaw, clipboardShown, consoleBlocks, hashdumpLine, lsaDecoded, type ConsoleBlock,
} from "../lib/decode";
import { endpoint, fileName, readableCommand, time } from "../lib/format";

export type Facet<T> = { id: string; label: string; test: (row: T) => boolean };

export type TableSpec<T> = {
  view: ViewId;
  datasets: string[];
  /** Name used by the backend to return the untouched plugin row. */
  raw?: string;
  columns: Column<T>[];
  rows: (snap: Snapshot) => T[];
  key?: (row: T) => string | null;
  rowId?: (row: T) => number | null;
  /** Known values with no column. They can be searched, and are saved to CSV. */
  extra?: [label: string, value: (row: T) => Cell][];
  /** The plugin result a row came from, when there are several. */
  dataset?: (row: T) => string | null;
  /** The first facet is the default. */
  facets?: Facet<T>[];
  sort?: { key: string; down: boolean };
  link?: (row: T) => ProcessLink | null;
  flags?: (row: T) => Flag[];
  title: (row: T) => string;
  /** One line for lists of related evidence. */
  summary: (row: T) => string;
  facts: (row: T) => Fact[];
  body?: (row: T) => ReactNode;
};

const yesNo = (value: boolean | null) => (value == null ? null : value ? "Yes" : "No");
const RANK = { high: 3, medium: 2, low: 1, info: 0 };
/** Worst flag first, and a count of the rest so none is cut off unseen. */
const topFlag = (flags: Flag[]) => {
  const [first, ...rest] = [...flags].sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  return first && (
    <span className="chips">
      <FlagChip flag={first} />
      {rest.length > 0 && <span className="more" title={rest.map((flag) => `${flag.label}: ${flag.reason}`).join("\n")}>+{rest.length}</span>}
    </span>
  );
};
const flagText = (flags: Flag[]) => flags.map((flag) => sentence(flag.label)).join(", ");
export const suspicious = (flags: Flag[]) => flags.some((flag) => flag.severity !== "info");
const everything = { id: "all", label: "All", test: () => true };
const source = (value: string | null) =>
  value === "volatility3" ? "Volatility 3" : value === "volatility2" ? "Volatility 2" : value;

function pid<T extends { pid: number | null }>(): Column<T> {
  return { key: "pid", label: "PID", width: "72px", value: (row) => row.pid, mono: true, numeric: true };
}

/** The table shows whole seconds. A saved file keeps the recorded time. */
const when = <T,>(key: string, label: string, get: (row: T) => string | null): Column<T> =>
  ({ key, label, width: "158px", value: (row) => time(get(row)), export: get, mono: true });

const account = (owner: OwnerRow | null | undefined) => owner && (owner.name ?? owner.sid);

const processes: TableSpec<ProcessRow> = {
  view: "processes", datasets: ["processes", "psxview", "cmdline", "owners"], raw: "processes",
  rows: (snap) => snap.processes, key: (row) => row.observationId, rowId: (row) => row.rowId, flags: (row) => row.flags,
  dataset: (row) => (row.hidden ? "psxview" : "processes"),
  extra: [
    ["Program", (row) => row.exePath], ["Account SID", (row) => row.owner?.sid], ["Integrity", (row) => row.owner?.integrity],
    ["SHA-1 in Amcache for this path", (row) => row.amcacheSha1], ["Session", (row) => row.session], ["Offset", (row) => row.offset],
  ],
  facets: [
    everything,
    { id: "flagged", label: "Flagged", test: (row) => suspicious(row.flags) },
    { id: "running", label: "Running", test: (row) => !row.exitTime },
    { id: "exited", label: "Exited", test: (row) => Boolean(row.exitTime) },
  ],
  columns: [
    { key: "name", label: "Name", width: "minmax(170px, 1.2fr)", value: (row) => row.name ?? "(no name)" },
    pid(),
    { key: "ppid", label: "Parent", width: "72px", value: (row) => row.ppid, mono: true, numeric: true },
    { key: "score", label: "Flags", width: "172px", value: (row) => row.score, export: (row) => flagText(row.flags), descending: true, render: (row) => topFlag(row.flags) },
    { key: "command", label: "Command line", width: "minmax(220px, 3fr)", value: (row) => readableCommand(row.commandLine), export: (row) => row.commandLine, mono: true },
    { key: "owner", label: "Runs as", width: "minmax(110px, 0.8fr)", value: (row) => account(row.owner) },
    when("started", "Started (UTC)", (row) => row.createTime),
    when("exited", "Exited (UTC)", (row) => row.exitTime),
  ],
  title: (row) => row.name ?? "(no name)",
  summary: (row) => `${row.name ?? "(no name)"} (${row.pid ?? "?"})`,
  facts: (row) => [
    ["PID", row.pid, "mono"], ["Parent PID", row.ppid, "mono"],
    ["Started (UTC)", time(row.createTime), "mono"], ["Exited (UTC)", time(row.exitTime), "mono"],
    ["Program", row.exePath, "mono"],
    ["Command line", readableCommand(row.commandLine) || (row.exitTime ? "Gone. The process had exited." : "Not in memory"),
      readableCommand(row.commandLine) ? "mono" : undefined],
    ["Runs as", account(row.owner)], ["Account SID", row.owner?.name ? row.owner.sid : null, "mono"], ["Integrity", row.owner?.integrity],
    ["SHA-1 in Amcache for this path", row.amcacheSha1, "mono"],
    ["Session", row.session, "mono"], ["Threads", row.threads, "mono"], ["Handles", row.handles, "mono"],
    ["32-bit on 64-bit", yesNo(row.wow64)], ["Offset", row.offset, "mono"],
  ],
};

const SCOPES: Record<string, string> = {
  listening: "Listening", loopback: "This computer", private: "Private network", public: "Public address", unknown: "No remote end",
};

const network: TableSpec<ConnectionRow> = {
  view: "network", datasets: ["network"], raw: "connections",
  rows: (snap) => snap.connections, key: (row) => row.observationId, rowId: (row) => row.rowId, link: (row) => row.link,
  extra: [["Offset", (row) => row.offset]],
  facets: [
    everything,
    { id: "public", label: "Public address", test: (row) => row.scope === "public" },
    { id: "private", label: "Private network", test: (row) => row.scope === "private" },
    { id: "listening", label: "Listening", test: (row) => row.scope === "listening" },
  ],
  columns: [
    { key: "owner", label: "Process", width: "minmax(130px, 1fr)", value: (row) => row.owner },
    pid(),
    { key: "proto", label: "Protocol", width: "82px", value: (row) => row.proto },
    { key: "local", label: "Local", width: "minmax(170px, 1.3fr)", value: (row) => endpoint(row.localAddr, row.localPort), mono: true },
    { key: "remote", label: "Remote", width: "minmax(170px, 1.3fr)", value: (row) => endpoint(row.foreignAddr, row.foreignPort), mono: true },
    { key: "state", label: "State", width: "116px", value: (row) => row.state },
    { key: "scope", label: "Remote end", width: "126px", value: (row) => SCOPES[row.scope ?? ""] ?? "" },
    when("created", "Created (UTC)", (row) => row.created),
  ],
  title: (row) => endpoint(row.foreignAddr, row.foreignPort) || endpoint(row.localAddr, row.localPort),
  summary: (row) => row.scope === "listening"
    ? `Listening on ${endpoint(row.localAddr, row.localPort)}`
    : `${row.state ?? row.proto ?? "Socket"} ${endpoint(row.foreignAddr, row.foreignPort)}`,
  facts: (row) => [
    ["Protocol", row.proto], ["State", row.state], ["Remote end", SCOPES[row.scope ?? ""]],
    ["Local", endpoint(row.localAddr, row.localPort), "mono"], ["Remote", endpoint(row.foreignAddr, row.foreignPort), "mono"],
    ["PID", row.pid, "mono"], ["Owner", row.owner], ["Created (UTC)", time(row.created), "mono"], ["Offset", row.offset, "mono"],
  ],
};

const injections: TableSpec<FindingRow> = {
  view: "injections", datasets: ["injections"], raw: "findings",
  rows: (snap) => snap.findings, key: (row) => row.observationId, rowId: (row) => row.rowId,
  link: (row) => row.link, flags: (row) => row.flags,
  extra: [["Tag", (row) => row.tag], ["Notes", (row) => row.notes], ["First bytes", (row) => row.preview], ["Disassembly", (row) => row.disasm]],
  columns: [
    { key: "process", label: "Process", width: "minmax(140px, 1fr)", value: (row) => row.process },
    pid(),
    { key: "start", label: "Start", width: "150px", value: (row) => row.startVpn, mono: true },
    { key: "end", label: "End", width: "150px", value: (row) => row.endVpn, mono: true },
    { key: "protection", label: "Protection", width: "minmax(200px, 1.2fr)", value: (row) => row.protection, mono: true },
    { key: "why", label: "Why it matters", width: "minmax(260px, 3fr)", value: (row) => row.flags.map((flag) => flag.reason).join(". ") },
  ],
  title: (row) => `${row.process ?? "Unknown"} at ${row.startVpn ?? "?"}`,
  summary: (row) => `${row.startVpn ?? "?"} ${row.protection ?? ""}`,
  facts: (row) => [
    ["Process", row.process], ["PID", row.pid, "mono"], ["Start", row.startVpn, "mono"], ["End", row.endVpn, "mono"],
    ["Protection", row.protection, "mono"], ["Tag", row.tag, "mono"], ["Notes", row.notes],
  ],
  body: (row) => (
    <>
      {row.preview && <><h4>First bytes</h4><pre>{row.preview}</pre></>}
      {row.disasm && <><h4>Disassembly</h4><pre>{row.disasm}</pre></>}
    </>
  ),
};

const TAMPERING: Record<string, string> = {
  masquerade: "Disguised program", ghosting: "Deleted program file", hollowing: "Replaced program", threads: "Suspicious thread",
  etwpatch: "Tampered logging", svcdiff: "Hidden service", drivermodule: "Hidden driver",
};

const tampering: TableSpec<DetectionRow> = {
  view: "tampering", datasets: Object.keys(TAMPERING), raw: "detections",
  rows: (snap) => snap.detections, key: (row) => row.observationId, rowId: (row) => row.rowId,
  link: (row) => row.link, flags: (row) => row.flags,
  dataset: (row) => row.kind,
  facets: [
    everything,
    { id: "process", label: "Processes", test: (row) => !["svcdiff", "drivermodule"].includes(row.kind) },
    { id: "system", label: "Services and drivers", test: (row) => ["svcdiff", "drivermodule"].includes(row.kind) },
  ],
  columns: [
    { key: "kind", label: "Type", width: "158px", value: (row) => TAMPERING[row.kind] ?? row.kind },
    { key: "name", label: "Name", width: "minmax(130px, 1fr)", value: (row) => row.name },
    pid(),
    { key: "flags", label: "Flags", width: "130px", value: (row) => flagText(row.flags) || "Known to be normal", render: (row) => topFlag(row.flags) || "Known normal" },
    { key: "detail", label: "What was found", width: "minmax(260px, 3fr)", value: (row) => row.detail },
    { key: "path", label: "File", width: "minmax(200px, 2fr)", value: (row) => row.path, mono: true },
    { key: "address", label: "Address", width: "150px", value: (row) => row.address, mono: true },
  ],
  title: (row) => row.name ?? "(no name)",
  summary: (row) => `${TAMPERING[row.kind] ?? row.kind}: ${row.detail ?? row.path ?? ""}`,
  facts: (row) => [
    ["Type", TAMPERING[row.kind] ?? row.kind], ["Name", row.name], ["PID", row.pid, "mono"], ["What was found", row.detail],
    [row.kind === "masquerade" ? "Program Windows started" : "File", row.path, "mono"], ["Address", row.address, "mono"],
  ],
};

const loader: TableSpec<LdrModuleRow> = {
  view: "loader", datasets: ["ldrmodules"], raw: "ldr_modules",
  rows: (snap) => snap.ldrModules, key: (row) => row.observationId, rowId: (row) => row.rowId,
  link: (row) => row.link, flags: (row) => row.flags,
  facets: [{ id: "flagged", label: "Flagged", test: (row) => suspicious(row.flags) }, everything],
  columns: [
    { key: "process", label: "Process", width: "minmax(130px, 1fr)", value: (row) => row.process },
    pid(),
    { key: "path", label: "Mapped file", width: "minmax(240px, 3fr)", value: (row) => row.mappedPath, mono: true },
    { key: "load", label: "Load list", width: "84px", value: (row) => yesNo(row.inLoad) },
    { key: "init", label: "Init list", width: "84px", value: (row) => yesNo(row.inInit) },
    { key: "mem", label: "Memory list", width: "102px", value: (row) => yesNo(row.inMem) },
    { key: "flags", label: "Flags", width: "110px", value: (row) => flagText(row.flags), render: (row) => topFlag(row.flags) },
    { key: "base", label: "Base", width: "150px", value: (row) => row.base, mono: true },
  ],
  title: (row) => (row.mappedPath ? fileName(row.mappedPath) : `Module with no file at ${row.base ?? "?"}`),
  summary: (row) => row.mappedPath ?? `No file at ${row.base ?? "?"}`,
  facts: (row) => [
    ["Process", row.process], ["PID", row.pid, "mono"], ["Mapped file", row.mappedPath ?? "None", "mono"], ["Base", row.base, "mono"],
    ["In load list", yesNo(row.inLoad)], ["In init list", yesNo(row.inInit)], ["In memory list", yesNo(row.inMem)],
  ],
};

const modules: TableSpec<ModuleRow> = {
  view: "modules", datasets: ["modules"], raw: "modules", rows: (snap) => snap.modules, rowId: (row) => row.rowId,
  extra: [["Loaded (UTC)", (row) => row.loadTime], ["Offset", (row) => row.offset]],
  columns: [
    { key: "name", label: "Name", width: "minmax(150px, 1fr)", value: (row) => row.name },
    { key: "base", label: "Base", width: "170px", value: (row) => row.base, mono: true },
    { key: "size", label: "Size", width: "100px", value: (row) => row.size, mono: true, numeric: true, descending: true },
    { key: "path", label: "Path", width: "minmax(260px, 3fr)", value: (row) => row.path, mono: true },
  ],
  title: (row) => row.name ?? "(no name)", summary: (row) => row.path ?? row.name ?? "",
  facts: (row) => [
    ["Path", row.path, "mono"], ["Base", row.base, "mono"], ["Size", row.size, "mono"],
    ["Loaded (UTC)", time(row.loadTime), "mono"], ["Offset", row.offset, "mono"],
  ],
};

const KINDS: Record<string, string> = {
  service: "Service", task: "Scheduled task", run: "Run key", userassist: "UserAssist", shimcache: "Shimcache", amcache: "Amcache", shellbag: "Shellbag",
};

const SOURCES: Record<string, string> = { service: "services", task: "tasks", run: "runkeys", shellbag: "shellbags" };

function autostart(view: ViewId, datasets: string[], kinds: string[]): TableSpec<PersistenceRow> {
  const many = kinds.length > 1;
  return {
    view, datasets, raw: "persistence",
    rows: (snap) => snap.persistence.filter((row) => kinds.includes(row.kind)),
    key: (row) => row.observationId, rowId: (row) => row.rowId, link: (row) => row.link,
    dataset: (row) => SOURCES[row.kind] ?? row.kind,
    extra: [["PID", (row) => row.pid], ["SHA-1", (row) => row.sha1], ["SHA-1 in Amcache for this path", (row) => row.amcacheSha1]],
    facets: many
      ? [everything, ...kinds.map((kind) => ({ id: kind, label: KINDS[kind], test: (row: PersistenceRow) => row.kind === kind }))]
      : undefined,
    columns: [
      ...(many ? [{ key: "kind", label: "Type", width: "120px", value: (row: PersistenceRow) => KINDS[row.kind] ?? row.kind }] : []),
      { key: "name", label: "Name", width: "minmax(150px, 1.2fr)", value: (row) => row.name },
      { key: "path", label: "Path", width: "minmax(220px, 2.4fr)", value: (row) => row.path, mono: true },
      { key: "detail", label: "Detail", width: "minmax(170px, 1.6fr)", value: (row) => row.detail },
      { ...when<PersistenceRow>("at", "Time (UTC)", (row) => row.at), descending: true },
      { key: "meaning", label: "What the time means", width: "150px", value: (row) => (row.at ? row.atMeaning : null) },
    ],
    title: (row) => row.name ?? row.path ?? "(no name)",
    summary: (row) => `${KINDS[row.kind] ?? row.kind}: ${row.name ?? row.path ?? ""}`,
    facts: (row) => [
      ["Type", KINDS[row.kind] ?? row.kind], ["Path", row.path, "mono"], ["Detail", row.detail], ["PID", row.pid, "mono"],
      ["Time (UTC)", time(row.at), "mono"], ["What the time means", row.at ? row.atMeaning ?? "Not recorded" : null],
      ["SHA-1", row.sha1, "mono"], ["SHA-1 in Amcache for this path", row.amcacheSha1, "mono"],
    ],
    body: (row) => row.kind === "amcache" && <p className="hint">Amcache shows that the file was present. It does not prove that it ran.</p>,
  };
}

const consoles: TableSpec<ConsoleBlock> = {
  view: "consoles", datasets: ["consoles"], rows: (snap) => consoleBlocks(snap.consoleText),
  key: ({ first }) => first.observationId, link: ({ first }) => first.link,
  columns: [
    { key: "process", label: "Process", width: "minmax(140px, 1fr)", value: ({ first }) => first.process },
    { ...pid<ConsoleBlock["first"]>(), value: ({ first }: ConsoleBlock) => first.pid } as Column<ConsoleBlock>,
    { key: "lines", label: "Lines", width: "76px", value: ({ text }) => text.split("\n").length, numeric: true, mono: true, descending: true },
    { key: "text", label: "Text", width: "minmax(320px, 5fr)", value: ({ text }) => text.replace(/\s+/g, " ").slice(0, 400), export: ({ text }) => text, mono: true },
  ],
  title: ({ first }) => first.process ?? "Console", summary: ({ text }) => text.replace(/\s+/g, " ").slice(0, 160),
  facts: ({ first }) => [["Process", first.process], ["PID", first.pid, "mono"]],
  body: ({ text }) => <><h4>Text</h4><pre>{text}</pre></>,
};

const windows: TableSpec<WindowRow> = {
  view: "windows", datasets: ["wndscan"], rows: (snap) => snap.windows, link: (row) => row.link,
  columns: [
    { key: "title", label: "Title", width: "minmax(260px, 3fr)", value: (row) => row.title },
    { key: "process", label: "Process", width: "minmax(140px, 1fr)", value: (row) => row.process },
    pid(),
    { key: "offset", label: "Offset", width: "150px", value: (row) => row.offset, mono: true },
  ],
  title: (row) => row.title ?? "Untitled window", summary: (row) => row.title ?? "Untitled window",
  facts: (row) => [["Process", row.process], ["PID", row.pid, "mono"], ["Offset", row.offset, "mono"], ["Read by", source(row.source)]],
};

const files: TableSpec<FileRow> = {
  view: "files", datasets: ["filescan"], rows: (snap) => snap.files, key: (row) => row.observationId,
  columns: [
    { key: "file", label: "Name", width: "minmax(180px, 1fr)", value: (row) => (row.name ? fileName(row.name) : null) },
    { key: "path", label: "Path", width: "minmax(320px, 3fr)", value: (row) => row.name, mono: true },
    { key: "offset", label: "Offset", width: "160px", value: (row) => row.offset, mono: true },
  ],
  title: (row) => (row.name ? fileName(row.name) : "(no name)"), summary: (row) => row.name ?? "",
  facts: (row) => [["Path", row.name, "mono"], ["Offset", row.offset, "mono"], ["Read by", source(row.source)]],
};

const clipboard: TableSpec<ClipboardRow> = {
  view: "clipboard", datasets: ["clipboard"], rows: (snap) => snap.clipboard,
  extra: [["As stored", clipboardRaw]],
  columns: [
    { key: "text", label: "Text", width: "minmax(320px, 4fr)", value: clipboardShown },
    { key: "format", label: "Format", width: "180px", value: (row) => row.format },
    { key: "session", label: "Session", width: "100px", value: (row) => row.session, mono: true },
  ],
  title: () => "Clipboard entry", summary: clipboardShown,
  facts: (row) => [["Format", row.format], ["Session", row.session, "mono"], ["As stored", clipboardRaw(row), "mono"]],
  body: (row) => <><h4>Text</h4><pre>{clipboardShown(row)}</pre></>,
};

const ACCOUNTS: Record<string, string> = { sam: "SAM hash", lsa: "LSA secret", cached: "Cached domain hash" };

const accounts: TableSpec<AccountRow> = {
  view: "accounts", datasets: ["sam", "lsa", "cached"], rows: (snap) => snap.accounts, dataset: (row) => row.kind,
  extra: [["As stored", (row) => (lsaDecoded(row) ? row.value : null)], ["Hash line", hashdumpLine]],
  columns: [
    { key: "kind", label: "Type", width: "150px", value: (row) => ACCOUNTS[row.kind] ?? row.kind },
    { key: "name", label: "Name", width: "minmax(160px, 1fr)", value: (row) => row.name },
    { key: "detail", label: "Detail", width: "minmax(120px, 1fr)", value: (row) => row.detail },
    { key: "value", label: "Value", width: "minmax(280px, 3fr)", value: (row) => lsaDecoded(row) ?? row.value, mono: true },
  ],
  title: (row) => row.name ?? "Stored value", summary: (row) => row.name ?? "",
  facts: (row) => [
    ["Type", ACCOUNTS[row.kind] ?? row.kind], ["Detail", row.detail], ["Hash line", hashdumpLine(row), "mono"],
    ["Decoded", lsaDecoded(row), "mono"], ["Value", row.value, "mono"], ["Read by", source(row.source)],
  ],
};

const timeline: TableSpec<TimelineRow> = {
  // Events come from many plugins, so no single run can be named.
  view: "timeline", datasets: ["timeliner"], rows: (snap) => snap.timeline, dataset: () => null,
  extra: [["As recorded", (row) => (row.at !== row.sortAt ? row.at : null)]],
  link: (row) => (row.processId ? { id: row.processId, confidence: "direct" } : null),
  facets: [
    { id: "dated", label: "With a time", test: (row) => row.sortAt != null },
    { id: "undated", label: "No time", test: (row) => row.sortAt == null },
    everything,
  ],
  sort: { key: "at", down: true },
  columns: [
    { ...when<TimelineRow>("at", "Time (UTC)", (row) => row.sortAt), descending: true },
    { key: "meaning", label: "What happened", width: "170px", value: (row) => row.meaning },
    { key: "summary", label: "Event", width: "minmax(300px, 4fr)", value: (row) => row.summary },
    pid(),
    { key: "kind", label: "Type", width: "120px", value: (row) => row.kind },
    { key: "source", label: "Read by", width: "110px", value: (row) => source(row.source) },
  ],
  title: (row) => row.summary, summary: (row) => row.summary,
  facts: (row) => [
    ["Time (UTC)", time(row.sortAt) || "No time recorded", row.sortAt ? "mono" : undefined], ["What happened", row.meaning],
    ["As recorded", row.at !== row.sortAt ? row.at : null, "mono"], ["Type", row.kind], ["PID", row.pid, "mono"], ["Read by", source(row.source)],
  ],
};

// Each spec is typed on its own. The views below treat rows as opaque.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnySpec = TableSpec<any>;

export const TABLES: AnySpec[] = [
  processes, network, injections, tampering, loader, modules, files, consoles, windows,
  autostart("persistence", ["services", "tasks", "runkeys"], ["service", "task", "run"]),
  autostart("history", ["userassist", "shimcache", "amcache"], ["userassist", "shimcache", "amcache"]),
  autostart("shellbags", ["shellbags"], ["shellbag"]),
  clipboard, accounts, timeline,
];

export const tableFor = (view: ViewId) => TABLES.find((spec) => spec.view === view);

/** Evidence ids survive a re-run, so a selected row stays selected. */
export function entriesOf<T>(spec: TableSpec<T>, snap: Snapshot): Entry<T>[] {
  const seen = new Map<string, number>();
  return spec.rows(snap).map((row, index) => {
    const base = spec.key?.(row) ?? `${spec.view}:${spec.rowId?.(row) ?? index}`;
    const copies = seen.get(base) ?? 0;
    seen.set(base, copies + 1);
    return { id: copies ? `${base}#${copies}` : base, row };
  });
}

/** Rows as they are on screen, plus the values the table has no room for. */
export function viewRows(spec: AnySpec, entries: Entry<unknown>[]): Pick<ViewExport, "header" | "rows"> {
  const extra = spec.extra ?? [];
  return {
    header: [...spec.columns.map((column) => column.label), ...extra.map(([label]) => label)],
    rows: entries.map(({ row }) => ({
      cells: [...spec.columns.map((column) => (column.export ?? column.value)(row) ?? null), ...extra.map(([, value]) => value(row) ?? null)],
      dataset: spec.dataset ? spec.dataset(row) : spec.datasets[0],
      evidenceId: spec.key?.(row) ?? null,
      link: spec.link?.(row) ?? null,
    })),
  };
}

export type Place = { view: ViewId; id: string };
export type Related = Place & { text: string; candidate: boolean; note: string | null; flagged: boolean };

/** Everything the app can look up by evidence id, built once per snapshot. */
export type EvidenceIndex = {
  entries: Map<ViewId, Entry<unknown>[]>;
  byId: Map<string, { spec: AnySpec; row: unknown }>;
  related: Map<string, Related[]>;
};

export function buildIndex(snap: Snapshot | null): EvidenceIndex {
  const index: EvidenceIndex = { entries: new Map(), byId: new Map(), related: new Map() };
  if (!snap) return index;
  for (const spec of TABLES) {
    const entries = entriesOf(spec, snap);
    index.entries.set(spec.view, entries);
    for (const { id, row } of entries) {
      index.byId.set(id, { spec, row });
      const link = spec.view === "timeline" ? null : spec.link?.(row);
      if (!link) continue;
      const list = index.related.get(link.id) ?? [];
      list.push({
        view: spec.view, id, text: spec.summary(row), candidate: link.confidence === "candidate",
        note: link.note ?? null, flagged: suspicious(spec.flags?.(row) ?? []),
      });
      index.related.set(link.id, list);
    }
  }
  return index;
}

/** Parents first, then their children by start time. */
export function processTree(entries: Entry<ProcessRow>[], keep: (row: ProcessRow) => boolean): Entry<ProcessRow>[] {
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  const children = new Map<string, Entry<ProcessRow>[]>();
  const roots: Entry<ProcessRow>[] = [];
  for (const entry of entries) {
    const parent = entry.row.parentId;
    if (parent && parent !== entry.id && byId.has(parent)) {
      children.set(parent, [...(children.get(parent) ?? []), entry]);
    } else {
      roots.push(entry);
    }
  }
  const visible = new Set<string>();
  for (const entry of entries.filter((item) => keep(item.row))) {
    let at: Entry<ProcessRow> | undefined = entry;
    while (at && !visible.has(at.id)) {
      visible.add(at.id);
      at = at.row.parentId ? byId.get(at.row.parentId) : undefined;
    }
  }
  const out: Entry<ProcessRow>[] = [];
  const done = new Set<string>();
  const started = (entry: Entry<ProcessRow>) => entry.row.createTime ?? "";
  const walk = (list: Entry<ProcessRow>[], depth: number) => {
    for (const entry of [...list].sort((a, b) => started(a).localeCompare(started(b)))) {
      if (done.has(entry.id) || !visible.has(entry.id)) continue;
      done.add(entry.id);
      out.push({ ...entry, depth });
      walk(children.get(entry.id) ?? [], depth + 1);
    }
  };
  walk(roots, 0);
  walk(entries, 0); // Anything left is in a loop, which only damaged data has.
  return out;
}
