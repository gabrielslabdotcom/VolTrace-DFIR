import type { Coverage, Snapshot } from "../api";

export type ViewId =
  | "overview" | "processes" | "consoles" | "windows" | "network" | "injections" | "tampering" | "loader" | "modules"
  | "files" | "persistence" | "history" | "shellbags" | "clipboard" | "accounts" | "timeline" | "trace"
  | "threads" | "report" | "search";

export type NavItem = { id: ViewId; label: string; datasets: string[] };

export const NAV: { group: string; items: NavItem[] }[] = [
  { group: "", items: [{ id: "overview", label: "Overview", datasets: [] }] },
  {
    group: "Execution",
    items: [
      { id: "processes", label: "Processes", datasets: ["processes", "psxview", "cmdline", "owners"] },
      { id: "consoles", label: "Console text", datasets: ["consoles"] },
      { id: "windows", label: "Windows", datasets: ["wndscan"] },
    ],
  },
  { group: "Network", items: [{ id: "network", label: "Connections", datasets: ["network"] }] },
  {
    group: "Memory",
    items: [
      { id: "injections", label: "Injections", datasets: ["injections"] },
      { id: "tampering", label: "Tampering", datasets: ["masquerade", "ghosting", "hollowing", "threads", "etwpatch", "svcdiff", "drivermodule"] },
      { id: "loader", label: "Loader", datasets: ["ldrmodules"] },
      { id: "modules", label: "Kernel modules", datasets: ["modules"] },
      { id: "files", label: "Files", datasets: ["filescan"] },
    ],
  },
  { group: "Persistence", items: [{ id: "persistence", label: "Autostart", datasets: ["services", "tasks", "runkeys"] }] },
  {
    group: "User activity",
    items: [
      { id: "history", label: "Program history", datasets: ["userassist", "shimcache", "amcache"] },
      { id: "shellbags", label: "Shellbags", datasets: ["shellbags"] },
      { id: "clipboard", label: "Clipboard", datasets: ["clipboard"] },
      { id: "accounts", label: "Accounts", datasets: ["sam", "lsa", "cached"] },
    ],
  },
  { group: "Timeline", items: [{ id: "timeline", label: "Timeline", datasets: [] }] },
  {
    group: "Investigation",
    items: [
      { id: "trace", label: "Trace", datasets: [] },
      { id: "threads", label: "Threads", datasets: [] },
      { id: "report", label: "Report", datasets: [] },
    ],
  },
];

/** Dataset key, its name, and the job that fills it. */
export const DATASETS: Record<string, { label: string; job: string }> = {
  processes: { label: "Processes", job: "processes" },
  psxview: { label: "Hidden process scan", job: "processes" },
  cmdline: { label: "Command lines", job: "cmdline" },
  network: { label: "Connections", job: "network" },
  injections: { label: "Injections", job: "injections" },
  ldrmodules: { label: "Loader lists", job: "ldrmodules" },
  modules: { label: "Kernel modules", job: "modules" },
  dlls: { label: "DLLs", job: "dlls" },
  services: { label: "Services", job: "persistence" },
  tasks: { label: "Scheduled tasks", job: "persistence" },
  runkeys: { label: "Run keys", job: "persistence" },
  userassist: { label: "UserAssist", job: "persistence" },
  shimcache: { label: "Shimcache", job: "persistence" },
  shellbags: { label: "Shellbags", job: "shellbags" },
  consoles: { label: "Console text", job: "consoles" },
  clipboard: { label: "Clipboard", job: "clipboard" },
  sam: { label: "SAM hashes", job: "sam" },
  lsa: { label: "LSA secrets", job: "lsa" },
  cached: { label: "Cached domain hashes", job: "cached" },
  filescan: { label: "Files", job: "filescan" },
  timeliner: { label: "Timeliner", job: "timeliner" },
  wndscan: { label: "Windows", job: "wndscan" },
  masquerade: { label: "Disguised programs", job: "tampering" },
  ghosting: { label: "Deleted program files", job: "tampering" },
  hollowing: { label: "Replaced programs", job: "tampering" },
  threads: { label: "Suspicious threads", job: "threads" },
  etwpatch: { label: "Tampered logging", job: "logging" },
  svcdiff: { label: "Hidden services", job: "hidden" },
  drivermodule: { label: "Hidden drivers", job: "hidden" },
  amcache: { label: "Amcache", job: "amcache" },
  owners: { label: "Process owners", job: "owners" },
};

export type JobChoice = { id: string; label: string; about: string; vol2?: boolean; /** Not chosen for you, because it takes several minutes. */ slow?: boolean; /** Not chosen for you, because the results are credentials. */ secret?: boolean };

export const JOBS: JobChoice[] = [
  { id: "processes", label: "Processes", about: "Process list, hidden process scan and command lines" },
  { id: "network", label: "Connections", about: "Open, closed and listening sockets" },
  { id: "injections", label: "Injections", about: "Private executable memory, and memory ranges of those processes" },
  { id: "ldrmodules", label: "Loader lists", about: "DLLs missing from the loader's module lists" },
  { id: "persistence", label: "Autostart and program history", about: "Services, tasks, Run keys, UserAssist, Shimcache" },
  { id: "consoles", label: "Console text", about: "Commands and screen text from console windows" },
  { id: "dlls", label: "DLLs", about: "DLLs loaded in every process" },
  { id: "modules", label: "Kernel modules", about: "Loaded drivers" },
  { id: "owners", label: "Process owners", about: "The account each process runs as" },
  { id: "amcache", label: "Amcache", about: "Programs present on the computer, with SHA-1" },
  { id: "hidden", label: "Hidden services and drivers", about: "Missing from the lists Windows keeps" },
  { id: "tampering", label: "Process tampering", about: "Replaced, deleted and disguised programs", slow: true },
  { id: "threads", label: "Suspicious threads", about: "Threads that started in unexpected memory", slow: true },
  { id: "logging", label: "Tampered logging", about: "Event logging functions changed in memory", slow: true },
  { id: "filescan", label: "Files", about: "File objects in memory" },
  { id: "timeliner", label: "Timeliner", about: "Threads, unloaded drivers, links and file system events", slow: true },
  { id: "wndscan", label: "Windows", about: "Window titles" },
  { id: "sam", label: "SAM hashes", about: "Local account hashes", secret: true },
  { id: "lsa", label: "LSA secrets", about: "Stored service secrets", secret: true },
  { id: "cached", label: "Cached domain hashes", about: "Cached domain logons", secret: true },
  { id: "connscan", label: "Connections (Windows XP)", about: "Replaces the stored connections", vol2: true },
  { id: "shellbags", label: "Shellbags", about: "Folders opened in Explorer", vol2: true },
  { id: "clipboard", label: "Clipboard", about: "Copied text", vol2: true },
];

export const VOL2_PROFILES = ["WinXPSP2x86", "WinXPSP3x86", "Win7SP1x86", "Win7SP1x64", "Win10x64_14393"];

const OTHER_JOBS: Record<string, string> = {
  ingest: "Hash image",
  vadinfo: "Memory ranges",
  suggest: "Suggest a Volatility 2 profile",
  reprocess: "Re-read stored output",
};

export function jobLabel(kind: string): string {
  return DATASETS[kind]?.label ?? OTHER_JOBS[kind] ?? JOBS.find((job) => job.id === kind)?.label ?? kind;
}

export function coverageFor(snap: Snapshot | null, keys: string[]): Coverage[] {
  return keys.flatMap((key) => snap?.coverage.filter((item) => item.key === key) ?? []);
}

/** The worst news first: a failure must not hide behind a count. */
export function combinedStatus(items: Coverage[]): Coverage["status"] | "outdated" | "partly" {
  for (const status of ["running", "failed", "interrupted", "stopped"] as const) {
    if (items.some((item) => item.status === status)) return status;
  }
  const checked = items.filter((item) => item.status === "found" || item.status === "empty");
  if (!checked.length) return items.some((item) => item.status === "unsupported") ? "unsupported" : "not_run";
  if (items.some((item) => item.outdated)) return "outdated";
  // A count or "None" would be wrong while some of the checks have not run.
  // Owners only add a column, so the process list is complete without them.
  if (items.some((item) => !checked.includes(item) && item.key !== "owners")) return "partly";
  return checked.some((item) => item.status === "found") ? "found" : "empty";
}

export function statusText(item: Coverage): string {
  switch (item.status) {
    case "not_run": return "Not run";
    case "running": return "Running";
    case "found": return item.count.toLocaleString("en-US");
    case "empty": return "None found";
    case "interrupted": return "Interrupted";
    case "stopped": return "Stopped";
    case "unsupported": return "Not supported";
    default: return "Failed";
  }
}

export function vol2Blocked(snap: Snapshot | null, volatility2: string | null): string | null {
  const build = Number(snap?.image?.osBanner?.match(/NT build\s+(\d+)/i)?.[1] ?? 0);
  if (build > 14393) return `Volatility 2 has no profile for Windows build ${build}.`;
  if (!volatility2) return "Choose a Volatility 2 executable in Settings first.";
  if (!snap?.vol2Profile) return "Choose a Volatility 2 profile in Settings first.";
  return null;
}
