import { invoke } from "@tauri-apps/api/core";

export type Severity = "high" | "medium" | "low" | "info";

/** Why the backend marked a row. `info` flags are facts, not suspicion. */
export type Flag = { label: string; severity: Severity; reason: string; weight: number };

/** The process a row belongs to. "candidate" means the match is uncertain. */
export type ProcessLink = { id: string; confidence: "direct" | "candidate"; note?: string | null };

export type CoverageStatus = "not_run" | "running" | "found" | "empty" | "failed" | "interrupted" | "stopped" | "unsupported";

/** What the chosen Volatility 3 can do. */
export type VolatilityCheck = { version: string; /** The tested version, when this is a different one. */ tested: string | null; features: { label: string; available: boolean; note: string | null }[] };

export type Coverage = {
  key: string;
  status: CoverageStatus;
  count: number;
  earlierRows: boolean;
  outdated: boolean;
  plugin: string | null;
  toolVersion: string | null;
  runId: number | null;
  lastRunAt: string | null;
  elapsedMs: number | null;
};

export type MemoryHit = { pid: number | null; process: string | null; title: string; detail: string; link: ProcessLink | null };
type Hits = { total: number; rows: MemoryHit[] };
export type MemoryHits = { dlls: Hits; ranges: Hits };

/** A table as it is on screen, ready to save. */
export type ViewExport = {
  view: string;
  filter: string;
  revision: string;
  header: string[];
  rows: { cells: (string | number | null)[]; dataset: string | null; evidenceId: string | null; link: ProcessLink | null }[];
};

export type TraceState = { state: "missing" | "current" | "stale"; newerRuns: number; reason: string | null };

export type CaseStatus = {
  revision: string;
  busy: boolean;
  running: JobRecord | null;
  trace: TraceState;
  lastError: string | null;
};

export type ImageRecord = {
  id: number;
  path: string;
  transport: string;
  sshHost: string | null;
  size: number;
  sha256: string;
  osBanner: string | null;
  acquiredAt: string | null;
};

export type JobRecord = {
  id: number;
  kind: string;
  status: string;
  command: string | null;
  log: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  elapsedMs: number | null;
};

export type ProcessRow = {
  pid: number | null;
  ppid: number | null;
  name: string | null;
  offset: string | null;
  threads: number | null;
  handles: number | null;
  session: number | null;
  wow64: boolean | null;
  createTime: string | null;
  exitTime: string | null;
  source: string | null;
  rawJson: string | null;
  hidden: boolean;
  observationId: string | null;
  rowId: number | null;
  flags: Flag[];
  score: number;
  commandLine: string | null;
  exePath: string | null;
  parentId: string | null;
  owner: OwnerRow | null;
  /** Amcache's hash for a file at the same path. */
  amcacheSha1: string | null;
};

/** The account a process runs as. */
export type OwnerRow = { sid: string; name: string | null; integrity: string | null };

export type ConnectionRow = {
  proto: string | null;
  localAddr: string | null;
  localPort: number | null;
  foreignAddr: string | null;
  foreignPort: number | null;
  state: string | null;
  pid: number | null;
  owner: string | null;
  created: string | null;
  offset: string | null;
  source: string | null;
  rawJson: string | null;
  observationId: string | null;
  rowId: number | null;
  link: ProcessLink | null;
  scope: string | null;
};

export type FindingRow = {
  pid: number | null;
  process: string | null;
  startVpn: string | null;
  endVpn: string | null;
  tag: string | null;
  protection: string | null;
  preview: string | null;
  source: string | null;
  rawJson: string | null;
  disasm: string | null;
  notes: string | null;
  observationId: string | null;
  rowId: number | null;
  link: ProcessLink | null;
  flags: Flag[];
};

export type CommandLineRow = {
  pid: number | null;
  process: string | null;
  args: string | null;
  source: string | null;
  rawJson: string | null;
  rowId: number | null;
  link: ProcessLink | null;
};

export type ModuleRow = {
  offset: string | null;
  base: string | null;
  size: number | null;
  name: string | null;
  path: string | null;
  loadTime: string | null;
  source: string | null;
  rawJson: string | null;
  rowId: number | null;
};

export type DllRow = {
  pid: number | null;
  process: string | null;
  base: string | null;
  size: number | null;
  name: string | null;
  path: string | null;
  loadTime: string | null;
  source: string | null;
  rawJson: string | null;
  rowId: number | null;
};

export type TimelineRow = {
  at: string;
  kind: string;
  summary: string;
  pid: number | null;
  source: string | null;
  sortAt: string | null;
  meaning: string | null;
  processId: string | null;
};

export type PersistenceRow = {
  kind: string;
  name: string | null;
  detail: string | null;
  path: string | null;
  pid: number | null;
  at: string | null;
  source: string | null;
  rawJson: string | null;
  atMeaning: string | null;
  /** Set for Amcache rows only. */
  sha1: string | null;
  amcacheSha1: string | null;
  observationId: string | null;
  rowId: number | null;
  link: ProcessLink | null;
};

export type ConsoleTextRow = {
  pid: number | null;
  process: string | null;
  kind: string;
  text: string;
  source: string | null;
  observationId: string | null;
  link: ProcessLink | null;
};

export type ClipboardRow = {
  session: string | null;
  format: string | null;
  text: string;
  source: string | null;
};

export type AccountRow = {
  kind: string;
  name: string | null;
  detail: string | null;
  value: string | null;
  source: string | null;
};

export type FileRow = {
  name: string | null;
  offset: string | null;
  source: string | null;
  observationId: string | null;
};

export type WindowRow = {
  title: string | null;
  process: string | null;
  pid: number | null;
  offset: string | null;
  source: string | null;
  link: ProcessLink | null;
};

export type LdrModuleRow = {
  pid: number | null;
  process: string | null;
  base: string | null;
  inLoad: boolean | null;
  inInit: boolean | null;
  inMem: boolean | null;
  mappedPath: string | null;
  source: string | null;
  rawJson: string | null;
  observationId: string | null;
  rowId: number | null;
  link: ProcessLink | null;
  flags: Flag[];
};

export type DetectionRow = {
  kind: string;
  finding: string;
  pid: number | null;
  name: string | null;
  address: string | null;
  path: string | null;
  detail: string | null;
  source: string | null;
  rawJson: string | null;
  observationId: string | null;
  rowId: number | null;
  link: ProcessLink | null;
  flags: Flag[];
};

export type VadRow = {
  pid: number | null;
  process: string | null;
  offset: string | null;
  startVpn: string | null;
  endVpn: string | null;
  tag: string | null;
  protection: string | null;
  privateMemory: boolean | null;
  parent: string | null;
  file: string | null;
  commitCharge: number | null;
  source: string | null;
  rawJson: string | null;
  rowId: number | null;
};

export type Snapshot = {
  dir: string;
  image: ImageRecord | null;
  jobs: JobRecord[];
  processes: ProcessRow[];
  connections: ConnectionRow[];
  findings: FindingRow[];
  commandLines: CommandLineRow[];
  modules: ModuleRow[];
  timeline: TimelineRow[];
  persistence: PersistenceRow[];
  consoleText: ConsoleTextRow[];
  clipboard: ClipboardRow[];
  accounts: AccountRow[];
  files: FileRow[];
  windows: WindowRow[];
  ldrModules: LdrModuleRow[];
  detections: DetectionRow[];
  hiddenScan: string | null;
  vol2Profile: string | null;
  coverage: Coverage[];
  vadPids: number[];
};

export type TraceNode = {
  id: string;
  kind: string;
  label: string;
  pid: number | null;
  score: number;
  badges: string[];
  detail: string;
  sourcePlugin?: string | null;
  sourceJobKind?: string | null;
  recordRef?: string | null;
  legacyId?: string | null;
  resolutionStatus?: string | null;
};

export type TraceEdge = {
  id: string;
  kind: string;
  from: string;
  to: string;
  label: string;
  score: number;
  derivation?: string | null;
  confidenceClass?: string | null;
  rulesetVersion?: string | null;
  matchDetail?: string | null;
};

export type TraceGraph = {
  traceGraphFormatVersion: number;
  generatedBy: string;
  generatedAt: string;
  graphHash: string;
  rulesetVersion?: string;
  imageSha256?: string;
  inputRunIds?: number[];
  notes?: string[];
  nodes: TraceNode[];
  edges: TraceEdge[];
};

export type GapHint = {
  id: string;
  message: string;
  suggestPlugin: string | null;
};

export type CaseBrief = {
  caseBriefFormatVersion: number;
  generatedBy: string;
  generatedAt: string;
  graphHash: string;
  imagePath: string | null;
  imageSha256: string | null;
  osBanner: string | null;
  jobsRun: string[];
  topNodes: TraceNode[];
  topEdges: TraceEdge[];
  gaps: GapHint[];
  processCount: number;
  connectionCount: number;
  findingCount: number;
  persistenceCount: number;
  consoleCount: number;
};

export type EvidenceThreadStep = {
  evidenceId: string;
  note: string | null;
  status: string;
};

export type EvidenceThread = {
  id: number;
  title: string;
  seedId: string;
  stepsJson: string;
  notes: string | null;
  createdAt: string;
  updatedAt: string;
  disposition: string | null;
};

export type EvidenceThreadInput = {
  title: string;
  seedId: string;
  steps: EvidenceThreadStep[];
  notes: string | null;
};

export type AiProviderConfig = {
  endpoint: string;
  model: string;
  apiKey: string | null;
  mode: string;
};

export type RedactionManifest = {
  createdAt: string;
  mode: string;
  endpoint: string;
  model: string;
  options: {
    includeConsoleExcerpts: boolean;
    includeAccounts: boolean;
    redactIps: boolean;
    redactUsernames: boolean;
    consoleMaxChars: number;
  };
  strippedFields: string[];
  tokenized: string[];
  payloadBytes: number;
  promptHash: string;
};

export type NarrativeSentence = {
  text: string;
  citations: string[];
};

export type EvidenceRef = {
  id: string;
  reason: string;
};

export type TheoryItem = {
  title: string;
  confidence: string;
  mitre: string | null;
  citations: string[];
  unverified: boolean;
  observedActivity?: string;
  supportingEvidence?: EvidenceRef[];
  nextSteps?: string[];
};

export type AiCitation = {
  observationId: string;
  fields: string[];
  excerptHash?: string | null;
};

export type AiClaim = {
  text: string;
  claimType: string;
  epistemicStatus: string;
  confidence: string;
  citations: AiCitation[];
  mitre?: string | null;
  droppedReason?: string | null;
};

export type AiNarrative = {
  aiRunFormatVersion: number;
  generatedBy: string;
  model: string;
  providerMode: string;
  createdAt: string;
  graphHash: string;
  rulesetVersion?: string;
  outcome?: string;
  claims?: AiClaim[];
  summary: NarrativeSentence[];
  theories: TheoryItem[];
  limitations: string[];
  droppedClaims?: string[];
  stale?: boolean;
};

export type GenerateNarrativeRequest = {
  useCloud: boolean;
  includeConsoleExcerpts: boolean;
  confirmRedaction: boolean;
  endpoint?: string | null;
  model?: string | null;
  apiKey?: string | null;
};

export type GenerateNarrativeResult = {
  narrative: AiNarrative;
  reportMarkdown: string;
  manifest: RedactionManifest;
  runId: number;
  reportPath: string;
};

export type ExportResult = {
  dest: string;
  manifestSha256: string;
  warnings: string[];
  receipt: {
    createdAt: string;
    appVersion: string;
    warnings: string[];
    outcome: string;
    dest: string;
  };
};

export type EvidenceRecord = {
  evidenceId: string;
  resolutionStatus: string;
  observation: {
    id: string;
    kind: string;
    locator: string;
    rowHash: string;
    canonicalJson: string;
    firstRunId: number | null;
    label: string | null;
    pid: number | null;
    createdAt: string;
  } | null;
  node: TraceNode | null;
  relatedEdges: TraceEdge[];
  sourceRun: {
    id: number;
    kind: string;
    plugin: string | null;
    command: string | null;
    outcome: string;
  } | null;
  sourceArtifact: {
    id: number;
    relativePath: string;
    sha256: string;
    role: string;
  } | null;
  tab: string | null;
  rowKey: string | null;
  citedFields: string[];
  derivationRationale: string | null;
  rawJson: string | null;
  stale: boolean;
  legacyId: string | null;
};

export type VerifyResult = {
  ok: boolean;
  missing: string[];
  changed: string[];
  unexpected: string[];
  manifestOk: boolean;
};

export const api = {
  casesDir: () => invoke<string>("cases_dir"),
  createCase: (parent: string, name: string) => invoke<string>("create_case", { parent, name }),
  revealPath: (path: string) => invoke<void>("reveal_path", { path }),
  snapshot: (dir: string) => invoke<Snapshot>("open_snapshot", { dir }),
  status: (dir: string) => invoke<CaseStatus>("case_status", { dir }),
  dismissError: (dir: string) => invoke<void>("dismiss_error", { dir }),
  rawRow: (dir: string, dataset: string, rowId: number) => invoke<string | null>("raw_row", { dir, dataset, rowId }),
  stopJob: (dir: string) => invoke<boolean>("stop_job", { dir }),
  reprocess: (dir: string) => invoke<void>("begin_reprocess", { dir }),
  ingestLocal: (dir: string, dump: string, replace: boolean) =>
    invoke<void>("begin_ingest_local", { dir, dump, replace }),
  analyze: (dir: string, kind: string) => invoke<void>("begin_analysis", { dir, kind }),
  analyzeMany: (dir: string, kinds: string[]) => invoke<void>("begin_analysis_many", { dir, kinds }),
  analyzePid: (dir: string, kind: string, pid: number) => invoke<void>("begin_analysis_pid", { dir, kind, pid }),
  exportCase: (dir: string) => invoke<ExportResult>("export_case", { dir }),
  verifyExport: (dir: string) => invoke<VerifyResult>("verify_export", { dir }),
  resolveEvidence: (dir: string, evidenceId: string) =>
    invoke<EvidenceRecord>("resolve_evidence_cmd", { dir, evidenceId }),
  getLatestNarrative: (dir: string) => invoke<AiNarrative | null>("get_latest_narrative", { dir }),
  processDlls: (dir: string, pid: number) => invoke<DllRow[]>("process_dlls", { dir, pid }),
  processVads: (dir: string, pid: number) => invoke<VadRow[]>("process_vads", { dir, pid }),
  searchMemory: (dir: string, query: string) => invoke<MemoryHits>("search_memory", { dir, query }),
  saveView: (dir: string, dest: string, view: ViewExport) => invoke<void>("save_view", { dir, dest, view }),
  launchCase: () => invoke<string | null>("launch_case"),
  volatilityPath: () => invoke<string | null>("volatility_path"),
  setVolatilityPath: (executable: string) => invoke<void>("set_volatility_path", { executable }),
  volatility2Path: () => invoke<string | null>("volatility2_path"),
  setVolatility2Path: (executable: string) => invoke<void>("set_volatility2_path", { executable }),
  setVol2Profile: (dir: string, profile: string) => invoke<void>("set_vol2_profile", { dir, profile }),
  checkVolatility: () => invoke<VolatilityCheck>("check_volatility"),
  findVolatility: () => invoke<string[]>("find_volatility"),
  appVersion: () => invoke<string>("get_app_version"),
  buildTraceGraph: (dir: string) => invoke<TraceGraph>("build_trace_graph", { dir }),
  getTraceGraph: (dir: string) => invoke<TraceGraph | null>("get_trace_graph", { dir }),
  getCaseBrief: (dir: string) => invoke<CaseBrief | null>("get_case_brief", { dir }),
  listEvidenceThreads: (dir: string) => invoke<EvidenceThread[]>("list_evidence_threads", { dir }),
  saveEvidenceThread: (dir: string, input: EvidenceThreadInput, id: number | null) =>
    invoke<EvidenceThread>("save_evidence_thread", { dir, input, id }),
  saveEvidenceThreadRevision: (
    dir: string,
    input: EvidenceThreadInput,
    id: number | null,
    disposition: string | null,
    rationale: string | null
  ) =>
    invoke<EvidenceThread>("save_evidence_thread_revision", {
      dir,
      input,
      id,
      disposition,
      rationale,
    }),
  deleteEvidenceThread: (dir: string, id: number) => invoke<void>("delete_evidence_thread", { dir, id }),
  startEvidenceThread: (dir: string, seedId: string, title?: string) =>
    invoke<EvidenceThread>("start_evidence_thread", { dir, seedId, title: title ?? null }),
  setAnalystLabel: (dir: string, label: string) => invoke<void>("set_analyst_label", { dir, label }),
  getAiConfig: () => invoke<AiProviderConfig>("get_ai_config"),
  hasAiKey: () => invoke<boolean>("has_ai_key"),
  setAiConfig: (config: AiProviderConfig) => invoke<void>("set_ai_config", { config }),
  testAi: (config?: AiProviderConfig) => invoke<string>("test_ai", { config: config ?? null }),
  previewAiRedaction: (dir: string, includeConsoleExcerpts: boolean) =>
    invoke<[unknown, RedactionManifest]>("preview_ai_redaction", { dir, includeConsoleExcerpts }),
  generateAiNarrative: (dir: string, request: GenerateNarrativeRequest) =>
    invoke<GenerateNarrativeResult>("generate_ai_narrative", { dir, request }),
  exportTrace: (dir: string) => invoke<ExportResult>("export_trace", { dir }),
};
