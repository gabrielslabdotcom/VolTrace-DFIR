mod ai;
mod annotate;
mod audit;
mod case;
mod coverage;
mod evidence;
mod export;
mod image;
mod link;
mod migrate;
mod paths;
mod capture;
mod resolve;
mod rules;
mod trace;
mod view;
mod when;

pub use ai::{
    export_trace_bundle, generate_narrative, latest_ai_report_path, latest_narrative,
    load_ai_config, preview_redaction, render_analyst_report, save_ai_config, test_ai_connection,
    AiClaim, AiCitation, AiError, AiNarrative, AiProviderConfig, AiRunRecord, EvidenceRef,
    GenerateNarrativeRequest, GenerateNarrativeResult, RedactionManifest, RedactionOptions,
    TheoryItem, AI_RUN_FORMAT_VERSION,
};
pub use audit::{AuditEvent, ThreadRevision};
pub use case::{
    address, AccountRow, Case, CaseError, ClipboardRow, CommandLineRow, ConnectionRow, ConsoleTextRow,
    DetectionRow, DllRow, OwnerRow, FileRow, FindingRow, ImageRecord, JobRecord, LdrModuleRow, ModuleRow, PersistenceRow,
    ProcessRow, Snapshot, TimelineRow, VadRow, WindowRow,
};
pub use coverage::{CaseLock, CaseStatus, Coverage, DatasetRun, TraceState};
pub use evidence::{
    assertion_id, make_observation_id, AnalysisRun, Observation, SourceArtifact, PARSER_VERSION,
    RULESET_VERSION,
};
pub use export::{
    export_case_bundle, verify_export_bundle, ExportManifest, ExportReceipt, ExportResult,
    VerifyResult,
};
pub use image::{inspect_raw, RawImage};
pub use image::ImageError;
pub use link::{has_exited, ProcessIndex, ProcessLink};
pub use paths::{adopt_shared_settings, data_dir, earlier_volatility, symbol_dirs};
pub use rules::{normalize_path, Flag};
pub use view::{Hits, MemoryHit, MemoryHits, ViewCell, ViewExport, ViewRow};
pub use when::{from_epoch, normalize as normalize_time};
pub use migrate::{CASE_FORMAT_CURRENT, USER_VERSION};
pub use capture::{read_pipes, Captured};
pub use resolve::{resolve_evidence, EvidenceRecord};
pub use trace::{
    app_version, build_and_persist, build_case_brief, build_trace_graph, detect_gaps,
    expand_thread_from_seed, load_case_brief, load_trace_graph, render_deterministic_report,
    CaseBrief, EvidenceThread, EvidenceThreadInput, EvidenceThreadStep, GapHint, TraceEdge,
    TraceGraph, TraceNode, CASE_BRIEF_FORMAT_VERSION, CASE_FORMAT, TRACE_GRAPH_FORMAT_VERSION,
};
