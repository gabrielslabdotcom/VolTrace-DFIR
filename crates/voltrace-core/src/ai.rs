//! Hybrid AI narration: local OpenAI-compatible by default, optional cloud with redaction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::case::{Case, CaseError};
use crate::trace::{
    app_version, load_case_brief, load_trace_graph, write_json, CaseBrief, EvidenceThread,
    EvidenceThreadStep, TraceGraph, TraceNode, TRACE_GRAPH_FORMAT_VERSION,
};

pub const AI_RUN_FORMAT_VERSION: u32 = 1;
pub const LOCAL_AI_ENDPOINT: &str = "http://127.0.0.1:11434/v1";
pub const CLOUD_AI_ENDPOINT: &str = "https://ollama.com/v1";
/// Default Ollama Cloud model (local tags like llama3.2 are not hosted on ollama.com).
pub const CLOUD_AI_MODEL: &str = "gpt-oss:120b";

#[derive(Debug, Error)]
pub enum AiError {
    #[error(transparent)]
    Case(#[from] CaseError),
    #[error("{0}")]
    Message(String),
    #[error("HTTP: {0}")]
    Http(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderConfig {
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    /// "local" or "cloud"
    pub mode: String,
}

impl Default for AiProviderConfig {
    fn default() -> Self {
        Self {
            endpoint: LOCAL_AI_ENDPOINT.into(),
            model: "llama3.2".into(),
            api_key: None,
            mode: "local".into(),
        }
    }
}

/// True only when the endpoint's host is this computer.
fn endpoint_looks_local(endpoint: &str) -> bool {
    let text = endpoint.trim().to_ascii_lowercase();
    if text.is_empty() {
        return true;
    }
    let rest = text.split_once("://").map_or(text.as_str(), |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(inner) => inner.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    };
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|address| address.is_loopback())
}

/// True when a request would send case data off this computer. A local Ollama
/// forwards models tagged `cloud` to its hosted service.
fn leaves_machine(config: &AiProviderConfig) -> bool {
    let model = config.model.trim().to_ascii_lowercase();
    !endpoint_looks_local(&config.endpoint) || model.ends_with("-cloud") || model.ends_with(":cloud")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionOptions {
    pub include_console_excerpts: bool,
    pub include_accounts: bool,
    pub redact_ips: bool,
    pub redact_usernames: bool,
    pub console_max_chars: usize,
}

impl Default for RedactionOptions {
    fn default() -> Self {
        Self {
            include_console_excerpts: false,
            include_accounts: false,
            redact_ips: true,
            redact_usernames: false,
            console_max_chars: 80,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionManifest {
    pub created_at: String,
    pub mode: String,
    pub endpoint: String,
    pub model: String,
    pub options: RedactionOptions,
    pub stripped_fields: Vec<String>,
    pub tokenized: Vec<String>,
    pub payload_bytes: usize,
    pub prompt_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarrativeSentence {
    pub text: String,
    pub citations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRef {
    pub id: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TheoryItem {
    pub title: String,
    pub confidence: String,
    pub mitre: Option<String>,
    pub citations: Vec<String>,
    pub unverified: bool,
    #[serde(default)]
    pub observed_activity: String,
    #[serde(default)]
    pub supporting_evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiCitation {
    pub observation_id: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiClaim {
    pub text: String,
    /// synthesis | hypothesis | recommendation
    pub claim_type: String,
    /// model_generated | deterministic_only | analyst_verified | rejected
    pub epistemic_status: String,
    pub confidence: String,
    pub citations: Vec<AiCitation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre: Option<String>,
    #[serde(default)]
    pub dropped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiNarrative {
    pub ai_run_format_version: u32,
    pub generated_by: String,
    pub model: String,
    pub provider_mode: String,
    pub created_at: String,
    pub graph_hash: String,
    #[serde(default)]
    pub ruleset_version: String,
    /// Explicit run outcome for UI (not the same as HTTP success).
    #[serde(default)]
    pub outcome: String,
    /// Model-generated synthesis claims (never presented as verified observations).
    #[serde(default)]
    pub claims: Vec<AiClaim>,
    pub summary: Vec<NarrativeSentence>,
    pub theories: Vec<TheoryItem>,
    pub limitations: Vec<String>,
    #[serde(default)]
    pub dropped_claims: Vec<String>,
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiRunRecord {
    pub id: i64,
    pub created_at: String,
    pub provider: String,
    pub model: String,
    pub redaction_level: String,
    pub prompt_hash: String,
    pub response_path: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateNarrativeRequest {
    pub use_cloud: bool,
    pub include_console_excerpts: bool,
    pub confirm_redaction: bool,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateNarrativeResult {
    pub narrative: AiNarrative,
    pub report_markdown: String,
    pub manifest: RedactionManifest,
    pub run_id: i64,
    pub report_path: String,
}

pub fn load_ai_config() -> AiProviderConfig {
    let dir = crate::paths::data_dir();
    let path = dir.join("ai.json");
    let mut cfg = if let Ok(text) = std::fs::read_to_string(&path) {
        serde_json::from_str(&text).unwrap_or_default()
    } else {
        AiProviderConfig::default()
    };
    if cfg.api_key.as_deref().unwrap_or("").is_empty() {
        if let Ok(key) = std::fs::read_to_string(dir.join("ai.key")) {
            let key = key.trim().to_string();
            if !key.is_empty() {
                cfg.api_key = Some(key);
            }
        }
    }
    cfg
}

pub fn save_ai_config(config: &AiProviderConfig) -> Result<(), AiError> {
    let dir = crate::paths::data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| AiError::Message(format!("ai config dir: {e}")))?;
    let path = dir.join("ai.json");
    // Never persist API keys in plaintext ai.json — session/request supplies the key.
    let mut sanitized = config.clone();
    if let Some(key) = sanitized.api_key.take() {
        if !key.is_empty() {
            let key_path = dir.join("ai.key");
            // Best-effort local key file with restrictive note; prefer OS keychain later.
            std::fs::write(&key_path, key).map_err(|e| AiError::Message(format!("write ai.key: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
        }
    } else {
        // Keep existing key file if present
    }
    let text = serde_json::to_string_pretty(&sanitized)
        .map_err(|e| AiError::Message(e.to_string()))?;
    std::fs::write(&path, text).map_err(|e| AiError::Message(format!("write ai.json: {e}")))?;
    Ok(())
}

pub fn redact_brief(
    brief: &CaseBrief,
    graph: &TraceGraph,
    options: &RedactionOptions,
) -> (serde_json::Value, RedactionManifest) {
    let mut stripped = vec![
        "accounts.values".into(),
        "clipboard".into(),
        "sam_hashes".into(),
        "lsa_secrets".into(),
    ];
    let mut tokenized = Vec::new();

    // Keep the model prompt small: large id lists + OpenAI json_object mode hang
    // local Ollama (CPU / huge default context) past our HTTP timeout.
    let selected_nodes: Vec<_> = brief.top_nodes.iter().take(12).collect();
    let selected_edges: Vec<_> = brief.top_edges.iter().take(20).collect();
    let mut valid_ids: BTreeSet<String> = BTreeSet::new();
    for node in &selected_nodes {
        valid_ids.insert(node.id.clone());
    }
    for edge in &selected_edges {
        valid_ids.insert(edge.from.clone());
        valid_ids.insert(edge.to.clone());
    }
    // Prefer graph-known ids only (drop dangling edge endpoints).
    valid_ids.retain(|id| graph.nodes.iter().any(|n| n.id == *id));

    // A name seen in one profile path is masked wherever else it appears.
    let mut names: Vec<String> = selected_nodes
        .iter()
        .flat_map(|node| profile_names(&node.detail).into_iter().chain(profile_names(&node.label)))
        .collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    names.dedup();

    let mut top_nodes: Vec<serde_json::Value> = Vec::new();
    for node in &selected_nodes {
        let mut detail = node.detail.clone();
        if node.kind == "console" && !options.include_console_excerpts {
            detail = "[console excerpt omitted]".into();
            stripped.push(format!("console:{}", node.id));
        } else if node.kind == "console" {
            detail = detail.chars().take(options.console_max_chars).collect();
        }
        let mut label = node.label.clone();
        if options.redact_ips {
            let before = (detail.clone(), label.clone());
            detail = redact_ips(&detail);
            label = redact_ips(&label);
            if (&detail, &label) != (&before.0, &before.1) {
                tokenized.push(format!("ip_in:{}", node.id));
            }
        }
        if options.redact_usernames {
            let before = (detail.clone(), label.clone());
            for name in &names {
                detail = mask_word(&detail, name);
                label = mask_word(&label, name);
            }
            if (&detail, &label) != (&before.0, &before.1) {
                tokenized.push(format!("path_user_in:{}", node.id));
                stripped.push(format!("path:{}", node.id));
            }
        }
        // Always omit free-text image path from AI payload (hash retained separately).
        top_nodes.push(serde_json::json!({
            "id": node.id,
            "kind": node.kind,
            "label": label,
            "pid": node.pid,
            "score": node.score,
            "badges": node.badges,
            "detail": detail,
        }));
    }

    let payload = serde_json::json!({
        "caseBriefFormatVersion": brief.case_brief_format_version,
        "generatedBy": brief.generated_by,
        "graphHash": brief.graph_hash,
        "imageSha256": brief.image_sha256,
        "osBanner": brief.os_banner,
        "jobsRun": brief.jobs_run,
        "counts": {
            "processes": brief.process_count,
            "connections": brief.connection_count,
            "findings": brief.finding_count,
            "persistence": brief.persistence_count,
            "consoles": brief.console_count,
        },
        "gaps": brief.gaps,
        "topNodes": top_nodes,
        "topEdges": selected_edges.iter().map(|e| serde_json::json!({
            "id": e.id,
            "kind": e.kind,
            "from": e.from,
            "to": e.to,
            "score": e.score,
        })).collect::<Vec<_>>(),
        "validEvidenceIds": valid_ids.into_iter().collect::<Vec<_>>(),
    });

    if !options.include_accounts {
        stripped.push("accounts".into());
    }

    let text = payload.to_string();
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let prompt_hash = format!("{:x}", hasher.finalize());

    let manifest = RedactionManifest {
        created_at: Utc::now().to_rfc3339(),
        mode: "pending".into(),
        endpoint: String::new(),
        model: String::new(),
        options: options.clone(),
        stripped_fields: stripped,
        tokenized,
        payload_bytes: text.len(),
        prompt_hash,
    };
    (payload, manifest)
}

/// Mask IPv4 and IPv6 addresses.
fn redact_ips(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(|ch: char| ch.is_ascii_hexdigit() || ch == ':') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest
            .find(|ch: char| !(ch.is_ascii_hexdigit() || ch == ':' || ch == '.'))
            .unwrap_or(rest.len());
        let (run, after) = rest.split_at(end);
        let bare = run.trim_end_matches('.');
        if bare.len() > 2 && bare.parse::<std::net::Ipv6Addr>().is_ok() {
            out.push_str("[IP]");
        } else {
            out.push_str(&redact_ipv4(run));
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn redact_ipv4(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        if let Some((end, _)) = match_ipv4(rest) {
            out.push_str("[IP]");
            rest = &rest[end..];
        } else {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

const PROFILE_ROOTS: &[&str] = &["\\users\\", "\\documents and settings\\", "/users/", "/home/"];
const SHARED_PROFILES: &[&str] = &["public", "default", "all users", "default user", "[user]"];

/// Account names used as profile folders in this text.
fn profile_names(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut names = Vec::new();
    for root in PROFILE_ROOTS {
        for (at, _) in lower.match_indices(root) {
            let start = at + root.len();
            let end = text[start..]
                .find(['\\', '/', '"', '\n'])
                .map_or(text.len(), |length| start + length);
            let name = text[start..end].trim();
            if !name.is_empty() && !SHARED_PROFILES.contains(&name.to_ascii_lowercase().as_str()) {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// Replace whole-word matches, ignoring ASCII case.
fn mask_word(text: &str, word: &str) -> String {
    let (lower, word) = (text.to_ascii_lowercase(), word.to_ascii_lowercase());
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (at, _) in lower.match_indices(&word) {
        let end = at + word.len();
        let inside = lower[..at].chars().next_back().is_some_and(char::is_alphanumeric)
            || lower[end..].chars().next().is_some_and(char::is_alphanumeric);
        if inside {
            continue;
        }
        out.push_str(&text[copied..at]);
        out.push_str("[USER]");
        copied = end;
    }
    out.push_str(&text[copied..]);
    out
}

fn match_ipv4(s: &str) -> Option<(usize, ())> {
    let parts: Vec<&str> = s.split('.').take(4).collect();
    if parts.len() < 4 {
        return None;
    }
    let mut consumed = 0;
    for (idx, part) in parts.iter().take(4).enumerate() {
        let digits: String = part
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() || digits.len() > 3 {
            return None;
        }
        if digits.parse::<u32>().ok()? > 255 {
            return None;
        }
        consumed += digits.len();
        if idx < 3 {
            if part.len() == digits.len() {
                // next char should be '.' at boundary - handled by split
            }
            consumed += 1; // dot
        } else {
            // ensure we started at a boundary-ish position
            let _ = part;
        }
    }
    // Verify the slice looks like a.b.c.d
    let candidate = &s[..consumed.min(s.len())];
    let octets: Vec<&str> = candidate.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    for o in &octets {
        if o.is_empty() || o.len() > 3 || o.parse::<u32>().ok()? > 255 {
            return None;
        }
    }
    Some((candidate.len(), ()))
}

fn system_prompt() -> &'static str {
    "You are a DFIR writing assistant for VolTrace. Only use the provided JSON case brief. \
     Do not invent processes, connections, or findings. Every claim must cite evidence ids from validEvidenceIds. \
     Synthesize a short investigative narrative: relate high-score processes, injections, network, and persistence. \
     Do not dump raw scores or badge lists. If evidence is insufficient, say so. \
     Mark MITRE technique suggestions as unverified. Never present speculation as observed fact. \
     Respond with JSON only (no markdown fences) matching this schema: \
     {\"summary\":[{\"text\":\"...\",\"citations\":[\"obs:...\"]}],\
      \"theories\":[{\"title\":\"...\",\"confidence\":\"low|medium|high\",\"mitre\":\"Txxxx or null\",\
      \"citations\":[\"...\"],\"unverified\":true,\
      \"observedActivity\":\"one or two sentences of what was observed\",\
      \"supportingEvidence\":[{\"id\":\"obs:...\",\"reason\":\"why this supports the theory\"}],\
      \"nextSteps\":[\"concrete Volatility or analyst action\"]}],\
      \"limitations\":[\"...\"]}. \
     summary must be an array of 3 to 6 objects, each with text and at least one citation. \
     Bare string summary items without citations are rejected. \
     theories must be an array of 2 to 4 objects. Each theory MUST include observedActivity, \
     supportingEvidence (1-6 items with valid ids and reasons), and nextSteps (2-4 concrete actions \
     such as windows.malfind/vadinfo for a PID, reviewing netscan rows, or checking a persistence key). \
     Always include both summary and theories arrays."
}

pub fn preview_redaction(
    case: &Case,
    options: &RedactionOptions,
) -> Result<(serde_json::Value, RedactionManifest), AiError> {
    let graph = load_trace_graph(case)?
        .ok_or_else(|| AiError::Message("Build the Memory Trace graph first.".into()))?;
    let brief = load_case_brief(case)?
        .ok_or_else(|| AiError::Message("Build the case brief first.".into()))?;
    Ok(redact_brief(&brief, &graph, options))
}

pub fn generate_narrative(
    case: &Case,
    request: &GenerateNarrativeRequest,
) -> Result<GenerateNarrativeResult, AiError> {
    let mut config = load_ai_config();
    if let Some(endpoint) = &request.endpoint {
        config.endpoint = endpoint.clone();
    }
    if let Some(model) = &request.model {
        config.model = model.clone();
    }
    if let Some(key) = &request.api_key {
        config.api_key = Some(key.clone());
    }
    let remote = request.use_cloud || leaves_machine(&config);
    if remote && !request.confirm_redaction {
        return Err(AiError::Message(
            "This sends case data to another computer. Review what is sent and confirm first.".into(),
        ));
    }
    if request.use_cloud {
        config.mode = "cloud".into();
        let key = config.api_key.as_deref().unwrap_or("").trim();
        if key.is_empty() {
            return Err(AiError::Message(
                "Cloud generation requires an Ollama API key in AI settings.".into(),
            ));
        }
        if endpoint_looks_local(&config.endpoint) {
            config.endpoint = CLOUD_AI_ENDPOINT.into();
        }
        // Common local defaults are not available on Ollama Cloud.
        let model = config.model.trim();
        if model.is_empty() || model.eq_ignore_ascii_case("llama3.2") || model.eq_ignore_ascii_case("llama3.2:latest")
        {
            config.model = CLOUD_AI_MODEL.into();
        }
    } else {
        config.mode = if remote { "cloud" } else { "local" }.into();
        if config.endpoint.trim().is_empty() {
            config.endpoint = LOCAL_AI_ENDPOINT.into();
        }
    }

    let graph = load_trace_graph(case)?
        .ok_or_else(|| AiError::Message("Build the Memory Trace graph first.".into()))?;
    let brief = load_case_brief(case)?
        .ok_or_else(|| AiError::Message("Build the case brief first.".into()))?;
    let threads = case.list_evidence_threads()?;

    let options = RedactionOptions {
        include_console_excerpts: request.include_console_excerpts,
        redact_usernames: remote,
        redact_ips: true,
        ..RedactionOptions::default()
    };
    let (payload, mut manifest) = redact_brief(&brief, &graph, &options);
    manifest.mode = config.mode.clone();
    manifest.endpoint = config.endpoint.clone();
    manifest.model = config.model.clone();

    let ai_dir = case.dir().join("ai");
    std::fs::create_dir_all(&ai_dir).map_err(|e| AiError::Message(e.to_string()))?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let manifest_path = ai_dir.join(format!("redaction_{stamp}.json"));
    write_json(&manifest_path, &manifest)?;
    write_json(&ai_dir.join(format!("payload_{stamp}.json")), &payload)?;

    let mut valid: BTreeSet<String> = graph.nodes.iter().map(|n| n.id.clone()).collect();
    for n in &graph.nodes {
        if let Some(leg) = &n.legacy_id {
            valid.insert(leg.clone());
        }
    }
    let ruleset = graph.ruleset_version.clone();
    let (mut narrative, outcome, error_detail) = match call_openai_compatible(&config, &payload) {
        Ok(raw) => match parse_and_validate_narrative(&raw, &config, &brief.graph_hash, &ruleset, &valid)
        {
            Ok(n) if !n.summary.is_empty() || !n.claims.is_empty() => {
                (n, "provider_success".to_string(), None)
            }
            Ok(mut n) => {
                let mut fallback = deterministic_narrative(&brief, &graph, &config);
                fallback.limitations.push(
                    "Model response parsed but had no usable cited claims; using deterministic-only output."
                        .into(),
                );
                fallback.limitations.append(&mut n.limitations);
                fallback.dropped_claims.append(&mut n.dropped_claims);
                fallback.outcome = "validation_failed".into();
                (fallback, "validation_failed".into(), Some("empty validated summary".into()))
            }
            Err(error) => {
                let mut n = deterministic_narrative(&brief, &graph, &config);
                n.limitations.push(format!(
                    "Model response could not be validated ({error}); deterministic-only."
                ));
                n.outcome = "validation_failed".into();
                (n, "validation_failed".into(), Some(error.to_string()))
            }
        },
        Err(error) => {
            let mut n = deterministic_narrative(&brief, &graph, &config);
            n.limitations.push(format!(
                "AI provider unavailable ({error}); deterministic-only (not a successful AI generation)."
            ));
            n.outcome = "provider_unavailable".into();
            (n, "provider_unavailable".into(), Some(error.to_string()))
        }
    };
    narrative.outcome = outcome.clone();
    narrative.ruleset_version = ruleset.clone();

    let response_path = ai_dir.join(format!("narrative_{stamp}.json"));
    write_json(&response_path, &narrative)?;

    let report = render_analyst_report(&brief, &graph, &threads, Some(&narrative));
    // Reports stay under ai/. Writing into export/ would break a bundle that
    // was already verified.
    let report_path = ai_dir.join(format!("report_{stamp}.md"));

    let redaction_level = if remote {
        "cloud-redacted"
    } else {
        "local"
    };
    let status = if outcome == "provider_success" {
        "succeeded"
    } else {
        "completed_with_fallback"
    };
    let run_id = case.insert_ai_run_full(
        &config.mode,
        &config.model,
        redaction_level,
        &manifest.prompt_hash,
        Some(response_path.display().to_string().as_str()),
        status,
        Some(&outcome),
        Some(&brief.graph_hash),
        Some(&ruleset),
        error_detail.as_deref(),
    )?;

    let report = report.replace("run pending", &format!("run id {run_id}"));
    std::fs::write(&report_path, &report).map_err(|e| AiError::Message(e.to_string()))?;

    let _ = case.append_audit(
        "ai_run",
        Some(&format!("ai_run:{run_id}")),
        None,
        Some(&manifest.prompt_hash),
        &outcome,
        Some(&serde_json::json!({ "model": config.model, "mode": config.mode })),
    );

    Ok(GenerateNarrativeResult {
        narrative,
        report_markdown: report,
        manifest,
        run_id,
        report_path: report_path.display().to_string(),
    })
}

/// Load latest narrative; mark stale when graph/ruleset hashes diverge.
pub fn latest_narrative(case: &Case) -> Result<Option<AiNarrative>, AiError> {
    let runs = case.list_ai_runs()?;
    let graph = load_trace_graph(case)?;
    // A narrative describes one graph. With no graph, or an outdated one, it
    // may describe evidence that has since changed.
    let trace_stale = case.trace_state()?.state != "current";

    for run in runs {
        let Some(path) = run.response_path else { continue };
        let p = PathBuf::from(&path);
        let p = if p.is_file() {
            p
        } else {
            case.dir().join(&path)
        };
        if !p.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&p).map_err(|e| AiError::Message(e.to_string()))?;
        if let Ok(mut narrative) = serde_json::from_str::<AiNarrative>(&text) {
            narrative.stale = trace_stale
                || graph.as_ref().is_none_or(|graph| {
                    graph.graph_hash != narrative.graph_hash
                        || (!narrative.ruleset_version.is_empty()
                            && graph.ruleset_version != narrative.ruleset_version)
                });
            return Ok(Some(narrative));
        }
    }
    Ok(None)
}

fn deterministic_narrative(
    brief: &CaseBrief,
    graph: &TraceGraph,
    config: &AiProviderConfig,
) -> AiNarrative {
    let mut summary = Vec::new();
    for node in brief.top_nodes.iter().filter(|n| n.score >= 20).take(6) {
        summary.push(NarrativeSentence {
            text: format!(
                "{} scored {} with badges {}.",
                node.label,
                node.score,
                if node.badges.is_empty() {
                    "none".into()
                } else {
                    node.badges.join(", ")
                }
            ),
            citations: vec![node.id.clone()],
        });
    }
    if summary.is_empty() {
        summary.push(NarrativeSentence {
            text: "No high-scoring nodes yet; run more plugins or review the process list."
                .into(),
            citations: Vec::new(),
        });
    }
    let theories = brief
        .top_nodes
        .iter()
        .filter(|n| n.badges.iter().any(|b| b == "HIDDEN" || b == "INJECTION" || b == "NETWORK"))
        .take(3)
        .map(|n| theory_from_node(n, graph))
        .collect();

    AiNarrative {
        ai_run_format_version: AI_RUN_FORMAT_VERSION,
        generated_by: app_version().into(),
        model: format!("{} (deterministic-fallback)", config.model),
        provider_mode: config.mode.clone(),
        created_at: Utc::now().to_rfc3339(),
        graph_hash: brief.graph_hash.clone(),
        ruleset_version: crate::evidence::RULESET_VERSION.into(),
        outcome: "deterministic_only".into(),
        claims: summary
            .iter()
            .filter(|s| !s.citations.is_empty())
            .map(|s| AiClaim {
                text: s.text.clone(),
                claim_type: "synthesis".into(),
                epistemic_status: "deterministic_only".into(),
                confidence: "medium".into(),
                citations: s
                    .citations
                    .iter()
                    .map(|id| AiCitation {
                        observation_id: id.clone(),
                        fields: Vec::new(),
                        excerpt_hash: None,
                    })
                    .collect(),
                mitre: None,
                dropped_reason: None,
            })
            .collect(),
        summary,
        theories,
        limitations: vec![
            "Deterministic fallback used when the model does not respond.".into(),
        ],
        dropped_claims: Vec::new(),
        stale: false,
    }
}

fn theory_from_node(node: &TraceNode, graph: &TraceGraph) -> TheoryItem {
    let badges = node.badges.join(", ");
    let observed = format!(
        "{} ({}) shows badges [{}]{}; triage score {}.",
        node.label,
        node.kind,
        if badges.is_empty() { "none" } else { &badges },
        if node.detail.is_empty() {
            String::new()
        } else {
            format!("; detail {}", truncate_text(&node.detail, 120))
        },
        node.score
    );

    let mut supporting = vec![EvidenceRef {
        id: node.id.clone(),
        reason: format!(
            "Primary {} observation for {}",
            node.kind,
            node.label
        ),
    }];
    for edge in graph.edges.iter().filter(|e| e.from == node.id || e.to == node.id).take(5) {
        let other_id = if edge.from == node.id {
            &edge.to
        } else {
            &edge.from
        };
        let other = graph.nodes.iter().find(|n| n.id == *other_id);
        let reason = format!(
            "{} relationship{}",
            edge.kind,
            other
                .map(|n| format!(" to {}", n.label))
                .unwrap_or_default()
        );
        if !supporting.iter().any(|e| e.id == *other_id) {
            supporting.push(EvidenceRef {
                id: other_id.clone(),
                reason,
            });
        }
    }

    let mut next_steps = Vec::new();
    if node.badges.iter().any(|b| b == "INJECTION") {
        if let Some(pid) = node.pid {
            next_steps.push(format!(
                "Run windows.malfind and vadinfo for PID {pid} ({})",
                node.label
            ));
        } else {
            next_steps.push(format!("Run windows.malfind / vadinfo for {}", node.label));
        }
    }
    if node.badges.iter().any(|b| b == "NETWORK") {
        next_steps.push(format!(
            "Review windows.netscan / netstat rows for {}",
            node.label
        ));
    }
    if node.badges.iter().any(|b| b == "HIDDEN") {
        next_steps.push(format!(
            "Compare pslist vs psscan for {} and confirm parent/child chain",
            node.label
        ));
    }
    if node.badges.iter().any(|b| b == "LOADER") {
        next_steps.push(format!(
            "Inspect windows.ldrmodules anomalies for {}",
            node.label
        ));
    }
    if node.kind == "persistence" || node.badges.iter().any(|b| b == "PERSIST") {
        next_steps.push(format!(
            "Verify persistence source for {} (service / Run key / task)",
            node.label
        ));
    }
    if node.badges.iter().any(|b| {
        matches!(b.as_str(), "REPLACED" | "DELETED FILE" | "DISGUISED" | "THREAD" | "LOGGING" | "HIDDEN SERVICE" | "HIDDEN DRIVER")
    }) {
        next_steps.push(format!("Compare the Tampering rows for {} with its memory ranges and injections", node.label));
    }
    if next_steps.is_empty() {
        next_steps.push(format!("Open source evidence for {} and validate context", node.label));
        next_steps.push("Cross-check neighboring Trace edges before classifying as malicious".into());
    }

    let mitre = if node.badges.iter().any(|b| b == "INJECTION") {
        Some("T1055".into())
    } else if node.badges.iter().any(|b| b == "HIDDEN") {
        Some("T1014".into())
    } else if node.badges.iter().any(|b| b == "REPLACED") {
        Some("T1055.012".into())
    } else if node.badges.iter().any(|b| b == "DISGUISED") {
        Some("T1036".into())
    } else if node.badges.iter().any(|b| b == "LOGGING") {
        Some("T1562.006".into())
    } else {
        None
    };

    TheoryItem {
        title: format!("Investigate {}", node.label),
        confidence: if node.score >= 70 {
            "medium".into()
        } else {
            "low".into()
        },
        mitre,
        citations: supporting.iter().map(|e| e.id.clone()).collect(),
        unverified: true,
        observed_activity: observed,
        supporting_evidence: supporting,
        next_steps,
    }
}

fn truncate_text(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let clipped: String = text.chars().take(max.saturating_sub(1)).collect();
        format!("{clipped}…")
    }
}

fn parse_and_validate_narrative(
    raw: &str,
    config: &AiProviderConfig,
    graph_hash: &str,
    ruleset_version: &str,
    valid: &BTreeSet<String>,
) -> Result<AiNarrative, AiError> {
    let json_text = extract_json(raw)?;
    let value: serde_json::Value = serde_json::from_str(&json_text)
        .map_err(|e| AiError::Message(format!("model JSON: {e}")))?;

    let mut summary = Vec::new();
    let mut claims = Vec::new();
    let mut dropped_claims = Vec::new();
    if let Some(arr) = value.get("summary").and_then(|v| v.as_array()) {
        for item in arr {
            let (text, citations_raw) = if let Some(obj) = item.as_object() {
                let text = obj
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let citations_raw: Vec<String> = obj
                    .get("citations")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|c| c.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                (text, citations_raw)
            } else if let Some(text) = item.as_str() {
                dropped_claims.push(format!("Dropped uncited summary string: {text}"));
                continue;
            } else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let citations: Vec<String> = citations_raw
                .into_iter()
                .filter(|id| valid.contains(id))
                .collect();
            if citations.is_empty() {
                dropped_claims.push(format!("Dropped claim with no valid citations: {text}"));
                continue;
            }
            summary.push(NarrativeSentence {
                text: text.clone(),
                citations: citations.clone(),
            });
            claims.push(AiClaim {
                text,
                claim_type: "synthesis".into(),
                epistemic_status: "model_generated".into(),
                confidence: "medium".into(),
                citations: citations
                    .into_iter()
                    .map(|observation_id| AiCitation {
                        observation_id,
                        fields: Vec::new(),
                        excerpt_hash: None,
                    })
                    .collect(),
                mitre: None,
                dropped_reason: None,
            });
        }
    }

    let mut theories = Vec::new();
    if let Some(arr) = value.get("theories").and_then(|v| v.as_array()) {
        for item in arr {
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Theory")
                .to_string();
            let mut supporting = Vec::new();
            if let Some(arr) = item
                .get("supportingEvidence")
                .or_else(|| item.get("supporting_evidence"))
                .and_then(|v| v.as_array())
            {
                for ev in arr {
                    let id = ev
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if id.is_empty() || !valid.contains(&id) {
                        continue;
                    }
                    let reason = ev
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Supports theory")
                        .to_string();
                    supporting.push(EvidenceRef { id, reason });
                }
            }
            let mut citations: Vec<String> = item
                .get("citations")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str().map(|s| s.to_string()))
                        .filter(|id| valid.contains(id))
                        .collect()
                })
                .unwrap_or_default();
            for ev in &supporting {
                if !citations.contains(&ev.id) {
                    citations.push(ev.id.clone());
                }
            }
            // Backfill supporting evidence from bare citations when model omitted structured refs.
            if supporting.is_empty() {
                for id in &citations {
                    supporting.push(EvidenceRef {
                        id: id.clone(),
                        reason: "Cited in model theory".into(),
                    });
                }
            }
            if supporting.is_empty() {
                dropped_claims.push(format!("Dropped theory with no valid citations: {title}"));
                continue;
            }
            let observed_activity = item
                .get("observedActivity")
                .or_else(|| item.get("observed_activity"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let observed_activity = if observed_activity.is_empty() {
                title.clone()
            } else {
                observed_activity
            };
            let next_steps: Vec<String> = item
                .get("nextSteps")
                .or_else(|| item.get("next_steps"))
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let next_steps = if next_steps.is_empty() {
                vec![
                    "Validate each supporting evidence row in Trace detail".into(),
                    "Run suggested plugins from investigation gaps before concluding".into(),
                ]
            } else {
                next_steps
            };
            theories.push(TheoryItem {
                title: title.clone(),
                confidence: item
                    .get("confidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("low")
                    .to_string(),
                mitre: item
                    .get("mitre")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                citations: citations.clone(),
                unverified: true,
                observed_activity,
                supporting_evidence: supporting,
                next_steps,
            });
            claims.push(AiClaim {
                text: title,
                claim_type: "hypothesis".into(),
                epistemic_status: "model_generated".into(),
                confidence: item
                    .get("confidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("low")
                    .to_string(),
                citations: citations
                    .into_iter()
                    .map(|observation_id| AiCitation {
                        observation_id,
                        fields: Vec::new(),
                        excerpt_hash: None,
                    })
                    .collect(),
                mitre: item
                    .get("mitre")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                dropped_reason: None,
            });
        }
    }

    let mut limitations = value
        .get("limitations")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| {
            vec!["Model output structurally validated against case evidence ids.".into()]
        });
    if !dropped_claims.is_empty() {
        limitations.push(format!(
            "Dropped {} unsupported claim(s) during validation.",
            dropped_claims.len()
        ));
    }

    Ok(AiNarrative {
        ai_run_format_version: AI_RUN_FORMAT_VERSION,
        generated_by: app_version().into(),
        model: config.model.clone(),
        provider_mode: config.mode.clone(),
        created_at: Utc::now().to_rfc3339(),
        graph_hash: graph_hash.to_string(),
        ruleset_version: ruleset_version.into(),
        outcome: "provider_success".into(),
        claims,
        summary,
        theories,
        limitations,
        dropped_claims,
        stale: false,
    })
}

/// Build an analyst-facing report with working theories near the top when a narrative is present.
pub fn render_analyst_report(
    brief: &CaseBrief,
    graph: &TraceGraph,
    threads: &[EvidenceThread],
    narrative: Option<&AiNarrative>,
) -> String {
    let mut index = EvidenceIndex::from_graph(graph);
    let mut out = String::new();
    out.push_str(&format!(
        "# VolTrace DFIR Investigation Report\n\n\
         VolTrace DFIR {} | Case brief v{} | Trace graph v{} | Graph hash: {}\n\n\
         Generated: {}\n\n",
        brief.generated_by,
        brief.case_brief_format_version,
        graph.trace_graph_format_version,
        brief.graph_hash,
        brief.generated_at
    ));
    out.push_str("## Scope\n\n");
    out.push_str(&format!(
        "- Image: {}\n- SHA256: {}\n- OS: {}\n- Processes: {}\n- Connections: {}\n- Injections: {}\n- Persistence: {}\n- Consoles: {}\n\n",
        brief.image_path.as_deref().unwrap_or("—"),
        brief.image_sha256.as_deref().unwrap_or("—"),
        brief.os_banner.as_deref().unwrap_or("—"),
        brief.process_count,
        brief.connection_count,
        brief.finding_count,
        brief.persistence_count,
        brief.console_count
    ));

    if let Some(narrative) = narrative {
        out.push_str("## Executive summary\n\n");
        out.push_str(&format!(
            "_AI-assisted ({}, {}, outcome {}, run pending)_\n\n",
            narrative.model, narrative.created_at, narrative.outcome
        ));
        out.push_str(
            "> Model-generated synthesis. Supporting evidence below is linked to Trace observations; treat theories as unverified.\n\n",
        );
        for sentence in &narrative.summary {
            let cites = sentence
                .citations
                .iter()
                .map(|id| index.cite(id))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- {} ({})\n", sentence.text, cites));
        }
        out.push('\n');

        out.push_str("## Working theories (unverified)\n\n");
        if narrative.theories.is_empty() {
            out.push_str("_No validated working theories._\n\n");
        }
        for (i, theory) in narrative.theories.iter().enumerate() {
            out.push_str(&format!(
                "### {}. {} ({}){}\n\n",
                i + 1,
                theory.title,
                theory.confidence,
                theory
                    .mitre
                    .as_ref()
                    .map(|m| format!(" · MITRE {m}"))
                    .unwrap_or_default()
            ));
            out.push_str("**Observed activity**\n\n");
            let observed = if theory.observed_activity.trim().is_empty() {
                theory.title.as_str()
            } else {
                theory.observed_activity.as_str()
            };
            out.push_str(&format!("{observed}\n\n"));
            out.push_str("**Supporting evidence**\n\n");
            out.push_str("| Evidence | Why it matters | Ref |\n|---|---|---|\n");
            let rows = if theory.supporting_evidence.is_empty() {
                theory
                    .citations
                    .iter()
                    .map(|id| EvidenceRef {
                        id: id.clone(),
                        reason: "Cited in theory".into(),
                    })
                    .collect::<Vec<_>>()
            } else {
                theory.supporting_evidence.clone()
            };
            for ev in &rows {
                let label = index.label(&ev.id);
                let reason = if ev.reason.trim().is_empty() {
                    "—"
                } else {
                    ev.reason.as_str()
                };
                out.push_str(&format!(
                    "| {} | {} | {} |\n",
                    label.replace('|', "/"),
                    reason.replace('|', "/"),
                    index.cite(&ev.id)
                ));
            }
            out.push('\n');
            out.push_str("**Recommended next steps**\n\n");
            if theory.next_steps.is_empty() {
                out.push_str("1. Validate each supporting evidence row before classifying as malicious.\n\n");
            } else {
                for (n, step) in theory.next_steps.iter().enumerate() {
                    out.push_str(&format!("{}. {}\n", n + 1, step));
                }
                out.push('\n');
            }
        }

        if !narrative.limitations.is_empty() {
            out.push_str("## AI limitations\n\n");
            for line in &narrative.limitations {
                out.push_str(&format!("- {line}\n"));
            }
            out.push('\n');
        }
    }

    if !brief.gaps.is_empty() {
        out.push_str("## Investigation gaps\n\n");
        for gap in &brief.gaps {
            out.push_str(&format!(
                "- {}{}\n",
                gap.message,
                gap.suggest_plugin
                    .as_ref()
                    .map(|p| format!(" Suggested: `{p}`."))
                    .unwrap_or_default()
            ));
        }
        out.push('\n');
    }

    out.push_str("## Findings (Deterministic engine)\n\n");
    for node in brief.top_nodes.iter().filter(|n| n.score >= 15).take(20) {
        out.push_str(&format!(
            "- **{}** (score {}, {}) — {}\n  - Badges: {}\n  - Detail: {}\n",
            node.label,
            node.score,
            index.cite(&node.id),
            node.kind,
            if node.badges.is_empty() {
                "—".into()
            } else {
                node.badges.join(", ")
            },
            truncate_text(&node.detail, 200)
        ));
    }
    out.push('\n');

    let unique_threads = dedupe_threads(threads);
    if !unique_threads.is_empty() {
        out.push_str("## Evidence threads (Analyst)\n\n");
        for thread in &unique_threads {
            out.push_str(&format!(
                "### {} (seed {})\n\n",
                thread.title,
                index.label(&thread.seed_id)
            ));
            if let Some(notes) = &thread.notes {
                if !notes.is_empty() {
                    out.push_str(&format!("Notes: {notes}\n\n"));
                }
            }
            if let Ok(steps) =
                serde_json::from_str::<Vec<EvidenceThreadStep>>(&thread.steps_json)
            {
                for (i, step) in steps.iter().enumerate() {
                    out.push_str(&format!(
                        "{}. {} [{}]{}\n",
                        i + 1,
                        index.label(&step.evidence_id),
                        step.status,
                        step.note
                            .as_ref()
                            .map(|n| format!(" — {n}"))
                            .unwrap_or_default()
                    ));
                }
            }
            out.push('\n');
        }
    }

    out.push_str("## Limitations\n\n");
    out.push_str("- This report is built from structured case artifacts, not a raw memory image parse by AI.\n");
    out.push_str("- Volatility remains the source of truth; scores are triage heuristics, not verdicts.\n");
    out.push_str("- Sensitive account/hash/clipboard material is omitted from AI-oriented briefs by default.\n");
    out.push_str("- Working theories are unverified hypotheses until an analyst confirms them.\n\n");

    out.push_str("## Appendix — evidence index\n\n");
    out.push_str("| Ref | ID | Kind | Score | Label | Plugin |\n|---|---|---|---|---|---|\n");
    for (id, tag) in &index.order {
        let node = index.nodes.get(id);
        out.push_str(&format!(
            "| {} | `{}` | {} | {} | {} | {} |\n",
            tag,
            id,
            node.map(|n| n.kind.as_str()).unwrap_or("—"),
            node.map(|n| n.score.to_string()).unwrap_or_else(|| "—".into()),
            node.map(|n| n.label.replace('|', "/"))
                .unwrap_or_else(|| "—".into()),
            node.and_then(|n| n.source_plugin.as_deref())
                .unwrap_or("—")
        ));
    }
    out
}

struct EvidenceIndex {
    nodes: BTreeMap<String, TraceNode>,
    tags: BTreeMap<String, String>,
    order: Vec<(String, String)>,
}

impl EvidenceIndex {
    fn from_graph(graph: &TraceGraph) -> Self {
        let mut nodes = BTreeMap::new();
        for node in &graph.nodes {
            nodes.insert(node.id.clone(), node.clone());
            if let Some(leg) = &node.legacy_id {
                nodes.insert(leg.clone(), node.clone());
            }
        }
        Self {
            nodes,
            tags: BTreeMap::new(),
            order: Vec::new(),
        }
    }

    fn cite(&mut self, id: &str) -> String {
        if let Some(tag) = self.tags.get(id) {
            return tag.clone();
        }
        let canonical = self
            .nodes
            .get(id)
            .map(|n| n.id.clone())
            .unwrap_or_else(|| id.to_string());
        if let Some(tag) = self.tags.get(&canonical).cloned() {
            self.tags.insert(id.to_string(), tag.clone());
            return tag;
        }
        let tag = format!("E{}", self.order.len() + 1);
        self.tags.insert(canonical.clone(), tag.clone());
        self.tags.insert(id.to_string(), tag.clone());
        self.order.push((canonical, tag.clone()));
        tag
    }

    fn label(&mut self, id: &str) -> String {
        let tag = self.cite(id);
        if let Some(node) = self.nodes.get(id) {
            let badges = if node.badges.is_empty() {
                String::new()
            } else {
                format!(" · {}", node.badges.join(", "))
            };
            format!(
                "{} · {} · score {}{} · {tag}",
                node.label, node.kind, node.score, badges
            )
        } else {
            format!("`{id}` · {tag}")
        }
    }
}

fn dedupe_threads(threads: &[EvidenceThread]) -> Vec<EvidenceThread> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for thread in threads {
        let key = format!("{}|{}", thread.seed_id, thread.steps_json);
        if seen.insert(key) {
            out.push(thread.clone());
        }
    }
    out
}

/// Latest durable AI report under `ai/report_*.md`.
pub fn latest_ai_report_path(case: &Case) -> Result<Option<PathBuf>, AiError> {
    let ai_dir = case.dir().join("ai");
    if !ai_dir.is_dir() {
        return Ok(None);
    }
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in std::fs::read_dir(&ai_dir).map_err(|e| AiError::Message(e.to_string()))? {
        let entry = entry.map_err(|e| AiError::Message(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("report_") && name.ends_with(".md") {
            let meta = entry
                .metadata()
                .map_err(|e| AiError::Message(e.to_string()))?;
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if best.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                best = Some((modified, entry.path()));
            }
        }
    }
    Ok(best.map(|(_, p)| p))
}

fn extract_json(raw: &str) -> Result<String, AiError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return Ok(trimmed.to_string());
    }
    if let Some(start) = trimmed.find('{') {
        if let Some(end) = trimmed.rfind('}') {
            return Ok(trimmed[start..=end].to_string());
        }
    }
    Err(AiError::Message("model response did not contain JSON".into()))
}

fn call_openai_compatible(
    config: &AiProviderConfig,
    payload: &serde_json::Value,
) -> Result<String, AiError> {
    let cloud = config.mode.eq_ignore_ascii_case("cloud")
        || !endpoint_looks_local(&config.endpoint);
    // Localhost: Ollama native /api/chat (format+num_ctx). Cloud/other: OpenAI chat + Bearer.
    let attempt = if !cloud && endpoint_looks_local(&config.endpoint) {
        call_ollama_native
    } else {
        call_openai_chat
    };
    match attempt(config, payload) {
        Ok(raw) => Ok(raw),
        Err(first) => {
            // Cold local CPU loads often blow the first timeout; one retry usually succeeds
            // once the model weights are resident.
            let msg = first.to_string().to_lowercase();
            if !cloud && (msg.contains("timed out") || msg.contains("timeout")) {
                attempt(config, payload).map_err(|second| {
                    AiError::Http(format!("retry failed after timeout: {second} (first: {first})"))
                })
            } else {
                Err(first)
            }
        }
    }
}

fn http_error_detail(err: ureq::Error, url: &str) -> AiError {
    match err {
        ureq::Error::Status(code, response) => {
            let body = response
                .into_string()
                .unwrap_or_default()
                .chars()
                .take(280)
                .collect::<String>();
            let body = body.trim();
            if body.is_empty() {
                AiError::Http(format!("{url}: HTTP {code}"))
            } else {
                AiError::Http(format!("{url}: HTTP {code}: {body}"))
            }
        }
        other => AiError::Http(format!("{url}: {other}")),
    }
}

fn call_openai_chat(
    config: &AiProviderConfig,
    payload: &serde_json::Value,
) -> Result<String, AiError> {
    let url = format!(
        "{}/chat/completions",
        config.endpoint.trim_end_matches('/')
    );
    // Avoid response_format=json_object: on several Ollama builds it stalls until timeout.
    // Omit local-only options for cloud OpenAI-compatible hosts.
    let mut body = serde_json::json!({
        "model": config.model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt()},
            {"role": "user", "content": payload.to_string()},
        ],
    });
    if endpoint_looks_local(&config.endpoint) {
        body["options"] = serde_json::json!({ "num_ctx": 4096 });
    }

    let mut request = ureq::post(&url)
        .set("Content-Type", "application/json")
        .timeout(std::time::Duration::from_secs(300));
    if let Some(key) = &config.api_key {
        if !key.is_empty() {
            request = request.set("Authorization", &format!("Bearer {key}"));
        }
    }

    let response = request
        .send_string(&body.to_string())
        .map_err(|e| http_error_detail(e, &url))?;
    let text = response
        .into_string()
        .map_err(|e| AiError::Http(format!("{url}: {e}")))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| AiError::Message(e.to_string()))?;
    if let Some(err) = value.get("error") {
        return Err(AiError::Http(format!(
            "{url}: {}",
            err.to_string().chars().take(280).collect::<String>()
        )));
    }
    let content = value
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AiError::Message("no message content in provider response".into()))?;
    Ok(content.to_string())
}

fn call_ollama_native(
    config: &AiProviderConfig,
    payload: &serde_json::Value,
) -> Result<String, AiError> {
    let base = config
        .endpoint
        .trim_end_matches('/')
        .trim_end_matches("/v1");
    let url = format!("{base}/api/chat");
    let body = serde_json::json!({
        "model": config.model,
        "stream": false,
        "format": "json",
        "keep_alive": "30m",
        "options": { "num_ctx": 4096, "temperature": 0.2, "num_predict": 900 },
        "messages": [
            {"role": "system", "content": system_prompt()},
            {"role": "user", "content": payload.to_string()},
        ],
    });

    let mut request = ureq::post(&url)
        .set("Content-Type", "application/json")
        .timeout(std::time::Duration::from_secs(300));
    if let Some(key) = &config.api_key {
        if !key.is_empty() {
            request = request.set("Authorization", &format!("Bearer {key}"));
        }
    }
    let response = request
        .send_string(&body.to_string())
        .map_err(|e| http_error_detail(e, &url))?;
    let text = response
        .into_string()
        .map_err(|e| AiError::Http(format!("{url}: {e}")))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| AiError::Message(e.to_string()))?;
    let content = value
        .pointer("/message/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AiError::Message("no message content in Ollama response".into()))?;
    Ok(content.to_string())
}

pub fn test_ai_connection(config: &AiProviderConfig) -> Result<String, AiError> {
    let mut endpoint = config.endpoint.trim().to_string();
    if config.mode.eq_ignore_ascii_case("cloud") && endpoint_looks_local(&endpoint) {
        endpoint = CLOUD_AI_ENDPOINT.into();
    }
    if endpoint.is_empty() {
        endpoint = LOCAL_AI_ENDPOINT.into();
    }
    let url = format!("{}/models", endpoint.trim_end_matches('/'));
    let mut request = ureq::get(&url).timeout(std::time::Duration::from_secs(20));
    if let Some(key) = &config.api_key {
        if !key.is_empty() {
            request = request.set("Authorization", &format!("Bearer {key}"));
        }
    }
    let response = request.call().map_err(|e| http_error_detail(e, &url))?;
    let text = response
        .into_string()
        .map_err(|e| AiError::Http(format!("{url}: {e}")))?;
    Ok(format!("ok ({url}, {} bytes)", text.len()))
}

pub fn export_trace_bundle(case: &Case, dest: &Path) -> Result<(), AiError> {
    crate::export::export_case_bundle(case, dest, true).map_err(|e| AiError::Message(e.to_string()))?;
    let _ = TRACE_GRAPH_FORMAT_VERSION;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::TraceNode;

    fn sample_node(id: &str, label: &str, badges: &[&str]) -> TraceNode {
        TraceNode {
            id: id.into(),
            kind: "process".into(),
            label: label.into(),
            pid: Some(1052),
            score: 81,
            badges: badges.iter().map(|b| (*b).to_string()).collect(),
            detail: r"C:\Windows\system32\svchost.exe".into(),
            source_plugin: Some("windows.pslist".into()),
            source_job_kind: None,
            record_ref: None,
            legacy_id: None,
            resolution_status: None,
        }
    }

    #[test]
    fn only_this_computer_counts_as_local() {
        for local in ["", "http://127.0.0.1:11434/v1", "http://localhost/v1", "http://[::1]:11434"] {
            assert!(endpoint_looks_local(local), "{local}");
        }
        for remote in [
            "http://10.0.0.8:11434/v1",
            "https://ollama.com/v1",
            "https://localhost.example.com/v1",
            "https://example.com/127.0.0.1",
            "http://localhost@example.com/v1",
        ] {
            assert!(!endpoint_looks_local(remote), "{remote}");
        }
        let hosted = AiProviderConfig { model: "gpt-oss:120b-cloud".into(), ..Default::default() };
        assert!(leaves_machine(&hosted));
        assert!(!leaves_machine(&AiProviderConfig::default()));
    }

    #[test]
    fn every_address_and_username_is_masked() {
        assert_eq!(redact_ips("[fe80::1]:443 -> 10.0.0.5:80, ::1 at 12:30:59"), "[[IP]]:443 -> [IP]:80, [IP] at 12:30:59");
        let text = r"C:\Users\Ana Li\a.exe C:\Documents and Settings\bob\b.exe /home/carl";
        let mut masked = format!("{text} run by BOB, not bobby");
        for name in profile_names(text) {
            masked = mask_word(&masked, &name);
        }
        assert_eq!(
            masked,
            r"C:\Users\[USER]\a.exe C:\Documents and Settings\[USER]\b.exe /home/[USER] run by [USER], not bobby"
        );
        assert!(profile_names(r"C:\Users\Public\x.exe").is_empty());
    }

    #[test]
    fn deterministic_theory_has_activity_and_steps() {
        let node = sample_node("obs:abc", "svchost.exe (1052)", &["HIDDEN", "INJECTION", "NETWORK"]);
        let graph = TraceGraph {
            trace_graph_format_version: 2,
            generated_by: "test".into(),
            generated_at: "now".into(),
            graph_hash: "hash".into(),
            ruleset_version: "1".into(),
            image_sha256: String::new(),
            input_run_ids: Vec::new(),
            notes: Vec::new(),
            nodes: vec![node.clone()],
            edges: Vec::new(),
        };
        let theory = theory_from_node(&node, &graph);
        assert!(!theory.observed_activity.is_empty());
        assert!(!theory.supporting_evidence.is_empty());
        assert!(theory.next_steps.iter().any(|s| s.contains("malfind") || s.contains("vadinfo")));
        assert!(theory.next_steps.iter().any(|s| s.to_lowercase().contains("net")));
    }

    #[test]
    fn analyst_report_puts_theories_before_findings() {
        let node = sample_node("obs:abc", "svchost.exe (1052)", &["INJECTION"]);
        let graph = TraceGraph {
            trace_graph_format_version: 2,
            generated_by: "test".into(),
            generated_at: "now".into(),
            graph_hash: "hash".into(),
            ruleset_version: "1".into(),
            image_sha256: String::new(),
            input_run_ids: Vec::new(),
            notes: Vec::new(),
            nodes: vec![node.clone()],
            edges: Vec::new(),
        };
        let brief = CaseBrief {
            case_brief_format_version: 2,
            generated_by: "0.3.0".into(),
            generated_at: "now".into(),
            graph_hash: "hash".into(),
            image_path: None,
            image_sha256: None,
            os_banner: None,
            jobs_run: vec!["processes".into()],
            top_nodes: vec![node.clone()],
            top_edges: Vec::new(),
            gaps: Vec::new(),
            process_count: 1,
            connection_count: 0,
            finding_count: 1,
            persistence_count: 0,
            console_count: 0,
        };
        let config = AiProviderConfig::default();
        let narrative = deterministic_narrative(&brief, &graph, &config);
        let report = render_analyst_report(&brief, &graph, &[], Some(&narrative));
        let theories_at = report.find("## Working theories (unverified)").expect("theories");
        let findings_at = report.find("## Findings (Deterministic engine)").expect("findings");
        assert!(theories_at < findings_at);
        assert!(report.contains("**Observed activity**"));
        assert!(report.contains("**Supporting evidence**"));
        assert!(report.contains("**Recommended next steps**"));
        assert!(report.contains("| Ref | ID |"));
    }
}
