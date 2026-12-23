//! Typed evidence resolution for navigation and citation jumps.

use serde::{Deserialize, Serialize};

use crate::case::{Case, CaseError};
use crate::evidence::{AnalysisRun, Observation, SourceArtifact};
use crate::trace::{load_trace_graph, TraceEdge, TraceNode};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRecord {
    pub evidence_id: String,
    pub resolution_status: String,
    pub observation: Option<Observation>,
    pub node: Option<TraceNode>,
    pub related_edges: Vec<TraceEdge>,
    pub source_run: Option<AnalysisRun>,
    pub source_artifact: Option<SourceArtifact>,
    pub tab: Option<String>,
    pub row_key: Option<String>,
    pub cited_fields: Vec<String>,
    pub derivation_rationale: Option<String>,
    pub raw_json: Option<String>,
    pub stale: bool,
    pub legacy_id: Option<String>,
}

pub fn resolve_evidence(case: &Case, evidence_id: &str) -> Result<EvidenceRecord, CaseError> {
    let graph = load_trace_graph(case)?;
    let mut node = graph.as_ref().and_then(|g| {
        g.nodes
            .iter()
            .find(|n| n.id == evidence_id || n.legacy_id.as_deref() == Some(evidence_id))
            .cloned()
    });

    // Resolve via observation table
    let mut observation = case.get_observation(evidence_id)?;
    if observation.is_none() {
        if let Some(n) = &node {
            observation = case.get_observation(&n.id)?;
        }
    }

    // Legacy unresolved
    let mut resolution_status = "resolved".to_string();
    if observation.is_none() && node.is_none() {
        // Try matching legacy prefix against graph nodes
        if let Some(g) = &graph {
            if let Some(n) = g.nodes.iter().find(|n| {
                n.legacy_id.as_deref() == Some(evidence_id) || n.id == evidence_id
            }) {
                node = Some(n.clone());
            } else {
                resolution_status = "unresolved_legacy".into();
            }
        } else {
            resolution_status = "unresolved".into();
        }
    }

    if let Some(n) = &node {
        if n.resolution_status.as_deref() == Some("unresolved_legacy") {
            resolution_status = "unresolved_legacy".into();
        }
    }

    let related_edges = graph
        .as_ref()
        .map(|g| {
            let id = node.as_ref().map(|n| n.id.as_str()).unwrap_or(evidence_id);
            g.edges
                .iter()
                .filter(|e| e.from == id || e.to == id)
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let derivation_rationale = related_edges
        .iter()
        .find_map(|e| e.match_detail.clone())
        .or_else(|| {
            related_edges.first().and_then(|e| {
                e.derivation
                    .as_ref()
                    .map(|d| format!("{d} ({})", e.confidence_class.as_deref().unwrap_or("unknown")))
            })
        });

    let kind = node
        .as_ref()
        .map(|n| n.kind.as_str())
        .or_else(|| observation.as_ref().map(|o| o.kind.as_str()))
        .unwrap_or("");

    let tab = match kind {
        "process" => Some("processes".into()),
        "injection" => Some("injections".into()),
        "loader" => Some("loader".into()),
        "detection" => Some("tampering".into()),
        "connection" => Some("network".into()),
        "persistence" => Some("persistence".into()),
        "console" => Some("consoles".into()),
        "file" => Some("files".into()),
        _ => None,
    };

    // The observation id is the row key. A PID can belong to several processes.
    let row_key = node
        .as_ref()
        .map(|n| n.id.clone())
        .or_else(|| observation.as_ref().map(|o| o.id.clone()));

    let mut source_run = None;
    let mut source_artifact = None;
    if let Some(obs) = &observation {
        let source = case.observation_source(&obs.id)?;
        let run_id = source.map(|(run_id, _)| run_id).or(obs.first_run_id);
        if let Some(run_id) = run_id {
            source_run = case.list_analysis_runs()?.into_iter().find(|run| run.id == run_id);
            let artifact_id = source.and_then(|(_, artifact)| artifact);
            source_artifact = case.list_source_artifacts()?.into_iter().find(|artifact| {
                match artifact_id {
                    Some(id) => artifact.id == id,
                    None => artifact.run_id == run_id && artifact.role == "stdout",
                }
            });
        }
    }

    let raw_json = observation
        .as_ref()
        .map(|o| o.canonical_json.clone())
        .or_else(|| node.as_ref().map(|n| {
            serde_json::json!({
                "id": n.id,
                "kind": n.kind,
                "label": n.label,
                "detail": n.detail,
                "sourcePlugin": n.source_plugin,
            })
            .to_string()
        }));

    let cited_fields = match kind {
        "process" => vec!["pid".into(), "name".into(), "offset".into(), "createTime".into()],
        "injection" => vec!["pid".into(), "startVpn".into(), "endVpn".into(), "protection".into()],
        "loader" => vec!["pid".into(), "base".into(), "mappedPath".into(), "inLoad".into(), "inMem".into()],
        "detection" => vec!["finding".into(), "pid".into(), "name".into(), "address".into(), "path".into()],
        "connection" => vec!["proto".into(), "localAddr".into(), "foreignAddr".into(), "pid".into()],
        _ => Vec::new(),
    };

    let stale = case.trace_state()?.state == "stale";

    Ok(EvidenceRecord {
        evidence_id: evidence_id.into(),
        resolution_status,
        observation,
        node: node.clone(),
        related_edges,
        source_run,
        source_artifact,
        tab,
        row_key,
        cited_fields,
        derivation_rationale,
        raw_json,
        stale,
        legacy_id: node.and_then(|n| n.legacy_id),
    })
}
