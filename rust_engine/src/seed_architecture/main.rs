#![allow(dead_code)]
// This adapter is opt-in. The original engine and its protected source bytes stay intact.
#[path = "../canonical.rs"]
mod canonical;
#[path = "../canonical_order.rs"]
mod canonical_order;
#[path = "../fingerprint.rs"]
mod fingerprint;
#[path = "../fingerprint_motifs.rs"]
mod fingerprint_motifs;
#[path = "../fingerprint_provenance.rs"]
mod fingerprint_provenance;
#[path = "../graph.rs"]
mod graph;
#[path = "../graph_indexes.rs"]
mod graph_indexes;
#[path = "../local_subgraph.rs"]
mod local_subgraph;
#[path = "../local_subgraph_schema.rs"]
mod local_subgraph_schema;
mod observables;
#[path = "../schema.rs"]
mod schema;
#[path = "../seed_consolidation.rs"]
mod seed_consolidation;
#[path = "../seed_deduplication.rs"]
mod seed_deduplication;
#[path = "../seed_detection.rs"]
mod seed_detection;
#[path = "../seed_limits.rs"]
mod seed_limits;
#[path = "../seed_ordering.rs"]
mod seed_ordering;
#[path = "../seed_rules.rs"]
mod seed_rules;
#[path = "../seed_validation.rs"]
mod seed_validation;
mod strategy;

use canonical::CanonicalSubgraph;
use fingerprint::OsgfFingerprint;
use graph::{NodeType, TypedGraph};
use graph_indexes::GraphIndexes;
use local_subgraph::{LocalExtractionConfig, LocalSubgraph};
use local_subgraph_schema::LocalSubgraphDocument;
use schema::ConsolidatedSeed;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::Path, process, time::Instant};

const SCHEMA: &str = "osgf.seed-architecture/0.1.0";

struct Selection {
    atomic: usize,
    total: usize,
    anchors: Vec<Anchor>,
    witnesses: Value,
    consolidation_ns: u128,
}

fn verify_exhaustive_binding(index: &GraphIndexes<'_>, id: &str) -> Result<(), String> {
    seed_validation::validate_anchor(index, id)?;
    let node = index.node(id).ok_or("missing exhaustive anchor")?;
    if node.properties.get("external") != Some(&Value::Bool(false))
        && node.properties.get("internal") != Some(&Value::Bool(true))
    {
        return Err(format!("{id} is not explicitly internal"));
    }
    if node.properties.get("external") == Some(&Value::Bool(true))
        || node.properties.get("internal") == Some(&Value::Bool(false))
    {
        return Err(format!(
            "{id} has external or conflicting function provenance"
        ));
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Anchor {
    ObservableSeed { seed: ConsolidatedSeed },
    ExhaustiveFunction { anchor_function_id: String },
}

impl Anchor {
    fn id(&self) -> &str {
        match self {
            Self::ObservableSeed { seed } => &seed.anchor_function_id,
            Self::ExhaustiveFunction { anchor_function_id } => anchor_function_id,
        }
    }

    fn extract(
        &self,
        index: &GraphIndexes<'_>,
        config: &LocalExtractionConfig,
    ) -> Result<LocalSubgraph, String> {
        match self {
            Self::ObservableSeed { seed } => {
                local_subgraph::extract_local_subgraph(index, seed, config)
            }
            Self::ExhaustiveFunction { anchor_function_id } => {
                verify_exhaustive_binding(index, anchor_function_id)?;
                local_subgraph::extract_anchor_subgraph(index, anchor_function_id, config)
            }
        }
    }
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_json(file: &Path, value: &impl Serialize) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| err.to_string())?;
    fs::write(file, bytes).map_err(|err| format!("{}: {err}", file.display()))
}

fn observable_selection(
    graph: &TypedGraph,
    candidates: Vec<schema::SeedCandidate>,
    limit: Option<usize>,
    witnesses: Value,
) -> Result<Selection, String> {
    let index = GraphIndexes::new(graph);
    let deduplicated = seed_deduplication::deduplicate_seed_candidates(&candidates)?;
    let atomic = deduplicated.len();
    for candidate in &deduplicated {
        seed_validation::validate_seed_candidate(&index, candidate)?;
    }
    let before_consolidation = Instant::now();
    let result = seed_limits::build_seed_detection_result(
        &deduplicated,
        &seed_limits::SeedDetectionConfig { max_seeds: limit },
    )?;
    Ok(Selection {
        atomic,
        total: result.total_detected,
        anchors: result
            .seeds
            .into_iter()
            .map(|seed| Anchor::ObservableSeed { seed })
            .collect(),
        witnesses,
        consolidation_ns: before_consolidation.elapsed().as_nanos(),
    })
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if !(3..=5).contains(&args.len()) {
        return Err("usage: seed_architecture <typed-graph.json> <seed-rules.json> <new-output-dir> [max-seeds|unlimited] [omit-extra-family]".into());
    }
    let limit = match args.get(3).map(String::as_str) {
        None | Some("unlimited") => None,
        Some(value) => Some(value.parse().map_err(|_| "invalid max-seeds")?),
    };
    let omitted = args.get(4).map(String::as_str);
    let output = Path::new(&args[2]);
    let total_start = Instant::now();
    let load_start = Instant::now();
    let raw = fs::read(&args[0]).map_err(|err| err.to_string())?;
    let graph_value: Value = serde_json::from_slice(&raw).map_err(|err| err.to_string())?;
    let graph = TypedGraph::from_value(&graph_value)?;
    let index = GraphIndexes::new(&graph);
    let graph_load_ns = load_start.elapsed().as_nanos();
    let rules = seed_rules::load_seed_rules(&args[1])?;
    let rules_hash = sha(&fs::read(&args[1]).map_err(|err| err.to_string())?);
    let select_start = Instant::now();
    let selected = strategy::select(&graph, &graph_value, &rules, limit, omitted)?;
    let selection_total_ns = select_start.elapsed().as_nanos();
    let extraction = LocalExtractionConfig {
        caller_depth: 1,
        callee_depth: 2,
        max_function_nodes: Some(64),
        max_evidence_nodes: Some(512),
        max_total_nodes: Some(576),
        max_edges: Some(2048),
    };

    fs::create_dir(output).map_err(|err| format!("{}: {err}", output.display()))?;
    let mut rows = Vec::new();
    let mut subgraph_ns = 0;
    let mut fingerprint_ns = 0;
    for (position, anchor) in selected.anchors.iter().enumerate() {
        let extract_start = Instant::now();
        let local = anchor
            .extract(&index, &extraction)
            .and_then(|local| LocalSubgraphDocument::from_local(&local));
        subgraph_ns += extract_start.elapsed().as_nanos();
        let mut row = json!({
            "anchor": anchor, "anchor_function_id": anchor.id(), "position": position + 1,
            "subgraph": null, "fingerprint": null, "failure": null
        });
        match local {
            Err(error) => row["failure"] = json!({"phase": "subgraph", "message": error}),
            Ok(local) => {
                row["subgraph"] = json!({
                    "function_ids": local.nodes.iter().filter(|node| node.node_type == NodeType::Function)
                        .map(|node| &node.id).collect::<Vec<_>>(),
                    "counts": local.truncation.counts,
                    "truncated": local.truncation.truncated
                });
                let fingerprint_start = Instant::now();
                let documents = (|| {
                    let canonical = CanonicalSubgraph::from_source(&local)?;
                    let fp = OsgfFingerprint::from_canonical(&canonical)?;
                    let provenance = fp.resolve_provenance(&canonical)?;
                    let canonical_bytes = canonical.to_json_pretty()?;
                    let fp_bytes = fp.to_json_pretty(&canonical)?;
                    Ok::<_, String>((canonical, fp, provenance, canonical_bytes, fp_bytes))
                })();
                fingerprint_ns += fingerprint_start.elapsed().as_nanos();
                match documents {
                    Err(error) => {
                        row["failure"] = json!({"phase": "fingerprint", "message": error})
                    }
                    Ok((canonical, fp, provenance, canonical_bytes, fp_bytes)) => {
                        let c_file = format!("{position:05}.canonical.json");
                        let f_file = format!("{position:05}.fingerprint.json");
                        let p_file = format!("{position:05}.provenance.json");
                        fs::write(output.join(&c_file), canonical_bytes)
                            .map_err(|err| err.to_string())?;
                        fs::write(output.join(&f_file), fp_bytes).map_err(|err| err.to_string())?;
                        write_json(&output.join(&p_file), &provenance)?;
                        row["fingerprint"] = json!({
                            "canonical_file": c_file, "fingerprint_file": f_file,
                            "provenance_file": p_file, "canonical_digest": canonical.canonical_digest,
                            "fingerprint_digest": fp.fingerprint_digest, "semantic_digest": fp.semantic_digest
                        });
                    }
                }
            }
        }
        rows.push(row);
    }

    let receipt = json!({
        "schema": SCHEMA, "strategy": strategy::NAME, "source_graph_sha256": sha(&raw),
        "rules_sha256": rules_hash, "max_seeds": limit, "omit_extra_family": omitted,
        "candidate_count": selected.atomic, "consolidated_count": selected.total,
        "returned_count": selected.anchors.len(), "extraction_config": extraction,
        "witnesses": selected.witnesses, "rows": rows
    });
    write_json(&output.join("receipt.json"), &receipt)?;
    let performance = json!({
        "graph_load_ns": graph_load_ns, "selection_total_ns": selection_total_ns,
        "candidate_and_binding_ns": selection_total_ns.saturating_sub(selected.consolidation_ns),
        "consolidation_ns": selected.consolidation_ns, "subgraph_ns": subgraph_ns,
        "fingerprint_ns": fingerprint_ns, "whole_ns": total_start.elapsed().as_nanos()
    });
    write_json(&output.join("performance.json"), &performance)
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        process::exit(1);
    }
}
