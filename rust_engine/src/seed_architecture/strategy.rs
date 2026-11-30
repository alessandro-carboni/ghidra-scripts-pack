//! S2 combines resolved API and additional structural observables with legacy eligibility.
use crate::graph::{EdgeType, GraphEdge, TypedGraph};
use crate::graph_indexes::GraphIndexes;
use crate::schema::{build_seed_id, SeedCandidate, SeedEvidence, SeedTriggerFamily};
use crate::seed_rules::SeedRulesConfig;
use crate::{observable_selection, Selection};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const NAME: &str = "S2";
const API_TRIGGER: &str = "experimental.resolved_external_api";

pub fn select(
    graph: &TypedGraph,
    raw: &Value,
    rules: &SeedRulesConfig,
    limit: Option<usize>,
    omitted: Option<&str>,
) -> Result<Selection, String> {
    let mut combined = crate::seed_detection::detect_seed_candidates(raw, rules)?;
    let (candidates, witnesses) = api_candidates(graph)?;
    combined.extend(candidates);
    let (observed, additional) = crate::observables::collect(graph, omitted)?;
    combined.extend(observed);
    observable_selection(
        graph,
        combined,
        limit,
        json!({"resolved_api": witnesses, "additional": additional}),
    )
}

fn api_candidates(graph: &TypedGraph) -> Result<(Vec<SeedCandidate>, Vec<&GraphEdge>), String> {
    let index = GraphIndexes::new(graph);
    let mut candidates = Vec::new();
    let mut witnesses = Vec::new();
    for edge in graph
        .edges()
        .iter()
        .filter(|edge| edge.edge_type == EdgeType::CallsApi)
    {
        let node = index.node(&edge.target).ok_or("missing calls_api target")?;
        let value = node
            .properties
            .get("normalized_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or("invalid resolved API name")?;
        let properties = &edge.properties;
        for flag in ["direct", "indirect"] {
            if properties
                .get(flag)
                .is_some_and(|value| !value.is_boolean())
            {
                return Err(format!("malformed calls_api {flag} flag"));
            }
        }
        if properties.get("direct") == Some(&Value::Bool(false))
            && properties.get("indirect") == Some(&Value::Bool(false))
        {
            return Err("resolved API edge has neither direct nor indirect provenance".into());
        }
        if properties
            .get("occurrences")
            .is_some_and(|value| !value.as_u64().is_some_and(|count| count > 0))
        {
            return Err("invalid calls_api occurrence count".into());
        }

        let evidence = callsites(edge)?
            .into_iter()
            .map(|callsite| SeedEvidence {
                kind: "api".into(),
                value: value.into(),
                node_id: Some(edge.target.clone()),
                edge_type: Some("calls_api".into()),
                callsite,
            })
            .collect();
        candidates.push(SeedCandidate {
            seed_id: build_seed_id(&edge.source, API_TRIGGER)?,
            anchor_function_id: edge.source.clone(),
            trigger_id: API_TRIGGER.into(),
            family: SeedTriggerFamily::CallVisibility,
            evidence,
            reason: "Function has a resolved external API relation".into(),
        });
        witnesses.push(edge);
    }
    witnesses.sort_by_key(|edge| serde_json::to_string(edge).expect("graph edge is serializable"));
    Ok((candidates, witnesses))
}

fn callsites(edge: &GraphEdge) -> Result<BTreeSet<Option<String>>, String> {
    fn site(value: &Value) -> Result<Option<String>, String> {
        value
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| Some(value.to_string()))
            .ok_or_else(|| "malformed calls_api callsite".into())
    }
    let properties = &edge.properties;
    if let Some(declared) = properties.get("callsites") {
        let sites = declared
            .as_array()
            .ok_or("calls_api callsites must be an array")?
            .iter()
            .map(site)
            .collect::<Result<BTreeSet<_>, _>>()?;
        if !sites.is_empty() {
            return Ok(sites);
        }
    }
    let fallback = properties
        .get("callsite")
        .filter(|value| !value.is_null())
        .map(site)
        .transpose()?;
    Ok(BTreeSet::from([fallback.flatten()]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Anchor;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/seed_detection.json")).unwrap()
    }

    fn add_generic_api(raw: &mut Value) {
        raw["nodes"].as_array_mut().unwrap().push(json!({
            "type": "API", "id": "api:ExperimentalUnknown", "normalized_name": "ExperimentalUnknown"
        }));
        raw["edges"].as_array_mut().unwrap().push(json!({
            "type": "calls_api", "source": "fn:00402000", "target": "api:ExperimentalUnknown",
            "indirect": true, "direct": false, "callsites": ["00402007", "00402002", "00402002"],
            "occurrences": 3
        }));
    }

    #[test]
    fn includes_historical_and_indirect_unlisted_apis_with_exact_provenance() {
        let mut raw = fixture();
        add_generic_api(&mut raw);
        let graph = TypedGraph::from_value(&raw).unwrap();
        let rules =
            crate::seed_rules::load_seed_rules(crate::seed_rules::bundled_seed_rules_path())
                .unwrap();
        let numbers = crate::seed_detection::detect_seed_candidates(&raw, &rules).unwrap();
        let baseline: BTreeSet<_> = numbers
            .iter()
            .map(|row| row.anchor_function_id.as_str())
            .collect();
        let result = select(&graph, &raw, &rules, None, None).unwrap();
        let actual: BTreeSet<_> = result.anchors.iter().map(Anchor::id).collect();
        assert!(baseline.is_subset(&actual));
        let index = GraphIndexes::new(&graph);
        for anchor in &result.anchors {
            if let Anchor::ObservableSeed { seed } = anchor {
                crate::seed_validation::validate_consolidated_seed(&index, seed).unwrap();
            }
        }
        let seed = result
            .anchors
            .iter()
            .find(|entry| entry.id() == "fn:00402000")
            .unwrap();
        let Anchor::ObservableSeed { seed } = seed else {
            panic!("observable seed expected")
        };
        assert_eq!(
            seed.evidence
                .iter()
                .filter(|entry| entry.value == "ExperimentalUnknown")
                .count(),
            2
        );
        assert!(result.witnesses["resolved_api"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["target"] == "api:ExperimentalUnknown" && edge["occurrences"] == 3));
        assert!(result.witnesses["resolved_api"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| edge["type"] == "calls_api"));

        let capped = select(&graph, &raw, &rules, Some(1), None).unwrap();
        assert_eq!(capped.total, result.total);
        assert_eq!(capped.anchors[0].id(), result.anchors[0].id());
        assert!(result.anchors.windows(2).all(|a| a[0].id() < a[1].id()));
        raw["nodes"].as_array_mut().unwrap().reverse();
        raw["edges"].as_array_mut().unwrap().reverse();
        let reordered = select(
            &TypedGraph::from_value(&raw).unwrap(),
            &raw,
            &rules,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&result.anchors).unwrap(),
            serde_json::to_vec(&reordered.anchors).unwrap()
        );
        assert_eq!(result.witnesses, reordered.witnesses);
    }

    #[test]
    fn malformed_or_unresolved_graph_records_are_never_used_as_resolved_api() {
        let mut raw = fixture();
        add_generic_api(&mut raw);
        let graph = TypedGraph::from_value(&raw).unwrap();
        let (candidates, _) = api_candidates(&graph).unwrap();
        assert!(candidates
            .iter()
            .flat_map(|candidate| &candidate.evidence)
            .all(|item| item.kind == "api"));
        let edge = raw["edges"].as_array_mut().unwrap().last_mut().unwrap();
        edge["callsites"] = json!([10]);
        assert!(api_candidates(&TypedGraph::from_value(&raw).unwrap()).is_err());
        raw["edges"].as_array_mut().unwrap().last_mut().unwrap()["unresolved"] = json!(true);
        assert!(TypedGraph::from_value(&raw).is_err());
    }
}
