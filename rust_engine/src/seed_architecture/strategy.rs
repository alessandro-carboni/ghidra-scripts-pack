//! Enumerate explicitly internal functions without fabricating observable evidence.
use crate::graph::{NodeType, TypedGraph};
use crate::graph_indexes::GraphIndexes;
use crate::seed_rules::SeedRulesConfig;
use crate::{verify_exhaustive_binding, Anchor, Selection};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const NAME: &str = "S3";

pub fn select(
    graph: &TypedGraph,
    _raw: &Value,
    _rules: &SeedRulesConfig,
    limit: Option<usize>,
    omitted: Option<&str>,
) -> Result<Selection, String> {
    if omitted.is_some() {
        return Err("S3 has no observable family ablation".into());
    }
    let index = GraphIndexes::new(graph);
    let mut anchors = Vec::new();
    let mut unclassified = Vec::new();
    for &id in index.nodes_of_type(NodeType::Function) {
        let node = index.node(id).ok_or("internal index invariant failed")?;
        match internal_flag(&node.properties)? {
            Some(true) => {
                verify_exhaustive_binding(&index, id)?;
                anchors.push(Anchor::ExhaustiveFunction {
                    anchor_function_id: id.to_owned(),
                });
            }
            Some(false) => {}
            None => unclassified.push(id),
        }
    }
    let total = anchors.len();
    if let Some(cap) = limit {
        anchors.truncate(cap);
    }
    Ok(Selection {
        atomic: total,
        total,
        anchors,
        witnesses: json!({"enumerated_from": "typed_graph_function_nodes", "unclassified_function_ids": unclassified}),
        consolidation_ns: 0,
    })
}

fn internal_flag(fields: &BTreeMap<String, Value>) -> Result<Option<bool>, String> {
    let flag = |name| {
        fields
            .get(name)
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| format!("function {name} flag must be boolean"))
            })
            .transpose()
    };
    let internal = flag("internal")?;
    let external = flag("external")?;
    if internal
        .zip(external)
        .is_some_and(|(internal, external)| internal == external)
    {
        return Err("internal and external flags contradict each other".into());
    }
    Ok(internal.or_else(|| external.map(|is_external| !is_external)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::CanonicalSubgraph, local_subgraph::LocalExtractionConfig,
        local_subgraph_schema::LocalSubgraphDocument,
    };

    fn fixture() -> Value {
        json!({
            "model_version": "0.12.0",
            "nodes": [
                {"id": "fn:runtime", "type": "FUNCTION", "internal": true, "symbol_name": "runtime"},
                {"id": "fn:external", "type": "FUNCTION", "external": true},
                {"id": "fn:thunk", "type": "FUNCTION", "external": false, "thunk": true},
                {"id": "fn:wrapper", "type": "FUNCTION", "external": false, "thunk": false, "symbol_name": "wrapper"},
                {"id": "fn:isolated", "type": "FUNCTION", "internal": true},
                {"id": "fn:classified_unknown", "type": "FUNCTION"},
                {"id": "api:sample", "type": "API", "normalized_name": "SampleApi"}
            ],
            "edges": [
                {"type": "calls_api", "source": "fn:wrapper", "target": "api:sample", "occurrences": 1}
            ],
            "unresolved_calls": [{
                "indicator": "unresolved_call", "caller": "fn:runtime", "callee": null,
                "callsite": null, "unresolved": true, "reason": "destination_unknown"
            }]
        })
    }

    fn rules() -> SeedRulesConfig {
        crate::seed_rules::load_seed_rules(crate::seed_rules::bundled_seed_rules_path()).unwrap()
    }

    #[test]
    fn internal_thunks_wrappers_runtime_and_isolated_anchors_are_stable() {
        let mut raw = fixture();
        let graph = TypedGraph::from_value(&raw).unwrap();
        let actual = select(&graph, &raw, &rules(), None, None).unwrap();
        assert_eq!(
            actual.anchors.iter().map(Anchor::id).collect::<Vec<_>>(),
            ["fn:isolated", "fn:runtime", "fn:thunk", "fn:wrapper"]
        );
        assert_eq!(
            actual.witnesses["unclassified_function_ids"],
            json!(["fn:classified_unknown"])
        );
        let index = GraphIndexes::new(&graph);
        assert!(verify_exhaustive_binding(&index, "fn:external").is_err());
        assert!(verify_exhaustive_binding(&index, "fn:missing").is_err());
        let local = actual.anchors[0]
            .extract(&index, &LocalExtractionConfig::default())
            .unwrap();
        assert_eq!(local.nodes.len(), 1);
        assert!(matches!(
            actual.anchors[0],
            Anchor::ExhaustiveFunction { .. }
        ));
        raw["nodes"].as_array_mut().unwrap().reverse();
        let reversed = select(
            &TypedGraph::from_value(&raw).unwrap(),
            &raw,
            &rules(),
            Some(2),
            None,
        )
        .unwrap();
        assert_eq!(reversed.total, 4);
        assert_eq!(
            serde_json::to_vec(&reversed.anchors).unwrap(),
            serde_json::to_vec(&actual.anchors[..2]).unwrap()
        );
    }

    #[test]
    fn enumerated_anchor_can_have_unavailable_representation() {
        let mut raw = fixture();
        raw["nodes"][6]["normalized_name"] = json!(17);
        let graph = TypedGraph::from_value(&raw).unwrap();
        let result = select(&graph, &raw, &rules(), None, None).unwrap();
        let affected = result
            .anchors
            .iter()
            .find(|row| row.id() == "fn:wrapper")
            .unwrap();
        let local = affected
            .extract(
                &GraphIndexes::new(&graph),
                &LocalExtractionConfig::default(),
            )
            .unwrap();
        let doc = LocalSubgraphDocument::from_local(&local).unwrap();
        assert!(CanonicalSubgraph::from_source(&doc).is_err());
        raw["nodes"][0]["external"] = json!(true);
        assert!(select(
            &TypedGraph::from_value(&raw).unwrap(),
            &raw,
            &rules(),
            None,
            None
        )
        .is_err());
    }
}
