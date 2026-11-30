//! Structural eligibility for the extra S2 families.
use crate::graph::{EdgeType, GraphEdge, GraphNode, TypedGraph};
use crate::graph_indexes::GraphIndexes;
use crate::schema::{build_seed_id, SeedCandidate, SeedEvidence, SeedTriggerFamily};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const FAMILIES: [&str; 5] = ["string", "constant", "section", "visibility", "uncertainty"];

pub fn collect(
    graph: &TypedGraph,
    omitted: Option<&str>,
) -> Result<(Vec<SeedCandidate>, Vec<Value>), String> {
    if omitted.is_some_and(|family| !FAMILIES.contains(&family)) {
        return Err("unrecognized S2 ablation family".into());
    }
    let index = GraphIndexes::new(graph);
    let mut output = Observations::default();
    for edge in graph.edges() {
        let properties = &edge.properties;
        let node = index.node(&edge.target).ok_or("missing evidence node")?;
        let fields = &node.properties;
        match edge.edge_type {
            EdgeType::ReferencesString if omitted != Some("string") => {
                if let Some(value) = text(fields, "value")? {
                    output.node(
                        "string",
                        "string",
                        "references_string",
                        value,
                        sites(properties, "reference_sites")?,
                        edge,
                        node,
                    )?;
                    for next in index
                        .outgoing(&node.id)
                        .iter()
                        .filter(|e| e.edge_type == EdgeType::HasStringCategory)
                    {
                        let category = index.node(&next.target).ok_or("missing string category")?;
                        if let Some(value) = text(&category.properties, "category")? {
                            output.push("string", &edge.source, vec![SeedEvidence {
                                kind: "string_category".into(), value, node_id: Some(category.id.clone()),
                                edge_type: Some("has_string_category".into()), callsite: None,
                            }], json!({"edge": edge, "string": node, "category_edge": next, "category": category}))?;
                        }
                    }
                }
            }
            EdgeType::UsesConstant if omitted != Some("constant") => {
                let locations = list(properties, "use_sites")?;
                if locations.is_empty() {
                    continue;
                }
                let names = list(fields, "symbolic_names")?;
                let classified = text(fields, "category")?.is_some_and(|category| {
                    !matches!(category.as_str(), "unknown" | "uncategorized")
                });
                let has_api_context = !list(properties, "context_apis")?.is_empty();
                let value = if !names.is_empty() {
                    Some(names.into_iter().collect::<Vec<_>>().join("|"))
                } else if classified || has_api_context {
                    text(fields, "value_hex")?
                } else {
                    None
                };
                if let Some(value) = value {
                    output.node(
                        "constant",
                        "constant",
                        "uses_constant",
                        value,
                        locations.into_iter().map(Some).collect(),
                        edge,
                        node,
                    )?;
                }
            }
            EdgeType::BelongsToSection if omitted != Some("section") => {
                let mut available = false;
                for property in ["read", "write", "execute", "initialized", "suspicious"] {
                    if let Some(flag) = fields.get(property).filter(|v| !v.is_null()) {
                        if !flag.is_boolean() {
                            return Err(format!("invalid section {property}"));
                        }
                        available = true;
                    }
                }
                if available {
                    if let Some(value) = text(fields, "name")? {
                        output.node(
                            "section",
                            "section",
                            "belongs_to_section",
                            value,
                            vec![None],
                            edge,
                            node,
                        )?;
                    }
                }
            }
            EdgeType::ContainsIndirectCall if omitted != Some("visibility") => {
                for signal in list(fields, "signals")? {
                    let field = match signal.as_str() {
                        "indirect_call" => "indirect_callsites",
                        "unresolved_call" => "unresolved_indirect_callsites",
                        "dynamic_dispatch" => "dynamic_dispatch_callsites",
                        _ => continue,
                    };
                    output.node(
                        "visibility",
                        "visibility_signal",
                        "contains_indirect_call",
                        signal,
                        sites(fields, field)?,
                        edge,
                        node,
                    )?;
                }
            }
            _ => {}
        }
    }
    if omitted != Some("uncertainty") {
        for call in graph.unresolved_calls() {
            output.push(
                "uncertainty",
                &call.caller,
                vec![SeedEvidence {
                    kind: "unresolved_call".into(),
                    value: call.reason.trim().to_owned(),
                    node_id: None,
                    edge_type: None,
                    callsite: call.callsite.as_deref().map(str::trim).map(str::to_owned),
                }],
                json!({"observed_uncertainty": call}),
            )?;
        }
    }
    output.witnesses.sort_by_key(|row| row.to_string());
    output.witnesses.dedup();
    Ok((output.candidates, output.witnesses))
}

#[derive(Default)]
struct Observations {
    candidates: Vec<SeedCandidate>,
    witnesses: Vec<Value>,
}

impl Observations {
    #[allow(clippy::too_many_arguments)]
    fn node(
        &mut self,
        family: &str,
        kind: &str,
        relation: &str,
        value: String,
        sites: Vec<Option<String>>,
        edge: &GraphEdge,
        node: &GraphNode,
    ) -> Result<(), String> {
        let evidence = sites
            .into_iter()
            .map(|callsite| SeedEvidence {
                kind: kind.into(),
                value: value.clone(),
                node_id: Some(node.id.clone()),
                edge_type: Some(relation.into()),
                callsite,
            })
            .collect();
        self.push(
            family,
            &edge.source,
            evidence,
            json!({"edge": edge, "node": node}),
        )
    }

    fn push(
        &mut self,
        family: &str,
        anchor: &str,
        evidence: Vec<SeedEvidence>,
        witness: Value,
    ) -> Result<(), String> {
        let trigger = format!("experimental.observable.{family}");
        self.candidates.push(SeedCandidate {
            seed_id: build_seed_id(anchor, &trigger)?,
            anchor_function_id: anchor.into(),
            trigger_id: trigger,
            family: SeedTriggerFamily::CallVisibility,
            evidence,
            reason: format!("Function has observed {family} evidence"),
        });
        self.witnesses
            .push(json!({"family": family, "anchor": anchor, "witness": witness}));
        Ok(())
    }
}

fn text(fields: &BTreeMap<String, Value>, key: &str) -> Result<Option<String>, String> {
    fields
        .get(key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .map(|text| text.trim().to_owned())
                .ok_or_else(|| format!("{key} must be a string"))
        })
        .transpose()
        .map(|value| value.filter(|text| !text.is_empty()))
}

fn list(fields: &BTreeMap<String, Value>, key: &str) -> Result<BTreeSet<String>, String> {
    let Some(value) = fields.get(key) else {
        return Ok(BTreeSet::new());
    };
    value
        .as_array()
        .ok_or_else(|| format!("{key} must be a list"))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("invalid {key} value"))
        })
        .collect()
}

fn sites(fields: &BTreeMap<String, Value>, key: &str) -> Result<Vec<Option<String>>, String> {
    let items = list(fields, key)?;
    Ok(if items.is_empty() {
        vec![None]
    } else {
        items.into_iter().map(Some).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/seed_detection.json")).unwrap()
    }

    #[test]
    fn all_five_families_require_and_preserve_structural_witnesses() {
        let raw = fixture();
        let graph = TypedGraph::from_value(&raw).unwrap();
        let (candidates, witnesses) = collect(&graph, None).unwrap();
        let index = GraphIndexes::new(&graph);
        for candidate in &candidates {
            crate::seed_validation::validate_seed_candidate(&index, candidate).unwrap();
        }
        let kinds: BTreeSet<_> = candidates
            .iter()
            .flat_map(|candidate| &candidate.evidence)
            .map(|item| item.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            BTreeSet::from([
                "constant",
                "section",
                "string",
                "string_category",
                "unresolved_call",
                "visibility_signal"
            ])
        );
        let result =
            crate::observable_selection(&graph, candidates, None, json!(witnesses)).unwrap();
        assert_eq!(result.total, 1);
        assert_eq!(result.anchors[0].id(), "fn:00401000");
        for family in FAMILIES {
            let (_, rows) = collect(&graph, Some(family)).unwrap();
            assert!(rows.iter().all(|row| row["family"] != family));
        }
    }

    #[test]
    fn orphan_categories_bare_immediates_missing_and_malformed_evidence() {
        let mut raw = fixture();
        raw["edges"]
            .as_array_mut()
            .unwrap()
            .retain(|edge| edge["type"] != "references_string");
        raw["nodes"][6].as_object_mut().unwrap().remove("category");
        raw["nodes"][6]
            .as_object_mut()
            .unwrap()
            .remove("symbolic_names");
        for edge in raw["edges"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|edge| edge["type"] == "uses_constant")
        {
            edge.as_object_mut().unwrap().remove("context_apis");
        }
        raw["nodes"][7]
            .as_object_mut()
            .unwrap()
            .remove("suspicious");
        let (candidates, _) = collect(&TypedGraph::from_value(&raw).unwrap(), None).unwrap();
        assert!(candidates
            .iter()
            .flat_map(|candidate| &candidate.evidence)
            .all(|item| matches!(item.kind.as_str(), "unresolved_call" | "visibility_signal")));
        raw["nodes"][7]["suspicious"] = json!("yes");
        assert!(collect(&TypedGraph::from_value(&raw).unwrap(), None).is_err());
    }
}
