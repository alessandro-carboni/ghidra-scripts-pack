"""Run the expanded rule-profile contract against the unchanged Rust engine."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules"
BASELINE = RULES / "seed_rules.json"
PROFILE = RULES / "seed_rules_expanded_v0_1.json"
METADATA = RULES / "seed_rules_expanded_v0_1.manifest.json"


def load(path):
    return json.loads(path.read_bytes())


def fixture():
    # The normalized string is what the detector matches. Originals stay provenance.
    observations = [
        ("VirtualAlloc", ["VirtualAlloc"]),
        ("CreateFile", ["CreateFileA", "CreateFileW"]),
        ("GetFileAttributesW", ["GetFileAttributesW"]),
        ("K32GetProcessMemoryInfo", ["K32GetProcessMemoryInfo"]),
        ("FindResourceW", ["FindResourceW"]),
        ("closesocket", ["closesocket"]),
        ("HeapAlloc", ["HeapAlloc"]),
        ("ExperimentalOtherApi", ["ExperimentalOtherApi"]),
        ("heapalloc", ["heapalloc"]),
    ]
    nodes, edges = [], []
    for number, (name, originals) in enumerate(observations):
        function_id, api_id = f"fn:{number:08x}", f"api:case{number}"
        nodes.extend(
            [
                {"id": function_id, "type": "FUNCTION", "internal": True, "external": False},
                {"id": api_id, "type": "API", "normalized_name": name, "original_names": originals},
            ]
        )
        edges.append(
            {
                "source": function_id,
                "target": api_id,
                "type": "calls_api",
                "direct": True,
                "callsites": [f"{number:08x}"],
                "occurrences": 1,
            }
        )
    return {"typed_graph": {"model_version": "0.12.0", "nodes": nodes, "edges": edges, "unresolved_calls": []}}


def check(engine):
    legacy, expanded, meta = map(load, (BASELINE, PROFILE, METADATA))
    old_count = len(legacy["rules"])
    additions = expanded["rules"][old_count:]
    assert meta["profile"] == "osgf.seed-rules-expanded/0.1.0"
    assert meta["rule_schema"] == expanded["schema_version"] == legacy["schema_version"]
    assert expanded["rules"][:old_count] == legacy["rules"]
    assert meta["baseline_count"] == old_count and meta["added_count"] == len(additions)
    assert meta["sha256"] == hashlib.sha256(PROFILE.read_bytes()).hexdigest()
    assert {rule["match"]["normalized_name"] for rule in additions} == {api for category in meta["taxonomy"].values() for api in category["apis"]}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        report = work / "report.json"
        report.write_text(json.dumps(fixture()), encoding="utf-8")

        def export(rules, name):
            output = work / name
            command = [str(engine), "export-local-subgraphs", str(report), str(output), "--rules", str(rules)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
            return result, output

        base, old = export(BASELINE, "legacy")
        first, one = export(PROFILE, "one")
        second, two = export(PROFILE, "two")
        for result in (base, first, second):
            assert result.returncode == 0, result.stderr
        assert {file.name: file.read_bytes() for file in one.iterdir()} == {file.name: file.read_bytes() for file in two.iterdir()}

        def observations(folder):
            seeds = load(folder / "manifest.json")["seed_detection"]["seeds"]
            return {item["anchor_function_id"]: item for item in seeds}

        original = observations(old)
        actual = observations(one)
        assert list(original) == ["fn:00000000"]
        assert actual["fn:00000000"] == original["fn:00000000"]
        assert list(actual) == [f"fn:{number:08x}" for number in range(7)]
        for number, seed in enumerate(actual.values()):
            (evidence,) = seed["evidence"]
            assert evidence["node_id"] == f"api:case{number}"
            assert evidence["edge_type"] == "calls_api"
            assert evidence["callsite"] == f"{number:08x}"

        duplicate, malformed = copy.deepcopy(expanded), copy.deepcopy(expanded)
        duplicate["rules"].append(duplicate["rules"][-1].copy())
        malformed["rules"][-1]["match"]["normalized_name"] = ""
        for profile, case, message in [(duplicate, "duplicate", "duplicate"), (malformed, "malformed", "normalized_name")]:
            path = work / f"{case}.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            result, output = export(path, case)
            assert result.returncode != 0 and message in result.stderr and not output.exists()
    print(f"S4 profile verified: {old_count} preserved rules, {len(additions)} additions, exact deterministic rerun")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    check(parser.parse_args().engine.resolve())
