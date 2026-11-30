# S4 — Expanded explicit seed rule profile v0.1

Pass rules/seed_rules_expanded_v0_1.json to the unmodified export-local-subgraphs command with --rules. The 42 original entries are retained exactly at the start of the profile. The profile manifest records the SHA-256, rule schema 0.4.0, individual groups, APIs and technical sources. The profile is closed and requires a new version to change. Taxonomy groups name generic software operations. They supply no functional verdict or evidence of behavior beyond an observed call.

File and resource operations use the existing call_visibility provenance family, with their taxonomy kept separately. Process entries query IDs, modules or process status. Memory entries cover process-local heap and mapping operations. Network entries cover core socket lifecycle, communication and addressing. Maintenance, permission changes and other invasive operations are outside the additions. Neither regex nor wildcard rules are used.

The Typed Graph exporter maps CreateFileA and CreateFileW to CreateFile. Other suffixed names remain explicit where the exporter has no such normalization. Original raw names and callsites remain bound by the existing engine.

Run the fixture with the unchanged engine.

```bash
cargo build --locked --manifest-path rust_engine/Cargo.toml
python scripts/test_expanded_seed_profile.py --engine rust_engine/target/debug/rust_engine
```
