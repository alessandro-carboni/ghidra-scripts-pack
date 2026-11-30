# S3 — All represented internal functions

This opt-in experiment enumerates explicitly internal FUNCTION nodes in stable anchor order. Internal thunks, wrappers, runtime, isolated and unsymbolized functions are included. Explicit external nodes are excluded. Functions with neither classification flag are returned as unclassified IDs, and contradictory flags fail validation. Labels and symbol names do not affect selection.

The receipt uses the exhaustive_function anchor variant and binds it to the source graph digest. The shared extractor consumes an explicit research anchor with identical graph limits. Its canonical document retains the existing anchor ID formatting for compatibility, so the complete receipt is needed to distinguish exhaustive anchors from observable seeds. No seed evidence is invented. Unavailable representations are recorded as stage failures.

```bash
cargo test --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment
cargo run --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment -- typed.json rules/seed_rules.json new-output-dir unlimited
```
