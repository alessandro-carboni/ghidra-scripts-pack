# S2 — Eligibility from observable evidence

This opt-in experiment combines the protected detector with resolved API edges and five additional families. String references require an observed value, and category evidence requires a string-reference chain. Constants require a use site and an observed symbolic name, category or API context. Sections require an observed memory-block flag and name. Visibility signals and unresolved records express uncertainty and carry no inferred destination. The trigger IDs, witnesses and evidence kinds distinguish these policies. The legacy call_visibility family is used solely as a compatibility container. A single consolidated seed retains its complete evidence and the original witness remains bound to the input graph digest.

Run with Cargo in the repository root.

```bash
cargo test --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment
cargo run --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment -- typed.json rules/seed_rules.json new-output-dir unlimited
```

Append string, constant, section, visibility or uncertainty to the command to omit only that generic family. This leaves every legacy trigger and all resolved API evidence active. Optional seed limits apply after consolidation.
