# S1 — Eligibility from resolved external calls

This opt-in experiment delegates to the original detector and adds one evidence-backed generic trigger per anchor with a valid calls_api edge. Direct and resolved indirect calls are eligible. Unresolved records do not supply an API target. The output retains distinct sites in the seed and retains original edges and occurrence counts as witnesses. The compatibility family call_visibility denotes a structural observation, with the explicit experimental trigger and resolved_api witness identifying the policy. No target annotation enters selection.

Run with Cargo in the repository root.

```bash
cargo test --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment
cargo run --locked --manifest-path rust_engine/Cargo.toml --bin seed_architecture --features seed-architecture-experiment -- typed.json rules/seed_rules.json new-output-dir unlimited
```

The optional seed limit uses ascending stable anchor IDs after consolidation. The output separates scientific receipts and timing counters. Graph and rules digests bind the input bytes. Evidence is verified against the Typed Graph before any candidate is dropped by the budget.
