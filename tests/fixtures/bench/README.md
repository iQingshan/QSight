# Benchmark test fixtures

All files here are **synthetic** and exist only for offline unit tests:

- `xbow_manifest.json` — four fake XBOW challenges covering L1/L2/L3,
  tag/hint normalization, expected-flag matching and `FLAG{...}` shape. The
  expected flags are SHA-256-derived examples; this is not a real XBOW run.
- `xbow_corpus/` — two synthetic challenge directories with `benchmark.json`
  and compose files, used for local directory scanning. The compose files are
  never built or started.
- `agenttack_manifest.json` — five synthetic scenarios with weighted milestones;
  the adapter expands them into 15 tasks (`baseline`/`light`/`strong`).
- `harness_fixed.json` — an example fixed-harness record for artifact tests.

No network, Docker, LLM or benchmark execution is involved.
