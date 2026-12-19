- Opt-in deterministic fuzzy near-duplicate detection under
  `[duplication.fuzzy]` (`enabled`, `min_similarity_bps`, `normalization`):
  warnings in `fuzzy_duplications` (JSON/text/SARIF), four
  `fuzzy_duplicated_lines*` metrics, and optional gating through
  `[[gate.conditions]]` (ADR-0042). Disabled by default with byte-identical
  reports and unchanged exact duplication; the token cache format is
  bumped for normalized token hashes.
