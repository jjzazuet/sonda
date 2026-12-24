- Opt-in deterministic fuzzy near-duplicate detection under
  `[duplication.fuzzy]` (`enabled`, `min_similarity_bps`, `normalization`,
  `same_file`, `min_distinct_tokens`, `min_unique_gram_bps`): warnings in
  `fuzzy_duplications` (JSON/text/SARIF), four `fuzzy_duplicated_lines*`
  metrics, and optional gating through `[[gate.conditions]]` (ADR-0042).
  Cross-file only by default (`same_file = true` opts into within-file
  matches); rare-first anchor groups with bounded pairing and deterministic
  frequent-anchor sampling avoid premature candidate truncation, and
  distinct-token/unique-gram filters reduce repetitive boilerplate.
  `[scan] generated_markers` adds custom generated-file notices without
  changing built-in behavior. Disabled by default with byte-identical
  reports and unchanged exact duplication; the token cache format is
  bumped for normalized token hashes. `min_lines` applies to both original
  and copy spans for fuzzy blocks, and caps/recall/chaining limits are
  documented.
