- The sonda server stores and validates opt-in fuzzy near-duplicate
  warnings (`fuzzy_duplications`, bounded and normalized with canonical
  `similarity_bps`), returns them on analysis details, exposes the four
  fuzzy measure fields and gate condition labels, and serves stored
  source ranges for an analysis. The web app shows advisory fuzzy
  warnings grouped by original span, with a normalized-similarity note,
  a lazy Original/Copy code drawer, conditional fuzzy measure tiles, and
  first-50 caps with Show all/Show fewer controls (ADR-0043). Uploads
  require per-file `metrics.lines` only for files referenced by fuzzy
  warnings.
