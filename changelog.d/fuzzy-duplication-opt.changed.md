- Fuzzy near-duplicate detection now streams candidate pairs into exact
  seed extension instead of truncating after 10,000 pairs: a deterministic
  token-comparison exploration budget bounds hostile input while normal scans
  explore all eligible pairs, and its warning reports the token-comparison
  budget. Chains are verified in descending seed-evidence order, and
  zero-cell token/line/length-ratio/quality prechecks avoid LCS alignment
  cells (preserving local sub-block splitting and exact-equal fast paths),
  so late high-index clones are no longer starved by the alignment-cell cap.
