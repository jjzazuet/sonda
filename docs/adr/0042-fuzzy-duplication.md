# ADR-0042: Opt-in fuzzy near-duplicate detection

- Status: **accepted**
- Date: 2026-12-19

## Context

The exact detector in `duplication.rs` hashes every token's text and finds
maximal identical blocks. It is the authoritative report for exact copies,
but it cannot see code that does the same thing with renamed identifiers,
different literal values, or a few edits (LLM-style near copies).

We want an opt-in warning pass that surfaces those copies without changing
exact detection, metrics, reports or gates when it is disabled. MinHash/LSH
is not used in this prototype: it estimates similarity and does not directly
find contiguous, verifiable clone spans. The pass must stay deterministic,
bounded on hostile input, pure in the domain layer, and free of new
dependencies.

## Decision

### Configuration

`[duplication.fuzzy]` in `sonda.toml`:

```toml
[duplication.fuzzy]
enabled = false
min_similarity_bps = 8000
normalization = "identifiers_and_literals"
```

- `enabled` defaults to `false`.
- `min_similarity_bps` is an integer in `0..=10000` (8000 = 80%).
- `normalization` is one of:
  - `identifiers_and_literals` (default): identifiers and literal values are
    replaced by category placeholders;
  - `identifiers`: only identifiers;
  - `literals`: only literal values;
  - `none`: neither, so matching tolerates edits only.
- Unknown keys and invalid values are configuration errors. `min_tokens` and
  `min_lines` are inherited from `[duplication]`.
- `[[gate.conditions]]` is the only place to gate fuzzy findings. There is
  no `break_gate` or severity flag and no default fuzzy condition.

### Normalized tokens

`analysis::Token` gains `normalized_hash`. `scan_tokens` computes it from the
leaf's grammar kind and text using per-language tables in `lang.rs`; when
fuzzy detection is disabled it equals the exact `hash`.

- Identifiers become a fixed `<identifier>` placeholder.
- Literals become distinct category placeholders: `<string>`, `<number>`,
  `<char>`, `<boolean>`, `<null>`, `<regex>` and `<symbol>`. A string never
  matches a number.
- Keywords, operators, punctuation and structural tokens stay as written.
- The JavaScript/TypeScript `number` leaf kind is shared with the `number`
  type keyword; only tokens containing a digit are treated as numeric
  literals.

The cache format is bumped to version 2: each token in `KEY.tok` is 20 bytes
(exact hash, normalized hash, line). The worker protocol encodes and decodes
the normalized hash too. The cache key already hashes the whole configuration
as JSON, so changing `[duplication.fuzzy]` invalidates entries.

### Exact-overlap policy

Exact detection runs first and remains authoritative. Its **copy** token
spans are masked from the fuzzy pass; exact **original** spans stay active as
fuzzy references. Exact-covered lines (both original and copy sides) are
subtracted from the fuzzy line sets before metrics are computed.

Example:

- `a.py` holds the original block, `b.py` an exact copy, and `c.py` a
  renamed/literal-changed copy.
- Exact detection reports `a.py` → `b.py` and covers both files' lines.
- `b.py`'s copy span is masked, but `a.py` stays available.
- Fuzzy detection reports `c.py` → `a.py`; subtractive line accounting
  counts only `c.py`'s fuzzy lines, so exact and fuzzy metrics do not
  double-count `a.py` or `b.py`.

### Candidate anchors and verification

The pass is deterministic and capped:

1. **Winnowing anchors.** For each contiguous run of unmasked tokens, roll a
   fixed-base FNV hash over normalized k-grams. Effective `k` is
   `min(5, min_tokens)` and window `w` is `min(20, min_tokens - k + 1)`
   (both bounded below by 1); at the defaults (`min_tokens = 100`) this is
   `k = 5`, `w = 20`. Each window keeps its leftmost minimum hash, emitted
   once per distinct position.
2. **Anchor grouping.** Anchors are sorted by `(hash, file, position)`.
   Hashes occurring more than `MAX_ANCHOR_OCCURRENCES = 64` times are
   skipped. Remaining groups produce cross-file/non-overlapping candidate
   pairs in deterministic order up to `MAX_CANDIDATE_PAIRS = 10_000`.
3. **Exact seed extension.** A candidate's k-gram is verified token by token,
   then extended left and right over equal normalized hashes, respecting
   masked tokens, same-file non-overlap and `MAX_BLOCK_TOKENS = 2_000`.
   Identical seeds are deduplicated.
4. **Bounded seed chaining.** Seeds for the same file pair are merged when
   they do not overlap, their gaps are at most `MAX_CHAIN_GAP = 256` tokens,
   the merged span stays within `MAX_BLOCK_TOKENS`, the gap tokens are
   unmasked, and a same-file chain keeps original and copy disjoint.
5. **Alignment verification.** A chain is verified with the normalized-token
   LCS of its two spans (exact equal spans take the linear fast path).
   Alignment cells are bounded by `MAX_VERIFICATION_CELLS = 10_000_000`
   across the pass. The canonical score is:

   ```text
   similarity_bps = matched * 10000 / max(original_tokens, copy_tokens)
   ```

   using integer division, in `0..=10000`. A block must also have
   `matched >= min_tokens` and the copy span at least `min_lines` lines, and
   `similarity_bps >= min_similarity_bps`.
6. **Disjoint output.** Verified blocks are sorted by copy span (then
   original span and score); overlapping copy spans are dropped, mirroring
   the exact detector's disjoint-copy rule.
7. **Caps.** Hitting the anchor-frequency, candidate-pair, block-size or
   verification cap produces a deterministic diagnostic warning in the
   report's `warnings`; no cap depends on thread timing or `HashMap` order.

### Report, text and SARIF

The JSON report adds an additive `fuzzy_duplications` array, omitted when
disabled or empty. Entries have:

```json
{
  "level": "warning",
  "original": { "path": "...", "start_line": 1, "end_line": 11 },
  "copy": { "path": "...", "start_line": 1, "end_line": 11 },
  "similarity_bps": 10000,
  "similarity_percent": 100.0
}
```

`similarity_bps` is canonical. `similarity_percent` is derived from it by a
single helper (`bps / 100.0`) used by JSON, text and SARIF and tested for
round-trip consistency. `REPORT_VERSION` stays 1; entries are ordered
deterministically. Text output gets a separate "Fuzzy duplicated blocks
(warnings)" section, distinct from diagnostic scan warnings. SARIF adds
`duplication/fuzzy` results at level `warning` with `relatedLocations`
pointing at the original (the synthetic rule is only included when results
exist). With fuzzy disabled, JSON, text and SARIF reports are byte-identical
to before.

### Metrics and gate

Four `Metric` variants are added: `fuzzy_duplicated_lines`,
`fuzzy_duplicated_lines_density`, `new_fuzzy_duplicated_lines`,
`new_fuzzy_duplicated_lines_density`. When enabled they are computed from
the fuzzy line sets over code and new-code lines exactly like exact
duplication. When disabled they are absent from `measures`; a condition on
one evaluates as no data with the explicit reason that fuzzy detection is
disabled (or ignored for fewer than 20 new lines first, like exact new-code
duplication). No default gate condition is added.

### Out of scope

Server ingestion/storage/API/web changes, baseline/suppression/issue
projection/triage integration, Multi-root/grouped workspaces, and
MinHash/LSH indexing are outside this change.

## Consequences

- Disabled fuzzy detection changes no report bytes, exact blocks, exact
  metrics, or default gate behavior; the token cache format still changes,
  so old cache entries are misses.
- Matching is approximate by design: winnowing requires a shared anchor
  (`k + w - 1` normalized tokens at defaults), blocks over 2,000 tokens are
  truncated with a warning, and alignment is bounded by the verification
  budget. These bounds keep work near-linear and deterministic on hostile
  or repetitive input.
- Each cached token grows from 12 to 20 bytes, a modest increase in cache
  size for the normalized hash.
- No new dependency is added; the LCS and winnowing logic are small pure
  functions over slices.

## Alternatives

- **MinHash/LSH**: estimates set similarity rather than verifying
  contiguous alignment, requires tuning shingles/bands, and can miss small
  edited clones. Kept as a possible future block-level index optimization.
- **Always-on fuzzy matching**: adds work and warnings to every existing
  scan and would change report output by default, so it is opt-in.
- **Masking both sides of exact blocks**: hides a renamed copy of an exact
  original, which is the motivating case; masking only exact copies keeps
  originals as references.
- **Full suffix-tree / suffix-array matching**: more complex and memory
  hungry; winnowing plus seed extension matches the project's linear-time
  and untrusted-input requirements.
