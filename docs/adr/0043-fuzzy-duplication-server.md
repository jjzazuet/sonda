# ADR-0043: Fuzzy duplication on the server and in the web app

- Status: **accepted**
- Date: 2026-12-20

## Context

ADR-0042 adds opt-in fuzzy near-duplicate detection to scans: the JSON
report carries `fuzzy_duplications` warnings (canonical `similarity_bps`,
derived `similarity_percent`), four fuzzy metrics and optional gate
conditions. This ADR covers exposing those results on `sonda-server` and
in the web app without changing exact duplication, diagnostic warnings,
issue tracking, triage or baselines.

Fuzzy warnings are advisory, bounded (`10_000` entries at most), and read
only with one analysis. They are not issues: they have no fingerprint, no
triage lifecycle, no baseline and no suppression (NOSONAR, `sonda-ignore`),
and they aren't projected into the issue tracker. That remains out of
scope until a separate lifecycle is designed.

## Decision

### Storage: JSONB on the analysis

Migration `0032_fuzzy_duplications.sql` adds nullable
`analyses.fuzzy_duplications jsonb` with a check that it is null or a JSON
array of at most `10_000` entries. There is no backfill: old analyses have
null and the API shows `[]`.

A single JSONB column was chosen over a child table because entries are
small, bounded, always fetched with their analysis for the read-only card
and never queried, joined, aggregated, triaged or indexed independently.
A child table would add an insert path, an index, retention cleanup and a
join for no query benefit. The `analyses.measures` JSONB already stores
the four fuzzy metric values; no separate metric storage is added.

Absent and present-empty stay distinct in storage (`null` versus `[]`),
though the analysis detail API normalizes both to `[]`.

### Ingest validation

`POST /api/analyses` reads `report.fuzzy_duplications` tolerantly as an
optional raw JSON value (`REPORT_VERSION` stays 1). Before storing, it
validates and normalizes every entry, rejecting malformed input with
`422` through the existing `invalid(...)` path:

- at most `10_000` entries;
- `level` must be `"warning"`;
- `original` and `copy` paths must pass `check_relative_path` and exist in
  the report's `files`;
- `1 <= start_line <= end_line <=` the file's reported `lines`, and the
  values must fit `i32`. A file's line count is required only when a non-empty
  `fuzzy_duplications` references it: uploads with fuzzy absent or an empty
  array may omit `metrics.lines`, while a referenced file without `lines` is
  a clear `422`;
- `0 <= similarity_bps <= 10_000`;
- `similarity_percent` must be finite and agree with `bps / 100.0`.

`similarity_bps` is canonical: stored entries discard the uploaded
percentage and derive `similarity_percent` from it with the same helper
the CLI uses (`sonda_core::similarity_percent`). A rejected upload stores
nothing, as with every other upload validation. Diagnostic `warnings` and
`AnalysisRow.warnings` are unchanged.

### Metrics, labels and gates

`MeasureSet` (`GET /api/projects/{key}`, `GET /api/analyses/{id}` and their
new-code halves) adds nullable `fuzzyDuplicatedLines` and
`fuzzyDuplication` values read from `analyses.measures`:

- `fuzzy_duplicated_lines` / `new_fuzzy_duplicated_lines` →
  `fuzzyDuplicatedLines`;
- `fuzzy_duplicated_lines_density` /
  `new_fuzzy_duplicated_lines_density` → `fuzzyDuplication`.

Missing values stay `null` (fuzzy detection disabled, or an older scan);
an enabled scan's zero stays `0.0`. The server's gate evaluator, metrics
list and condition labels already derive from `Metric::ALL`, so all four
metrics work as server gate conditions with explicit labels:

- `Fuzzy duplicated lines`;
- `Fuzzy duplication` (`%`);
- `Fuzzy duplicated lines on new code`;
- `Fuzzy duplication on new code` (`%`).

When the metric is absent, the condition is `no_data` with the existing
"fuzzy duplication detection is disabled" reason; on new code with fewer
than 20 new lines it is `ignored` ("fewer than 20 new lines"), as in the
CLI. No default fuzzy gate condition is added. Server gate creation,
editing and rejudge accept fuzzy conditions like any other metric.

`new_code::Period.from_scan` also lists `new_fuzzy_duplicated_lines` and
`new_fuzzy_duplicated_lines_density`: like exact duplication on new code,
the server has no per-line fuzzy data to recompute them, so the scan's
values are kept and the project page labels them as coming from the scan.
The server's recount/refresh preserves all four fuzzy measures stored in
`analyses.measures`. Because these new-code fuzzy values are scan-provided,
moving the new-code period does not recompute them; after a period change
they can disagree with server-recomputed new-code values (`new_lines`,
coverage, issue measures) and with values from another scan. Exact
duplication on new code has the same scan-provided limitation.

Overview drill-downs have no fuzzy drill. `drill_for` maps fuzzy metrics
to the generic gate drill instead of the exact duplication drill, whose
data would be misleading.

### Analysis API

`GET /api/analyses/{id}` adds `fuzzyDuplications` (camelCase), fetched in
a separate query next to `rule_settings` rather than widening the
`DetailRow` tuple. Each entry is:

```json
{
  "level": "warning",
  "original": { "path": "a.py", "startLine": 1, "endLine": 11 },
  "copy": { "path": "b.py", "startLine": 1, "endLine": 11 },
  "similarityBps": 8888,
  "similarityPercent": 88.88
}
```

`similarityPercent` is derived from `similarityBps` on output as well.
Absent/old analyses return `[]`.

### Source-range endpoint

`GET /api/analyses/{id}/source?path=<file>&start=<line>&end=<line>`
returns a bounded excerpt of one file as that analysis stored it:

```json
{
  "path": "a.py",
  "language": "python",
  "startLine": 2,
  "endLine": 5,
  "lines": [{ "number": 2, "tokens": [{ "text": "...", "role": "plain" }] }],
  "truncated": false
}
```

- It reads only `analysis_files` joined to `sources` for that analysis id
  and exact path, with parameterized SQL; there is no filesystem access.
- It lives on the read routes, so it has the same auth as other
  `/api/analyses/...` reads.
- `start >= 1` and `end >= start` are required (`400` otherwise); missing
  analysis or file is `404`.
- At most 500 lines are returned; the end is clamped to the file's length,
  and `truncated` says when the request was cut by the cap or file end.
- Languages the server knows are highlighted with
  `sonda_core::highlight::highlight`; unknown languages use `plain`.

### Web app

`AnalysisPage` shows a read-only **Fuzzy near-duplicates** card
(`id=fuzzy-duplications`) only when the analysis has entries. It states
that the warnings are advisory and separate from exact duplication unless
a fuzzy gate condition is configured, and notes that similarity is
computed on normalized tokens (100% means identical after the configured
normalization, not necessarily byte-for-byte). Entries are grouped by
their exact original span: the original is shown once with its copy count,
and each copy keeps its own similarity percentage, full selectable path
and line range, and **Show code** action. To keep a noisy scan (up to 10,000
entries) from rendering all at once, the card shows the first 50 groups and
the first 50 copies within each group, with **Show all**/**Show fewer**
controls; headers keep the true total entry and copy counts. That opens the existing
`Drawer`, lazily fetching both ranges through `analysisSource` and showing
Original and Copy panels side by side on wide screens and stacked on
narrow ones, with path, range, language, loading, retryable errors and
unavailable states. Displayed spans are highlighted with a generalized
warn tone in `CodeViewer`, not a fake severity; the scroll wrapper spans
the longest line so row highlights continue across horizontal scrolling.

Analysis and project pages show a **Fuzzy duplication** measure tile only
when the value is non-null (line count and density on the analysis, and
the scan-provided wording for new code on the project). Disabled or old
scans show no fake zero/no-data tile. Gate pages need no layout change;
the web options and labels include the four fuzzy metrics.

### Compatibility and out of scope

Reports with fuzzy disabled remain byte-identical (ADR-0042); uploads from
older CLIs omit the field and store null. Older servers ignore the extra
report field (tolerant report) and older web app builds ignore the extra
analysis fields. Rollback leaves the nullable column unused.

Out of scope: triage/issue projection, baseline/NOSONAR/suppression,
default fuzzy gate conditions, overview/history trends, a full-file
browser, token-level diff highlighting, editing, AI fixes and multi-root
workspaces.

## Consequences

- Fuzzy warnings and metrics are visible end to end for scans that opt
  in, while absent/disabled scans keep the old layout and null measures.
- Storage and ingest overhead is bounded by the 10,000-entry cap and one
  JSONB column; no extra joins or tables are added.
- The server reuses the CLI's similarity helper, so the stored and
  displayed percentages can never drift from canonical basis points.
- Source excerpts for fuzzy warnings are available only as far as the
  analysis has stored source, capped at 500 lines per side.
