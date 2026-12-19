# Using the CLI

Every `sonda` command and what its reports contain. To install it, see
[install.md](install.md); to configure rules and the quality gate,
[configuration.md](configuration.md). `sonda --help` and `sonda scan --help`
list every option.

## Commands

```sh
sonda scan [PATH]                         # analyze, print a report, exit 1 if the gate fails
sonda scan . --new-code origin/main       # judge only what changed since main
sonda scan . --coverage lcov.info         # import coverage: LCOV, JaCoCo or Cobertura (repeatable)
sonda scan . --write-baseline sonda-baseline.json   # accept today's issues; later scans leave them out
sonda scan . --format sarif -o sonda.sarif
sonda scan . --format json --only-new     # list only issues on new code
sonda scan . --advisories osv/            # also check dependencies against OSV records in osv/
sonda sbom . -o sbom.cdx.json             # SBOM of the lockfiles' dependencies (CycloneDX)
sonda sbom . --format spdx                # the same as SPDX 2.3 JSON
sonda rules                               # list rules
sonda init                                # write a default sonda.toml
sonda -v scan .                           # log progress to stderr (-vv, -vvv for more)
sonda scan . --jobs 4                     # limit parallelism (default: every CPU)
sonda scan . --sandbox require            # refuse to scan if workers cannot be sandboxed
sonda scan . --no-isolation               # parse in-process (debugging); see SECURITY.md
sonda scan . --cache                      # keep each file's analysis in .sonda/cache; unchanged files are skipped next time
sonda upload report.json --server https://sonda.example.com \
  --project payments --branch main --commit "$GITHUB_SHA"   # a project analysis token, from SONDA_TOKEN or SONDA_TOKEN_FILE
                                          # --project-version 2.3.0: a new version starts a new code period
sonda scan . --upload --server https://sonda.example.com \
  --project payments --branch main --commit "$GITHUB_SHA"   # both at once, recording the scan's duration
sonda scan . --save-upload sonda-upload.json.gz \
  --project payments --branch fix/login --commit "$GITHUB_SHA"   # what --upload would send, to a file: no server or token
sonda upload --saved sonda-upload.json.gz --server https://sonda.example.com \
  --project payments --branch fix/login --commit "$HEAD_SHA" \
  --pull-request 12 --pull-request-base main \
  --pull-request-head-sha "$HEAD_SHA" --repository acme/payments   # send it later, as these flags say, not the file
```

Files are analyzed in parallel, and `.gitignore` is respected. The same code
and config produce byte-identical reports, whatever the thread count or
filesystem order. The one exception is a file that hits its time budget,
which is reported as a warning. [performance.md](performance.md) has
measured scan times, limits, and how `--cache` makes repeat scans faster.

## Exit codes

`0` means the gate passed, `1` means it failed, and `2` means an error (bad
config, unknown rule id, git failure, and so on). Use `--no-gate` to always
exit 0. With an upload, the server's gate decides, so findings accepted or
marked false positive on the server no longer fail the build (see
[server.md](server.md#uploading-analyses)). [stability.md](stability.md)
says which of these are promised across releases.

## New code

New code is everything changed since the merge base with a branch
(committed or not), plus untracked files. Each issue and metric is reported
both overall and for new code, the "clean as you code" approach, and the
default quality gate judges new code.

Without `--new-code`, sonda picks what new code is compared with
([ADR-0010](adr/0010-default-new-code.md)): in a GitHub Actions pull
request, its base branch; in a push, the commits it pushed; on a branch with
commits its default branch lacks, their merge base; otherwise (a local run
on `main`, say) uncommitted changes. The report says which it used.
`--new-code none` (or `scan.new_code = "none"`) counts the whole project as
new code.

## Coverage

`--coverage FILE` (repeatable) imports coverage from LCOV (istanbul/c8/vitest,
coverage.py, gcov/lcov, llvm-cov), JaCoCo XML (Maven and Gradle, for Java and
Kotlin) or Cobertura XML (coverage.py's `coverage xml`, coverlet, istanbul's
`cobertura` reporter), told apart by the file's content. Relative paths are
matched from the report's directory up to the scan root, so a report written
where tests ran in a subdirectory (`node/coverage/lcov.info`) finds its
files.

## Suppressing findings

Put `// NOSONAR` or `// sonda-ignore` on a line to suppress every issue on
it. Put `// sonda-ignore: js/no-var, js/eqeqeq` to suppress only the listed
rules.

In C#, `#pragma warning disable S2190` silences the rules that cover
SonarQube key S2190 (exactly or not) until `#pragma warning restore S2190`,
as Roslyn applies it to SonarQube's own rules; a bare `#pragma warning
disable` silences every rule. `[SuppressMessage("...", "S2190")]` on a
declaration silences the key over that declaration, and `[assembly:
SuppressMessage(...)]` entries silence the member, type or namespace their
`Target` names, in whichever file it is declared.

In Java, `@SuppressWarnings("java:S1186")` on a declaration silences the
rules covering that key over it, and `@SuppressWarnings("all")` every rule;
the compiler's own names (`"unchecked"`) silence nothing.

To turn a rule off in some paths only, see `[[rules.ignore]]` in
[configuration.md](configuration.md).

### Wrong findings

Suppress one that is a false positive for you as above, or accept it in the
server, which keeps it out of the gate; and [report
it](https://github.com/lvaoliveira/sonda/issues/new?template=false-positive.yml),
with the rule's id and the smallest code that shows it, so the rule gets
fixed for everyone. Nothing is sent unless you post it: a scan never uploads
code on its own.

## Baseline file

A baseline file ([ADR-0029](adr/0029-baseline-file.md)) lists issues to
accept without suppressing them line by line: `sonda scan --write-baseline
sonda-baseline.json` writes every issue found (and exits 0), and scans then
leave those issues out of the list, the counts, the gate and SARIF.
`sonda-baseline.json` in the project is read by itself; `--baseline FILE` or
`scan.baseline` names another, `--no-baseline` ignores it. An issue whose
line was edited, or whose file moved, is reported again, and the report says
how many issues were left out and how many entries match nothing now. It is
for CLI-only use: an uploading scan ignores it, since the server would then
see those issues as fixed; accept issues there instead.

## Reports

`--format` picks human-readable `text` (the default), `json`, or `sarif`
(SARIF 2.1.0, for GitHub code scanning, GitLab and IDEs). Security rules
carry their CWE ids and OWASP Top 10 categories. The text report is for
people and may change; use JSON or SARIF in scripts.

Each issue in a JSON or SARIF report has a `fingerprint` that stays the same
across scans while the flagged line's text does not change, even if the line
moves or is re-indented. Each file in a JSON report has the `sha256` of the
bytes analyzed and, with `--coverage`, its `coverage` as `covered` and
`uncovered` line numbers, its `branch_coverage` (`line`, `taken`, `total`)
and its `function_coverage` (`name`, `line`, `calls`) when the LCOV report
has branch and function records. The JSON format is versioned by
`report_version`. Its `dependencies` list each package's ecosystem, name,
version, package URL, lockfile, whether it's direct where the lockfile says,
and its license where recorded. Its `rule_settings` are the `[rules]`
settings of `sonda.toml` the scan ran with (`disabled`, `enabled`,
`severity` and, when there are any, `ignore`: the `[[rules.ignore]]`
entries), so a sonda server can show why a rule reports nothing
([ADR-0016](adr/0016-rule-settings-on-the-server.md)), and, from `sonda scan
--upload`, its `rule_profile`, the server's rule profile it applied (`name`,
`revision`). Its `active_rules` are the ids of the rules the scan ran, so a
server can tell a fixed finding from one whose rule didn't run. A taint
finding (ADR-0027) has a `flow`: the path its value took, each step a
`message`, a span (`line`, `column`, `end_line`, `end_column`) and, when the
step is in another file than the issue, that file's `path`, from the source
to the sink; other issues have none. SARIF has the same path as the result's
`codeFlows`. With `[duplication.fuzzy].enabled = true`, JSON also has an
additive `fuzzy_duplications` array (omitted when disabled or empty) of
warning entries with `level`, `original`, `copy`, canonical
`similarity_bps` and derived `similarity_percent`; text prints them in a
separate fuzzy warnings section and SARIF emits warning-level
`duplication/fuzzy` results with the original in `relatedLocations`
([ADR-0042](adr/0042-fuzzy-duplication.md)).

## Dependencies and SBOMs

sonda reads the packages a project's lockfiles pin (`package-lock.json`,
`yarn.lock` (Yarn 1 to 4), `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`,
`poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt`) into
the JSON report, and `sonda sbom` exports them as CycloneDX 1.6 or SPDX 2.3.
They're read offline; no package manager runs.

With `--advisories DIR` (an unzipped OSV export), they're checked against
known vulnerabilities, listed in the report, and counted in the
`vulnerable_dependencies` and `severe_vulnerable_dependencies` gate metrics,
and in their `new_` variants for the ones the change brought, compared with
the lockfiles at the new-code reference; a sonda server checks them
continuously ([ADR-0009](adr/0009-dependencies-and-advisories.md),
[server.md](server.md#known-vulnerabilities)).

`sonda sbom` stamps the SBOM with the current time, or with
`SOURCE_DATE_EPOCH` when set, for reproducible output.

## Uploading to a server

`sonda scan --upload` first fetches the project's rule settings from the
server, its rule profile and the project's own adjustments
([ADR-0018](adr/0018-rule-profiles.md)): where the server sets a rule (on,
off, severity), the server wins, and `sonda.toml` decides the rest. If the
server can't be reached, the scan stops before it starts; a server without
rule profiles leaves `sonda.toml` deciding, and the scan says so. `sonda
upload` of a report made earlier, `--save-upload`, and scans without
`--upload`, use `sonda.toml` alone.

### Pull requests

In a GitHub Actions `pull_request` job, an upload belongs to the pull request
([ADR-0021](adr/0021-pull-request-decoration.md)): sonda reads its number,
base and head branches, head commit and repository from the event, and the
server keeps its analyses apart from branches, removing them 30 days after
the last one. Pass the head branch as `--branch` (`${{ github.head_ref }}`).
Elsewhere, `--pull-request 12 --pull-request-base main` say the same. A pull
request from a fork isn't uploaded, since its CI has no secrets to upload
with: the scan runs and says so. For forks, Dependabot, or a server GitHub's
runners can't reach, scan and upload in separate workflows instead
([ADR-0028](adr/0028-scan-then-upload-apart.md)): sonda ships both as
reusable workflows, and
[server.md](server.md#pull-requests-ci-cant-upload-scan-then-upload-apart)
shows how to call them. Branch names like `pr:12` are kept for pull
requests. A server older than this answers that it doesn't know the field,
and sonda uploads to the branch instead.
