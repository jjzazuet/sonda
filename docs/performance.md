# Performance and limits

How fast sonda scans and how its server holds up as analyses pile up,
measured on real repositories, and the limits that bound both.

Measured on 2026-11-10 on an Apple M4 Pro (12 cores, 24 GB), with the
server's PostgreSQL 17 in Docker on the same machine at its default
settings, as [compose.yaml](../compose.yaml) runs it. Other hardware gives
other numbers; how they grow carries over.

## Scanning

| Repository | Files analyzed | Lines of code | 12 workers | 4 workers | 1 worker | Peak memory |
|---|---|---|---|---|---|---|
| [VS Code](https://github.com/microsoft/vscode) (TypeScript) | 14,609 | 4.0 million | 30 s | 66 s | 244 s | 1.7 GB |
| [CPython](https://github.com/python/cpython) (Python, C) | 3,514 | 1.7 million | 6 s | 12 s | 46 s | 550 MB |

The time is a whole `sonda scan`: finding files, analyzing them, detecting
duplication and writing the JSON report. Generated, minified and very large
files are skipped: 979 of VS Code's.

- **Time** grows with lines of code and drops with workers: 4 are almost 4
  times as fast as one, and 12 about 8 times. `--jobs N` sets the number of
  workers; the default is one per CPU.
- **Memory** is mostly the main process, which keeps every file's tokens
  and results until the report is written: about 0.3 to 0.45 GB per
  million lines of code. Each worker adds 40 to 70 MB while files are
  analyzed. Fewer workers barely lower the peak: it's reached as much after
  the workers finish, while duplication is detected across the whole
  repository, as while they run.
- **Per file**, as [configured](configuration.md):
  - files larger than `scan.max_file_size_kb` (1024 KB by default) are
    skipped with a warning;
  - each file gets `scan.file_timeout_secs` (10 s by default) to be parsed
    and matched by every rule; one that runs out is skipped, with a
    warning. Neither scan above has one;
  - each git command, for new code, gets `scan.git_timeout_secs` (120 s).
    Raise it for very large histories.
- **Fuzzy near-duplicates** are off by default. When enabled
  ([ADR-0042](adr/0042-fuzzy-duplication.md)), rare-first anchor groups,
  leader pairing for common groups and deterministic 64-occurrence sampling
  bound candidate generation. Candidate pairs stream directly into exact
  seed extension under a deterministic token-comparison work budget
  (16,000,000 comparisons; about 0.84M on redis and 0.63M on spring-boot),
  with a warning if exhausted. Verification skips chains that fail
  zero-cell token/line/length-ratio/quality checks and ranks the rest by seed
  evidence, so the 10,000,000 alignment-cell cap goes to strong local
  matches first; block size, seed exploration work and alignment cells remain
  capped with deterministic warnings on the truncation caps themselves.
  Timing tests cover both ordinary large inputs and repetitive ones.
  - Caps are global per scan. Capped output is partial and favors rare
    anchors and stronger seed evidence; the final block list is still sorted
    deterministically.
  - Recall limit: defaults `k = 5`, `w = 20` need about 24 consecutive equal
    normalized tokens for an anchor. An ~80%-similar clone with an edit every
    ~5 tokens may share no anchor and be missed; raising `min_similarity_bps`
    does not recover missing anchors.
  - Chaining is greedy: when the next seed does not continue the current
    chain, `chain_seeds` closes it and starts another, which can fragment a
    clone in repetitive code; `split_chain` only handles overlong chunks.

### Disabled fuzzy path: token and cache cost

Measured on 2026-12-24 on Linux x86_64 (16 logical CPUs, 31 GiB RAM), release
builds of `d861699` (base) and the PR head, fuzzy detection disabled and the
default configuration. The repositories were shallow clones at
[redis 8.12.2](https://github.com/redis/redis/tree/048c952b2e2625af56ed152431a18556804a322d)
(`048c952b2e26`) and
[spring-boot v4.2.1](https://github.com/spring-projects/spring-boot/tree/7d86639408f0a37eeb3fddb484b2dc393626a5c9)
(`7d86639408f0`). Times are medians of 3 scans (warm cache and warm load are
medians of 7 alternating runs); peak RSS is GNU time 1.9's `time -v` maximum
resident set size.

| Repository | Build | Tokens | Peak RSS, no/cold cache (MiB) | Cache (MB) | No cache | Cold cache | Warm cache | Warm cache load |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| redis | base `d861699` | 2,226,794 | 135 / 144 | 38.1 | 3.36 s | 3.41 s | 0.74 s | 125 ms |
| redis | PR head | 2,226,794 | 156 / 168 | 56.0 | 3.39 s | 3.54 s | 0.79 s | 173 ms |
| spring-boot | base `d861699` | 3,229,362 | 326 / 333 | 112.0 | 14.67 s | 15.51 s | 3.82 s | 384 ms |
| spring-boot | PR head | 3,229,362 | 352 / 359 | 137.9 | 14.12 s | 15.01 s | 3.50 s | 433 ms |

The token cache (`KEY.tok`) grows exactly from 12 to 20 bytes per token
(redis 26.7 → 44.5 MB, spring-boot 38.8 → 64.6 MB), and total cache size
grows 47% and 23% because the JSON entries are unchanged. Peak RSS rises
about 21 and 26 MiB on the two repositories for the same reason. Scan times
stay within run-to-run noise; the warm-cache load stage (the `-v` "analyzed
files" stage, which includes reading and hashing sources) is about 48 ms
slower on both repositories, hidden by warm-scan variation. The JSON reports
from the base and PR-head binaries were byte-identical with fuzzy disabled.

The measurement command per build, repository and cache state was:

```sh
time -v sonda scan REPO --no-gate -f json -o report.json [--cache=CACHE_DIR]
```

## Scanning faster

`sonda scan --cache` keeps what each file's analysis gave in `.sonda/cache`
(`--cache=DIR` for another directory), and a later scan reuses it for every
file whose bytes, path, configuration and sonda version are the same
([ADR-0030](adr/0030-scan-cache.md)). The report is byte for byte the same
with it and without it; what crosses files is worked out again each scan.

| Repository | No cache | Cold cache | Warm cache |
|---|---|---|---|
| [redis](https://github.com/redis/redis) (C) | 2.2 s | 1.8 s | 0.2 s |
| [curl](https://github.com/curl/curl) (C) | 1.6 s | 1.7 s | 0.2 s |

A scan with a warm cache still reads every file, hashes it and detects
duplication, so it doesn't drop to nothing, and it grows with the size of
the project, not with what changed. The cache is 30 to 40 MB for redis; it
holds findings and token hashes, not source, and ignores itself in git.
After each scan it drops the entries that scan didn't use.

In CI, keep the directory between runs with the platform's cache, keyed by
the commit, falling back to the latest one; a cache from an older commit is
correct, and only the files that changed are analyzed again:

```yaml
- uses: actions/cache@v4
  with:
    path: .sonda/cache
    key: sonda-${{ github.sha }}
    restore-keys: sonda-
- run: sonda scan . --cache
```

Delete the directory if you build sonda yourself between releases: a
development build has the version of the last release, so it can't tell its
own rule changes from the release's.

## Server

A server loaded with 3,149 analyses of three JavaScript and TypeScript
projects of different sizes, 1.26 million tracked issues and a 3.0 GB
database:

| Project | Files | Lines of code | Issues per analysis | Analyses |
|---|---|---|---|---|
| [Ghost](https://github.com/TryGhost/Ghost) | 7,333 | 1.0 million | 19,892 | 359 |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | 651 | 55,000 | 2,258 | 1,114 |
| [NodeGoat](https://github.com/OWASP/NodeGoat) | 44 | 2,200 | 213 | 1,676 |

All but 300 are on `main`; those 300 are on branches and pull requests.

### Pages

The API calls behind the web app's pages, median of five, for the largest
project where a page is per project:

| Page | Time |
|---|---|
| Overview (30 days) | 0.19 s |
| Projects | 0.11 s |
| Project overview | 0.14 s |
| Project activity | 0.01 s |
| An analysis | 0.01 to 0.19 s |
| Issues, all projects | 0.29 s |
| Issues, one project (and its page 100) | 0.25 s (0.32 s) |
| Issues, filtered by severity and type | 0.10 s |
| An issue | 0.01 s |
| Security | 0.03 s |
| Quality gates | 0.02 s |
| Dependencies | 0.02 s |
| Components | 0.13 s |
| Rules | 0.12 s |

The issue lists are the slowest pages, and grow with the issues a project
has open: with each page, they count the matching issues for every filter.

### Uploads

| Project | One at a time | Four at once, same branch |
|---|---|---|
| Ghost | 2.2 s | 5.0 s |
| Juice Shop | 0.18 s | 0.49 s |
| NodeGoat | 0.06 s | 0.12 s |

An upload stores the analysis, matches its issues with the branch's and
recomputes its new code and counts. **Uploads to one branch run one at a
time**: each waits for the one before it, so concurrent CI jobs on the
same branch queue rather than conflict. Uploads to different branches and
projects run in parallel; the database pool has 10 connections.

An upload is refused (`413`, or `422` past a count) beyond:

| Limit | Value |
|---|---|
| Request body, as sent (gzipped) | 128 MB |
| Report, after decompression | 800 MB |
| Files | 200,000 |
| Issues | 2,000,000 |
| Dependencies | 200,000 |

Ghost's report is 12 MB before gzip, so these leave room for repositories
far larger than the ones measured here.

### Storage

The database grows with analyses, mostly their per-file data
(`analysis_files`, 1.5 GB of the 3.0 GB here), then issues and
dependencies. [Retention and storage](server.md#retention-and-storage)
says what's kept, how branch analyses are thinned after 90 days, and how
much each analysis costs.
