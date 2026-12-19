# Supported languages

Every language below is parsed, measured (lines of code, functions,
cyclomatic and cognitive complexity, comments, duplication) and checked by
rules for bugs, vulnerabilities and code smells, and has taint analysis.
How many rules each has, and how closely they match SonarQube's, differs a
lot, so don't expect the same depth everywhere.

| Language | Files | Rules in 0.4.0 | Depth |
|---|---|---|---|
| Java | `.java` | 706 | **Broad**: 691 of SonarQube's 703 Java rules covered exactly, 12 partly |
| JavaScript | `.js` `.mjs` `.cjs` `.jsx` | 477 | **Broad**: 418 of SonarQube's 461 covered exactly, 41 partly |
| TypeScript | `.ts` `.mts` `.cts` `.tsx`, and the `<script>` of `.vue` files | 462 (517 in `.tsx`) | **Broad**: 438 of SonarQube's 481 covered exactly, 41 partly |
| C# | `.cs` | 453 | **Broad**: 429 of SonarQube's 446 covered exactly, 15 partly |
| Python | `.py` `.pyi` | 410 | **Broad**: 384 of SonarQube's 397 covered exactly, 12 partly |
| Rust | `.rs` | 87 (96 since) | **Growing**: 38 of SonarQube's 85 covered exactly, 38 partly; since 0.4.0, all 85: 40 exactly, 45 partly |
| C and C++ | `.c` `.h`, `.cc` `.cpp` `.cxx` `.c++` `.hpp` `.hh` `.hxx` | 32 (C), 60 (C++) | **Focused**: a smaller rule set, not compared with SonarQube's |
| Ruby | `.rb` `.rake` `.gemspec` `.ru` | 51 (77 since) | **Focused**: new in 0.4.0; since then all of SonarQube's 42, 38 exactly and 4 partly ([ADR-0036](adr/0036-go-ruby-parity.md)) |
| PHP | `.php` `.phtml` and older `.php3` to `.php7`, `.phps` | 47 (188 since) | **Focused**: new in 0.4.0; 13 of SonarQube's 232 covered exactly, since then 170 exactly and 1 partly ([ADR-0037](adr/0037-php-parity.md), [ADR-0038](adr/0038-php-parity-2.md), [ADR-0039](adr/0039-php-parity-3.md), [ADR-0040](adr/0040-php-parity-4.md), [ADR-0041](adr/0041-php-parity-5.md)) |
| Go | `.go` | 41 (64 since) | **Focused**: new in 0.4.0; since then all of SonarQube's 36, 32 exactly and 4 partly ([ADR-0036](adr/0036-go-ruby-parity.md)) |

- **Rules** counts include the dozen `common/*` rules (complexity, length,
  parameters, ...) every language shares. `sonda rules` lists them all, and
  [rules.md](rules.md) is the full catalog.
- **Depth** compares the catalog with SonarQube's rules for the language
  ([ADR-0007](adr/0007-sonarqube-rule-parity.md)); the figures and what's
  left are in [sonar-parity/](sonar-parity/README.md), refreshed with
  `scripts/sonar_parity.py`. Findings compared on real projects are in
  [sonar-parity/differences.md](sonar-parity/differences.md).
- **Taint analysis** follows a value from a request into a query, a command,
  a path and other sinks, and reports the path it took: across the
  project's files for every language but C#, whose rules follow it within a
  file, through the functions it calls. Details below.

Kotlin isn't analyzed yet ([roadmap](roadmap.md#scanner-additions)).

## How it works

Each file is parsed with [tree-sitter](https://tree-sitter.github.io/). sonda
runs the rules' queries and structural checks on it and collects metrics and
tokens. For JavaScript/TypeScript and C#, a semantic layer adds the scopes
and symbols the deeper rules need, and for C# each function's control flow
and the types of its expressions
([ADR-0008](adr/0008-semantic-layer.md)). Exact duplication is then detected
across all files, with optional opt-in fuzzy near-duplicate detection over
normalized tokens ([ADR-0042](adr/0042-fuzzy-duplication.md)); new code is
computed from git, and everything is combined into measures and a quality
gate. [ARCHITECTURE.md](../ARCHITECTURE.md) describes the pipeline and the
layers.

## Taint analysis

Seven C# rules follow a value from an ASP.NET Core request into a SQL query,
an OS command, a file path, a redirect, an outgoing request, an XPath
expression or an LDAP filter within a file, through the functions it calls,
and six JavaScript and TypeScript rules follow one from an Express, Koa,
Fastify, Next.js or NestJS request into a query, a command, a path, a
redirect, an outgoing request or `eval`, and eight Python rules follow one
from a Flask, Django, FastAPI or aiohttp request, all through the project's
other files too, and eight Java rules follow one from a servlet, Spring or
JAX-RS request into the same kinds of sink, through the methods of the same
file and into and out of the project's other files, and five Rust rules
follow one from an axum or actix-web handler's extractors (`Query`, `Path`,
`Json`, `Form`), a routed function's parameters or a request's accessors
into the same kinds of sink, through the functions of the same file and the
modules the handler calls into, and the rules for C and C++, Go, PHP and
Ruby do the same from those languages' own request sources; each shows its
path ([ADR-0027](adr/0027-taint-analysis.md), phases T1 to T4). Java's can't
tell apart overloads of one name and arity, so it follows none of them. For
injection elsewhere, sonda has narrower rules that flag the risky shape
itself, such as a query built from strings (`sql-built-dynamically` in Java,
JavaScript, Python and C#).

Code an operator runs rather than a request reaches (migrations, seeds, Rake
tasks, scripts) skips the vulnerability rules that read a file's shape, in
every language but C and C++ ([ADR-0033](adr/0033-ruby.md)); taint analysis
still reports there.

## Compared with SonarQube

sonda covers SonarQube's core loop: analyze, measure, judge new code, and
gate the build, with a server that keeps the history, tracks triage and
decorates pull requests on GitHub. Its more than 2,000 rules cover most of
SonarQube's rules for JavaScript, TypeScript, Python, Java and C#, and each
of its Rust rules, about half of those only as far as a file shows the types
they need ([progress](sonar-parity/README.md)).

Taint analysis, above, is part of SonarQube's commercial editions: the free
Community Build doesn't have it, and the rule counts above are against the
Community Build.

sonda does not (yet) have pull request decoration on GitLab and Bitbucket,
single sign-on, reachability ranking, and some of the server's screens
([roadmap](roadmap.md)).
