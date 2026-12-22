//! Infrastructure: stores a validated analysis and tracks its issues across
//! the branch's analyses, in one transaction.

use crate::ingest::Analysis;
use serde::Serialize;
use sqlx::PgPool;
use std::collections::HashMap;

#[derive(Debug, Serialize)]
pub struct Summary {
    pub analysis_id: i64,
    pub issues: IssueCounts,
    /// The server's gate for this analysis, set once it's stored and
    /// refreshed: what `sonda upload` exits on (ADR-0014).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<ServerGate>,
}

/// Why an upload wasn't stored.
#[derive(Debug)]
pub enum IngestError {
    /// The project was deleted and its key isn't allowed again (ADR-0017).
    Refused(String),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for IngestError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl From<IngestError> for crate::api::ApiError {
    fn from(e: IngestError) -> Self {
        match e {
            IngestError::Refused(why) => Self::Forbidden(why),
            IngestError::Db(e) => e.into(),
        }
    }
}

/// A gate as the server evaluated it, reviews included.
#[derive(Debug, Serialize)]
pub struct ServerGate {
    pub passed: bool,
    /// `passed`, `failed` or `partial`.
    pub state: &'static str,
    /// Labels of the failing conditions, e.g. "New vulnerabilities > 0".
    pub failing: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct IssueCounts {
    /// Present in this analysis.
    pub open: u64,
    /// Seen for the first time.
    pub new: u64,
    /// Seen before, marked fixed, and back now.
    pub reopened: u64,
    /// Present in the previous analysis, gone from this one.
    pub fixed: u64,
    /// Gone from this one because the scan didn't run their rule: not
    /// fixed, just no longer counted (ADR-0018).
    #[serde(skip_serializing_if = "is_zero")]
    pub set_aside: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Takes the lock on one branch of a project that every change to its
/// issues or its latest analysis's measures takes: an upload, recomputing
/// new code or counts, thinning or removing analyses. Without it, two of
/// them update the same issues in different orders and deadlock, or the
/// last to write keeps counts from before the other. Released at commit.
pub(crate) async fn lock_branch(
    conn: &mut sqlx::PgConnection,
    project: i64,
    branch: &str,
) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text || E'\\n' || $2, 0))")
        .bind(project)
        .bind(branch)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Records `a` as the branch's latest analysis. Issues are matched to the
/// branch's tracked issues by fingerprint:
/// - an unknown fingerprint is a new issue;
/// - a known one is updated to its latest location and message, and
///   reopened if it was fixed, keeping its human status (accepted stays
///   accepted);
/// - a tracked issue missing from this analysis is marked fixed, unless the
///   scan didn't run its rule: then it's set aside (`rule_not_run`), not
///   counted as fixed, and not counted as reopened when it comes back.
///
/// Analyses are ordered by arrival, not by commit date. A project's first
/// analyzed branch becomes its main branch.
pub async fn ingest(pool: &PgPool, a: Analysis) -> Result<Summary, IngestError> {
    let mut tx = pool.begin().await?;
    // A deleted project's key is refused until an admin allows it again
    // (ADR-0017). Checked under the key's lock, so a deletion in progress
    // finishes first and this sees it.
    crate::deleted_projects::lock_key(&mut tx, &a.meta.project).await?;
    if let Some(why) = crate::deleted_projects::refused(&mut *tx, &a.meta.project).await? {
        return Err(IngestError::Refused(why));
    }
    let project_id: i64 = sqlx::query_scalar(
        "INSERT INTO projects (key, main_branch) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE
             SET main_branch = coalesce(projects.main_branch, EXCLUDED.main_branch)
         RETURNING id",
    )
    .bind(&a.meta.project)
    // A project first seen through a pull request: its base is the main
    // branch, never the pull request itself.
    .bind(
        a.meta
            .pull_request
            .as_ref()
            .map_or(&a.meta.branch, |pr| &pr.base),
    )
    .fetch_one(&mut *tx)
    .await?;
    // One ingestion per branch at a time, so concurrent uploads cannot both
    // see an issue as present (or both mark it fixed).
    lock_branch(&mut tx, project_id, &a.meta.branch).await?;

    let pr = a.meta.pull_request.as_ref();
    let analysis_id: i64 = sqlx::query_scalar(
        "INSERT INTO analyses (project_id, branch, commit_sha, tool_version,
             new_code_reference, measures, gate, scan_gate, gate_passed, warnings, codeowners,
             project_version, commit_message, scan_duration_ms, dependencies_recorded,
             token_id, rule_settings, rule_profile, pull_request, pull_request_base,
             pull_request_head, pull_request_head_sha, pull_request_repository,
             fuzzy_duplications)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, $20, $21, $22, $23)
         RETURNING id",
    )
    .bind(project_id)
    .bind(&a.meta.branch)
    .bind(&a.meta.commit)
    .bind(&a.tool_version)
    .bind(&a.new_code_reference)
    .bind(&a.measures)
    .bind(&a.gate)
    .bind(a.gate_passed)
    .bind(serde_json::json!(a.warnings))
    .bind(&a.codeowners)
    .bind(&a.meta.version)
    .bind(&a.commit_message)
    .bind(a.scan_duration_ms)
    .bind(a.dependencies_recorded)
    .bind(a.token_id)
    .bind(&a.rule_settings)
    .bind(&a.rule_profile)
    .bind(pr.map(|p| p.number as i64))
    .bind(pr.map(|p| &p.base))
    .bind(pr.map(|p| &p.head))
    .bind(pr.and_then(|p| p.head_sha.as_ref()))
    .bind(pr.and_then(|p| p.repository.as_ref()))
    .bind(&a.fuzzy_duplications)
    .fetch_one(&mut *tx)
    .await?;

    let (shas, contents): (Vec<Vec<u8>>, Vec<String>) = a
        .sources
        .into_iter()
        .map(|(sha, content)| (sha.to_vec(), content))
        .unzip();
    sqlx::query(
        "INSERT INTO sources (sha256, content)
         SELECT * FROM UNNEST($1::bytea[], $2::text[])
         ON CONFLICT (sha256) DO NOTHING",
    )
    .bind(shas)
    .bind(contents)
    .execute(&mut *tx)
    .await?;

    let mut paths = Vec::with_capacity(a.files.len());
    let mut languages = Vec::with_capacity(a.files.len());
    let mut file_shas = Vec::with_capacity(a.files.len());
    let mut metrics = Vec::with_capacity(a.files.len());
    // Each issue stores its file's language (migration 0031).
    let mut language_of: HashMap<String, String> = HashMap::with_capacity(a.files.len());
    for f in a.files {
        language_of.insert(f.path.clone(), f.language.clone());
        paths.push(f.path);
        languages.push(f.language);
        file_shas.push(f.sha256.to_vec());
        metrics.push(f.metrics);
    }
    sqlx::query(
        "INSERT INTO analysis_files (analysis_id, path, language, sha256, metrics)
         SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::bytea[], $5::jsonb[])",
    )
    .bind(analysis_id)
    .bind(paths)
    .bind(languages)
    .bind(file_shas)
    .bind(metrics)
    .execute(&mut *tx)
    .await?;

    let n = a.dependencies.len();
    let mut ecosystems = Vec::with_capacity(n);
    let mut names = Vec::with_capacity(n);
    let mut versions = Vec::with_capacity(n);
    let mut purls = Vec::with_capacity(n);
    let mut direct = Vec::with_capacity(n);
    let mut lockfiles = Vec::with_capacity(n);
    let mut licenses = Vec::with_capacity(n);
    for d in a.dependencies {
        ecosystems.push(d.ecosystem);
        names.push(d.name);
        versions.push(d.version);
        purls.push(d.purl);
        direct.push(d.direct);
        lockfiles.push(d.lockfile);
        licenses.push(d.license);
    }
    sqlx::query(
        "INSERT INTO analysis_dependencies
             (analysis_id, ecosystem, name, version, purl, direct, lockfile, license)
         SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[],
                                  $6::bool[], $7::text[], $8::text[])",
    )
    .bind(analysis_id)
    .bind(ecosystems)
    .bind(names)
    .bind(versions)
    .bind(purls)
    .bind(direct)
    .bind(lockfiles)
    .bind(licenses)
    .execute(&mut *tx)
    .await?;

    let n = a.issues.len();
    let mut cols = IssueColumns::with_capacity(n);
    for i in a.issues {
        let language = language_of.get(&i.path).cloned();
        cols.push(i, language);
    }
    let reopened: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issues
         WHERE project_id = $1 AND branch = $2 AND fingerprint = ANY($3)
           AND fixed_analysis_id IS NOT NULL AND NOT rule_not_run",
    )
    .bind(project_id)
    .bind(&a.meta.branch)
    .bind(&cols.fingerprint)
    .fetch_one(&mut *tx)
    .await?;
    let inserted: Vec<bool> = sqlx::query_scalar(
        "INSERT INTO issues (project_id, branch, fingerprint, rule, severity, category,
             message, path, line, col, end_line, end_col, effort_minutes, is_new, flow,
             language, first_analysis_id, last_analysis_id)
         SELECT $1, $2, u.*, $3, $3
         FROM UNNEST($4::bytea[], $5::text[], $6::text[], $7::text[], $8::text[],
                     $9::text[], $10::int4[], $11::int4[], $12::int4[], $13::int4[],
                     $14::int4[], $15::bool[], $16::jsonb[], $17::text[]) AS u
         ON CONFLICT (project_id, branch, fingerprint) DO UPDATE SET
             rule = EXCLUDED.rule, severity = EXCLUDED.severity,
             category = EXCLUDED.category, message = EXCLUDED.message,
             path = EXCLUDED.path, line = EXCLUDED.line, col = EXCLUDED.col,
             end_line = EXCLUDED.end_line, end_col = EXCLUDED.end_col,
             effort_minutes = EXCLUDED.effort_minutes, is_new = EXCLUDED.is_new,
             flow = EXCLUDED.flow, language = EXCLUDED.language,
             last_analysis_id = EXCLUDED.last_analysis_id,
             fixed_analysis_id = NULL, rule_not_run = false
         RETURNING (xmax = 0)",
    )
    .bind(project_id)
    .bind(&a.meta.branch)
    .bind(analysis_id)
    .bind(cols.fingerprint)
    .bind(cols.rule)
    .bind(cols.severity)
    .bind(cols.category)
    .bind(cols.message)
    .bind(cols.path)
    .bind(cols.line)
    .bind(cols.col)
    .bind(cols.end_line)
    .bind(cols.end_col)
    .bind(cols.effort_minutes)
    .bind(cols.is_new)
    .bind(cols.flow)
    .bind(cols.language)
    .fetch_all(&mut *tx)
    .await?;
    // Missing now: fixed, or set aside when the scan didn't run the rule or a
    // `[[rules.ignore]]` leaves it out of the path. Without the list (an older
    // CLI), every one is fixed, as before.
    let ignores = ignores_of(a.rule_settings.as_ref());
    let (set_aside, fixed) = if ignores.is_empty() {
        settle_by_rule(
            &mut tx,
            project_id,
            &a.meta.branch,
            analysis_id,
            &a.active_rules,
        )
        .await?
    } else {
        settle_with_ignores(
            &mut tx,
            (project_id, &a.meta.branch, analysis_id),
            &a.active_rules,
            &ignores,
        )
        .await?
    };
    tx.commit().await?;

    Ok(Summary {
        gate: None,
        analysis_id,
        issues: IssueCounts {
            open: n as u64,
            // `xmax = 0` is true for a freshly inserted row.
            new: inserted.iter().filter(|&&i| i).count() as u64,
            reopened: reopened as u64,
            fixed,
            set_aside,
        },
    })
}

/// The `[[rules.ignore]]` of the analysis' settings (ADR-0034), as validated
/// on ingest.
fn ignores_of(settings: Option<&serde_json::Value>) -> sonda_core::config::PathIgnores {
    let list: Vec<sonda_core::config::IgnoreRule> = settings
        .and_then(|s| s.get("ignore"))
        .and_then(|i| serde_json::from_value(i.clone()).ok())
        .unwrap_or_default();
    sonda_core::config::PathIgnores::new(&list).unwrap_or_else(|_| {
        sonda_core::config::PathIgnores::new(&[]).expect("no entries are valid")
    })
}

/// The tracked issues missing from this analysis, as fixed, or set aside when
/// the scan didn't run their rule; and the ones set aside earlier whose rule
/// runs again, as fixed now. Returns (set aside, fixed).
async fn settle_by_rule(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project_id: i64,
    branch: &str,
    analysis_id: i64,
    active_rules: &Option<Vec<String>>,
) -> Result<(u64, u64), sqlx::Error> {
    let gone: Vec<bool> = sqlx::query_scalar(
        "UPDATE issues SET fixed_analysis_id = $3,
             rule_not_run = $4::text[] IS NOT NULL AND NOT (rule = ANY($4))
         WHERE project_id = $1 AND branch = $2
           AND fixed_analysis_id IS NULL AND last_analysis_id <> $3
         RETURNING rule_not_run",
    )
    .bind(project_id)
    .bind(branch)
    .bind(analysis_id)
    .bind(active_rules)
    .fetch_all(&mut **tx)
    .await?;
    // Set aside earlier, its rule runs again and it's still missing: fixed
    // now, by this analysis.
    let fixed_since = match active_rules {
        Some(active) => sqlx::query(
            "UPDATE issues SET fixed_analysis_id = $3, rule_not_run = false
             WHERE project_id = $1 AND branch = $2 AND rule_not_run
               AND rule = ANY($4) AND last_analysis_id <> $3",
        )
        .bind(project_id)
        .bind(branch)
        .bind(analysis_id)
        .bind(active)
        .execute(&mut **tx)
        .await?
        .rows_affected(),
        None => 0,
    };
    let set_aside = gone.iter().filter(|&&n| n).count() as u64;
    Ok((set_aside, gone.len() as u64 - set_aside + fixed_since))
}

/// The same, where `[[rules.ignore]]` also sets a finding aside: the path
/// matches in Rust, since the patterns are gitignore's, not SQL's.
async fn settle_with_ignores(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    (project_id, branch, analysis_id): (i64, &str, i64),
    active_rules: &Option<Vec<String>>,
    ignores: &sonda_core::config::PathIgnores,
) -> Result<(u64, u64), sqlx::Error> {
    let not_run = |rule: &str| {
        active_rules
            .as_ref()
            .is_some_and(|active| !active.iter().any(|r| r == rule))
    };
    // Missing now, still open.
    let missing: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, rule, path FROM issues
         WHERE project_id = $1 AND branch = $2
           AND fixed_analysis_id IS NULL AND last_analysis_id <> $3",
    )
    .bind(project_id)
    .bind(branch)
    .bind(analysis_id)
    .fetch_all(&mut **tx)
    .await?;
    let (aside, fixed): (Vec<_>, Vec<_>) = missing
        .into_iter()
        .partition(|(_, rule, path)| not_run(rule) || ignores.applies(path, rule));
    for (ids, rule_not_run) in [(&aside, true), (&fixed, false)] {
        let ids: Vec<i64> = ids.iter().map(|(id, _, _)| *id).collect();
        sqlx::query(
            "UPDATE issues SET fixed_analysis_id = $1, rule_not_run = $2 WHERE id = ANY($3)",
        )
        .bind(analysis_id)
        .bind(rule_not_run)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    }
    // Set aside earlier, its rule runs and no entry leaves it out now: fixed.
    let mut fixed_since = 0;
    if active_rules.is_some() {
        let earlier: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT id, rule, path FROM issues
             WHERE project_id = $1 AND branch = $2 AND rule_not_run
               AND last_analysis_id <> $3",
        )
        .bind(project_id)
        .bind(branch)
        .bind(analysis_id)
        .fetch_all(&mut **tx)
        .await?;
        let ids: Vec<i64> = earlier
            .into_iter()
            .filter(|(_, rule, path)| !not_run(rule) && !ignores.applies(path, rule))
            .map(|(id, _, _)| id)
            .collect();
        fixed_since = sqlx::query(
            "UPDATE issues SET fixed_analysis_id = $1, rule_not_run = false WHERE id = ANY($2)",
        )
        .bind(analysis_id)
        .bind(&ids)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    }
    Ok((aside.len() as u64, fixed.len() as u64 + fixed_since))
}

/// Issues as one array per column, for `UNNEST`.
struct IssueColumns {
    fingerprint: Vec<Vec<u8>>,
    rule: Vec<&'static str>,
    severity: Vec<&'static str>,
    category: Vec<&'static str>,
    message: Vec<String>,
    path: Vec<String>,
    line: Vec<i32>,
    col: Vec<i32>,
    end_line: Vec<i32>,
    end_col: Vec<i32>,
    effort_minutes: Vec<i32>,
    is_new: Vec<bool>,
    flow: Vec<Option<serde_json::Value>>,
    /// The file's language; None for a file the analysis doesn't list.
    language: Vec<Option<String>>,
}

impl IssueColumns {
    fn with_capacity(n: usize) -> Self {
        Self {
            fingerprint: Vec::with_capacity(n),
            rule: Vec::with_capacity(n),
            severity: Vec::with_capacity(n),
            category: Vec::with_capacity(n),
            message: Vec::with_capacity(n),
            path: Vec::with_capacity(n),
            line: Vec::with_capacity(n),
            col: Vec::with_capacity(n),
            end_line: Vec::with_capacity(n),
            end_col: Vec::with_capacity(n),
            effort_minutes: Vec::with_capacity(n),
            is_new: Vec::with_capacity(n),
            flow: Vec::with_capacity(n),
            language: Vec::with_capacity(n),
        }
    }

    fn push(&mut self, i: crate::ingest::StoredIssue, language: Option<String>) {
        self.fingerprint.push(i.fingerprint.to_vec());
        self.rule.push(i.rule);
        self.severity.push(i.severity);
        self.category.push(i.category);
        self.message.push(i.message);
        self.path.push(i.path);
        self.line.push(i.line);
        self.col.push(i.col);
        self.end_line.push(i.end_line);
        self.end_col.push(i.end_col);
        self.effort_minutes.push(i.effort_minutes);
        self.is_new.push(i.is_new);
        self.flow.push(i.flow);
        self.language.push(language);
    }
}
