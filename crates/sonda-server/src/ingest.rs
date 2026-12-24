//! `POST /api/analyses`: decodes and validates what `sonda upload` sends
//! (ADR-0005). Everything in the request is untrusted. Category comes from
//! sonda's own rule catalog, and each source's hash is recomputed, never
//! taken from the client.

use crate::api::ApiError;
use crate::http::State;
use crate::observability::UploadResult;
use crate::store;
use axum::Json;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sonda_core::model::Severity;
use sonda_core::report::REPORT_VERSION;
use sonda_core::upload::{
    Meta, PullRequest, check_relative_path, parse_sha256, pull_request_branch, validate_meta,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;

/// The largest request body accepted, as sent (usually gzipped).
pub const MAX_BODY_BYTES: usize = 128 << 20;
/// The largest JSON accepted after decompression: the client's own caps
/// (512 MiB of sources, a 256 MiB report) plus room for the envelope.
pub const MAX_JSON_BYTES: u64 = 800 << 20;

const MAX_FILES: usize = 200_000;
const MAX_ISSUES: usize = 2_000_000;
const MAX_TEXT: usize = 4_000;
const MAX_DEPENDENCIES: usize = 200_000;
/// Far more than there are rules.
const MAX_RULE_SETTINGS: usize = 10_000;
/// Matches the shape check on `analyses.fuzzy_duplications` (ADR-0043).
const MAX_FUZZY_DUPLICATIONS: usize = 10_000;

// The envelope is sonda's own and fixed: unknown fields are mistakes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    project: String,
    branch: String,
    commit: String,
    /// The project's version; older clients don't send it.
    #[serde(default)]
    version: Option<String>,
    /// The pull request it belongs to (ADR-0021); older clients don't send
    /// it.
    #[serde(default)]
    pull_request: Option<PullRequest>,
    /// The commit's subject line; older clients, and scans outside git,
    /// don't send it.
    #[serde(default)]
    commit_message: Option<String>,
    /// How long the scan took, from `sonda scan --upload`.
    #[serde(default)]
    scan_duration_ms: Option<u64>,
    report: Report,
    sources: Vec<Source>,
    /// The repository's CODEOWNERS file; older clients don't send it.
    #[serde(default)]
    codeowners: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    path: String,
    content: String,
}

// The report is read tolerantly: a newer CLI may add fields without
// changing report_version (see `REPORT_VERSION`).
#[derive(Deserialize)]
struct Report {
    tool: String,
    version: String,
    report_version: u64,
    new_code_reference: Option<String>,
    measures: Value,
    gate: Value,
    files: Vec<File>,
    issues: Vec<Issue>,
    warnings: Vec<String>,
    /// Older CLIs don't send it (ADR-0009): absent, not empty.
    #[serde(default)]
    dependencies: Option<Vec<DependencyIn>>,
    /// The `[rules]` settings of sonda.toml (ADR-0016); older CLIs don't
    /// send them: absent, not empty.
    #[serde(default)]
    rule_settings: Option<RuleSettingsIn>,
    /// The server's rule profile the scan applied (ADR-0018); absent when
    /// it applied none.
    #[serde(default)]
    rule_profile: Option<RuleProfileIn>,
    /// The ids of the rules the scan ran; older CLIs don't send them, and
    /// then every missing issue is fixed, as before.
    #[serde(default)]
    active_rules: Option<Vec<String>>,
    /// Opt-in fuzzy near-duplicate warnings (ADR-0042, ADR-0043); absent
    /// when disabled, or from an older CLI. Kept as raw JSON so malformed
    /// entries are a 422, not a decode failure.
    #[serde(default)]
    fuzzy_duplications: Option<Value>,
}

#[derive(Deserialize)]
struct FuzzyDuplicationIn {
    level: String,
    original: FuzzyLocationIn,
    copy: FuzzyLocationIn,
    similarity_bps: i64,
    similarity_percent: f64,
}

#[derive(Deserialize)]
struct FuzzyLocationIn {
    path: String,
    start_line: i64,
    end_line: i64,
}

#[derive(Deserialize)]
struct RuleProfileIn {
    name: String,
    revision: String,
}

#[derive(Deserialize)]
struct RuleSettingsIn {
    disabled: Vec<String>,
    enabled: Vec<String>,
    severity: BTreeMap<String, Severity>,
    /// `[[rules.ignore]]` (ADR-0034); absent from older CLIs and when there
    /// are none.
    #[serde(default)]
    ignore: Vec<sonda_core::config::IgnoreRule>,
}

#[derive(Deserialize)]
struct DependencyIn {
    ecosystem: String,
    name: String,
    version: String,
    purl: String,
    direct: Option<bool>,
    source: String,
    license: Option<String>,
}

#[derive(Deserialize)]
struct File {
    path: String,
    language: String,
    sha256: String,
    /// Every other field (lines, ncloc, complexity, ...), stored as is.
    #[serde(flatten)]
    metrics: serde_json::Map<String, Value>,
}

#[derive(Deserialize)]
struct Issue {
    rule: String,
    severity: Severity,
    message: String,
    path: String,
    line: u32,
    column: u32,
    end_line: u32,
    end_column: u32,
    effort_minutes: u32,
    is_new: bool,
    fingerprint: String,
    /// A taint finding's path (ADR-0027); absent from older CLIs and from
    /// other issues.
    #[serde(default)]
    flow: Vec<FlowStep>,
}

/// One step of a taint finding's path, as the CLI reports it.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
pub struct FlowStep {
    /// The file the step is in, when it isn't the issue's (ADR-0027, T4):
    /// one of the report's files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

/// The most steps a path keeps; the CLI keeps ten.
const MAX_FLOW_STEPS: usize = 20;
/// A step's message is a short phrase naming a variable or a sink.
const MAX_FLOW_MESSAGE: usize = 300;

/// An upload that passed every check, ready to store.
pub struct Analysis {
    pub meta: Meta,
    pub commit_message: Option<String>,
    pub scan_duration_ms: Option<i64>,
    /// The user's token that uploaded it; `None` for `SONDA_TOKEN`.
    pub token_id: Option<i64>,
    pub tool_version: String,
    pub new_code_reference: Option<String>,
    pub measures: Value,
    pub gate: Value,
    pub gate_passed: bool,
    pub warnings: Vec<String>,
    pub files: Vec<StoredFile>,
    /// Distinct contents, keyed by SHA-256.
    pub sources: Vec<([u8; 32], String)>,
    pub issues: Vec<StoredIssue>,
    pub codeowners: Option<String>,
    pub dependencies: Vec<StoredDependency>,
    /// Whether the report carried dependency data, even none.
    pub dependencies_recorded: bool,
    /// sonda.toml's `[rules]`, normalized; `None` from an older CLI.
    pub rule_settings: Option<Value>,
    /// `{"name", "revision"}` of the profile the scan applied.
    pub rule_profile: Option<Value>,
    /// The rules the scan ran; `None` from an older CLI.
    pub active_rules: Option<Vec<String>>,
    /// Normalized fuzzy near-duplicate warnings; `None` when the report
    /// omitted the field, distinct from a present empty array (ADR-0043).
    pub fuzzy_duplications: Option<Value>,
}

pub struct StoredDependency {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub direct: Option<bool>,
    pub lockfile: String,
    pub license: Option<String>,
}

pub struct StoredFile {
    pub path: String,
    pub language: String,
    pub sha256: [u8; 32],
    pub metrics: Value,
}

pub struct StoredIssue {
    pub fingerprint: [u8; 16],
    pub rule: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub message: String,
    pub path: String,
    pub line: i32,
    pub col: i32,
    pub end_line: i32,
    pub end_col: i32,
    pub effort_minutes: i32,
    pub is_new: bool,
    /// None for an issue without a path.
    pub flow: Option<serde_json::Value>,
}

pub async fn create(
    axum::extract::State(state): axum::extract::State<State>,
    axum::extract::Extension(caller): axum::extract::Extension<crate::api::Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<store::Summary>), ApiError> {
    // Counted however it ends, including a timeout or a client that goes
    // away, which drop this future and with it `upload` (ADR-0019).
    let upload = state.metrics.start_upload();
    let result = store_upload(&state, caller, headers, body).await;
    upload.finish(match &result {
        Ok(_) => UploadResult::Stored,
        Err(ApiError::Internal(_)) => UploadResult::Failed,
        Err(_) => UploadResult::Rejected,
    });
    result
}

async fn store_upload(
    state: &State,
    caller: crate::api::Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<store::Summary>), ApiError> {
    let gzip = match headers.get(header::CONTENT_ENCODING).map(|v| v.as_bytes()) {
        None | Some(b"identity") => false,
        Some(b"gzip") => true,
        Some(_) => {
            return Err(ApiError::UnsupportedMediaType(
                "Content-Encoding must be gzip or identity".into(),
            ));
        }
    };
    // Decompressing, parsing and hashing up to hundreds of MiB is CPU work:
    // keep it off the async workers.
    let mut analysis =
        tokio::task::spawn_blocking(move || decode(&body, gzip, MAX_JSON_BYTES).and_then(validate))
            .await
            .map_err(|e| ApiError::Internal(e.into()))??;
    // A project analysis token uploads its one project (ADR-0012).
    if let crate::api::Caller::UserToken(_, token) = &caller {
        if let Some(project) = &token.project
            && project != &analysis.meta.project
        {
            return Err(ApiError::Forbidden(format!(
                "this token uploads project {project:?} only, not {:?}",
                analysis.meta.project
            )));
        }
        analysis.token_id = Some(token.id);
    }
    let summary = store::ingest(&state.pool, analysis).await?;
    // On the main branch, new code is the project's period (ADR-0011).
    let main: Option<i64> = sqlx::query_scalar(
        "SELECT p.id FROM analyses a JOIN projects p ON p.id = a.project_id
         WHERE a.id = $1 AND a.branch = p.main_branch",
    )
    .bind(summary.analysis_id)
    .fetch_optional(&state.pool)
    .await?;
    match main {
        Some(project) => crate::new_code::refresh(&state.pool, project).await?,
        // Other branches keep the scan's new code; decided issues still
        // leave the counts (ADR-0014).
        None => {
            let (project, branch): (i64, String) =
                sqlx::query_as("SELECT project_id, branch FROM analyses WHERE id = $1")
                    .bind(summary.analysis_id)
                    .fetch_one(&state.pool)
                    .await?;
            crate::new_code::recount(&state.pool, project, &branch).await?;
        }
    }
    crate::dependencies::refresh_gates(
        &state.pool,
        crate::dependencies::GateScope::Analysis(summary.analysis_id),
    )
    .await?;
    // A pull request's, after its gate is judged (ADR-0021).
    if state.github.app().is_some() {
        crate::decorations::enqueue(&state.pool, summary.analysis_id).await?;
    }
    tracing::info!(
        analysis = summary.analysis_id,
        new = summary.issues.new,
        fixed = summary.issues.fixed,
        "stored analysis"
    );
    let mut summary = summary;
    let (gate, passed): (Value, bool) =
        sqlx::query_as("SELECT gate, gate_passed FROM analyses WHERE id = $1")
            .bind(summary.analysis_id)
            .fetch_one(&state.pool)
            .await?;
    summary.gate = Some(store::ServerGate {
        passed,
        state: crate::health::gate_state(passed, &gate),
        failing: crate::health::conditions(&gate)
            .into_iter()
            .filter(|c| c.status == "error")
            .map(|c| c.label)
            .collect(),
    });
    Ok((StatusCode::CREATED, Json(summary)))
}

/// A language id as a report names one (`javascript`, `cpp`, `csharp`):
/// checked by shape, since a newer CLI may know more of them.
pub(crate) fn is_language_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Whether this build reads `name`'s language.
fn is_known_language(name: &str) -> bool {
    sonda_core::lang::ALL.iter().any(|l| l.name() == name)
}

/// A file's coverage, which the new code period reads (ADR-0011):
/// `{"covered": [..], "uncovered": [..]}`, each strictly ascending lines.
fn check_coverage(c: &Value) -> Result<(), String> {
    let bad = || "coverage must be {\"covered\": [lines], \"uncovered\": [lines]}".to_string();
    let c = c.as_object().filter(|c| c.len() == 2).ok_or_else(bad)?;
    for key in ["covered", "uncovered"] {
        let lines = c.get(key).and_then(Value::as_array).ok_or_else(bad)?;
        let mut last = 0;
        for line in lines {
            match line.as_u64() {
                Some(n) if n > last && n <= u64::from(u32::MAX) => last = n,
                _ => return Err(format!("coverage {key} must be ascending line numbers")),
            }
        }
    }
    Ok(())
}

/// A positive line number, as the coverage fields carry them.
fn line_number(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| (1..=u64::from(u32::MAX)).contains(n))
}

/// `[{"line", "taken", "total"}]`, by ascending line, with
/// `0 <= taken <= total` and at least one branch per line.
fn check_branch_coverage(b: &Value) -> Result<(), String> {
    let bad = || "branch_coverage must be [{line, taken, total}] by ascending line".to_string();
    let mut last = 0;
    for entry in b.as_array().ok_or_else(bad)? {
        let e = entry.as_object().filter(|e| e.len() == 3).ok_or_else(bad)?;
        let line = e.get("line").and_then(line_number).ok_or_else(bad)?;
        let taken = e.get("taken").and_then(Value::as_u64).ok_or_else(bad)?;
        let total = e.get("total").and_then(Value::as_u64).ok_or_else(bad)?;
        if line <= last || total == 0 || taken > total || total > u64::from(u32::MAX) {
            return Err(bad());
        }
        last = line;
    }
    Ok(())
}

/// `[{"name", "line", "calls"}]`: names of 1-1000 characters without
/// control characters, positive lines.
fn check_function_coverage(c: &Value) -> Result<(), String> {
    let bad = || "function_coverage must be [{name, line, calls}]".to_string();
    for entry in c.as_array().ok_or_else(bad)? {
        let e = entry.as_object().filter(|e| e.len() == 3).ok_or_else(bad)?;
        let name = e.get("name").and_then(Value::as_str).ok_or_else(bad)?;
        if name.is_empty() || name.chars().count() > 1000 || name.chars().any(char::is_control) {
            return Err(bad());
        }
        e.get("line").and_then(line_number).ok_or_else(bad)?;
        e.get("calls").and_then(Value::as_u64).ok_or_else(bad)?;
    }
    Ok(())
}

fn decode(body: &[u8], gzip: bool, max_json: u64) -> Result<Upload, ApiError> {
    let json = if gzip {
        let mut out = Vec::new();
        GzDecoder::new(body)
            .take(max_json + 1)
            .read_to_end(&mut out)
            .map_err(|_| ApiError::BadRequest("the body is not valid gzip".into()))?;
        // A small body that inflates enormously (a "zip bomb") stops here.
        if out.len() as u64 > max_json {
            return Err(ApiError::PayloadTooLarge(format!(
                "the upload exceeds {} MiB uncompressed",
                max_json >> 20
            )));
        }
        out
    } else {
        body.to_vec()
    };
    serde_json::from_slice(&json)
        .map_err(|e| ApiError::BadRequest(format!("the body is not a sonda upload: {e}")))
}

fn invalid(m: String) -> ApiError {
    ApiError::Unprocessable(m)
}

fn validate(upload: Upload) -> Result<Analysis, ApiError> {
    let Upload {
        project,
        branch,
        commit,
        version,
        pull_request,
        commit_message,
        scan_duration_ms,
        report: r,
        sources,
        codeowners,
    } = upload;
    if codeowners
        .as_ref()
        .is_some_and(|c| c.len() as u64 > sonda_core::codeowners::MAX_BYTES)
    {
        return Err(invalid("the CODEOWNERS file is too large".into()));
    }
    let meta = branch_meta(Meta {
        project,
        branch,
        commit: commit.to_ascii_lowercase(),
        version,
        pull_request: pull_request.map(|mut pr| {
            pr.head_sha = pr.head_sha.map(|s| s.to_ascii_lowercase());
            pr
        }),
    })?;
    check_commit_message(commit_message.as_deref())?;
    let scan_duration_ms = scan_duration(scan_duration_ms)?;
    let gate_passed = check_report_header(&r)?;
    let (files, by_path, lines, unknown_languages) = validate_files(&r.files)?;
    let sources = validate_sources(sources, &by_path)?;
    let issues = validate_issues(r.issues, &by_path)?;
    let fuzzy_duplications =
        validate_fuzzy_duplications(r.fuzzy_duplications, &by_path, &lines).map_err(invalid)?;
    let warnings = with_language_warnings(r.warnings, &unknown_languages)?;
    let rule_settings = r
        .rule_settings
        .map(validate_rule_settings)
        .transpose()
        .map_err(invalid)?;
    let rule_profile = validate_rule_profile(r.rule_profile)?;
    check_active_rules(r.active_rules.as_deref())?;
    let dependencies_recorded = r.dependencies.is_some();
    let dependencies =
        validate_dependencies(r.dependencies.unwrap_or_default()).map_err(invalid)?;
    Ok(Analysis {
        meta,
        commit_message,
        scan_duration_ms,
        token_id: None,
        tool_version: r.version,
        new_code_reference: r.new_code_reference,
        measures: r.measures,
        gate: r.gate,
        gate_passed,
        warnings,
        files,
        sources,
        issues,
        codeowners,
        dependencies,
        dependencies_recorded,
        rule_settings,
        rule_profile,
        active_rules: r.active_rules,
        fuzzy_duplications,
    })
}

/// The upload's project, branch and commit, checked. A pull request's
/// analyses and issues are tracked as a branch of their own, apart from
/// real branches (ADR-0021).
fn branch_meta(mut meta: Meta) -> Result<Meta, ApiError> {
    validate_meta(&meta).map_err(|e| invalid(e.to_string()))?;
    if let Some(pr) = &meta.pull_request {
        meta.branch = pull_request_branch(pr.number);
    }
    Ok(meta)
}

fn check_commit_message(message: Option<&str>) -> Result<(), ApiError> {
    if message.is_some_and(|m| {
        m.trim().is_empty() || m.chars().count() > 300 || m.chars().any(char::is_control)
    }) {
        return Err(invalid(
            "invalid commit message: use 1-300 characters, no control characters".into(),
        ));
    }
    Ok(())
}

/// A week bounds what a scan could take.
fn scan_duration(ms: Option<u64>) -> Result<Option<i64>, ApiError> {
    match ms {
        Some(ms) if ms > 7 * 24 * 3_600_000 => {
            Err(invalid("invalid scan duration: more than a week".into()))
        }
        ms => Ok(ms.map(|ms| ms as i64)),
    }
}

/// Who wrote the report and in which format, its bounds, and whether its
/// gate passed.
fn check_report_header(r: &Report) -> Result<bool, ApiError> {
    if r.tool != "sonda" {
        return Err(invalid("the report was not written by sonda".into()));
    }
    if r.report_version != u64::from(REPORT_VERSION) {
        return Err(invalid(format!(
            "report_version {} is not supported; this server reads version {REPORT_VERSION}",
            r.report_version
        )));
    }
    if r.version.len() > 64 || r.new_code_reference.as_ref().is_some_and(|s| s.len() > 255) {
        return Err(invalid(
            "the report's version or new-code reference is too long".into(),
        ));
    }
    if !r.measures.is_object() {
        return Err(invalid("the report's measures are not an object".into()));
    }
    let gate_passed = r.gate["passed"]
        .as_bool()
        .ok_or_else(|| invalid("the report's gate has no passed flag".into()))?;
    if r.files.len() > MAX_FILES || r.issues.len() > MAX_ISSUES {
        return Err(invalid("the report lists too many files or issues".into()));
    }
    Ok(gate_passed)
}

/// Files to store, each path's SHA-256, and how many files are in each
/// language this server doesn't read.
type CheckedFiles<'a> = (
    Vec<StoredFile>,
    HashMap<&'a str, [u8; 32]>,
    HashMap<&'a str, u64>,
    BTreeMap<&'a str, usize>,
);

fn validate_files(report_files: &[File]) -> Result<CheckedFiles<'_>, ApiError> {
    let mut files = Vec::with_capacity(report_files.len());
    let mut by_path: HashMap<&str, [u8; 32]> = HashMap::with_capacity(report_files.len());
    let mut lines: HashMap<&str, u64> = HashMap::with_capacity(report_files.len());
    let mut unknown_languages: BTreeMap<&str, usize> = BTreeMap::new();
    for f in report_files {
        check_relative_path(&f.path).map_err(|e| invalid(e.to_string()))?;
        // A newer CLI may read a language this server doesn't: stored, with
        // a warning, rather than refusing the whole analysis.
        if !is_language_name(&f.language) {
            return Err(invalid(format!(
                "{}: invalid language {:?}",
                f.path, f.language
            )));
        }
        if !is_known_language(&f.language) {
            *unknown_languages.entry(f.language.as_str()).or_insert(0) += 1;
        }
        let sha256 = parse_sha256(&f.sha256)
            .ok_or_else(|| invalid(format!("{}: invalid sha256", f.path)))?
            .0;
        if by_path.insert(&f.path, sha256).is_some() {
            return Err(invalid(format!("{} is listed twice", f.path)));
        }
        if let Some(value) = f.metrics.get("lines") {
            let file_lines = value
                .as_u64()
                .ok_or_else(|| invalid(format!("{}: invalid line count", f.path)))?;
            lines.insert(&f.path, file_lines);
        }
        check_file_coverage(f).map_err(|e| invalid(format!("{}: {e}", f.path)))?;
        files.push(StoredFile {
            path: f.path.clone(),
            language: f.language.clone(),
            sha256,
            metrics: Value::Object(f.metrics.clone()),
        });
    }
    Ok((files, by_path, lines, unknown_languages))
}

/// Validates fuzzy near-duplicate warnings and stores them normalized:
/// `similarity_bps` is canonical and `similarity_percent` is derived from it,
/// never trusted from the upload (ADR-0042, ADR-0043).
fn validate_fuzzy_duplications(
    raw: Option<Value>,
    by_path: &HashMap<&str, [u8; 32]>,
    lines: &HashMap<&str, u64>,
) -> Result<Option<Value>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let entries = raw
        .as_array()
        .ok_or_else(|| "the report's fuzzy duplications must be an array".to_string())?;
    if entries.len() > MAX_FUZZY_DUPLICATIONS {
        return Err(format!(
            "the report lists too many fuzzy duplications (at most {MAX_FUZZY_DUPLICATIONS})"
        ));
    }
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let d: FuzzyDuplicationIn = serde_json::from_value(entry.clone())
            .map_err(|_| "the report has a malformed fuzzy duplication".to_string())?;
        if d.level != "warning" {
            return Err("a fuzzy duplication's level must be \"warning\"".into());
        }
        let bps = u32::try_from(d.similarity_bps)
            .ok()
            .filter(|bps| *bps <= 10_000)
            .ok_or_else(|| "a fuzzy duplication's similarity_bps must be 0-10000".to_string())?;
        let expected = sonda_core::similarity_percent(bps);
        if !d.similarity_percent.is_finite() || (d.similarity_percent - expected).abs() > 1e-9 {
            return Err(
                "a fuzzy duplication's similarity_percent must agree with similarity_bps".into(),
            );
        }
        let location = |loc: &FuzzyLocationIn| -> Result<Value, String> {
            check_relative_path(&loc.path).map_err(|e| e.to_string())?;
            if !by_path.contains_key(loc.path.as_str()) {
                return Err(format!(
                    "fuzzy duplication in {}, which is not in the report",
                    loc.path
                ));
            }
            let Some(&file_lines) = lines.get(loc.path.as_str()) else {
                return Err(format!(
                    "fuzzy duplication in {}, which has no reported line count",
                    loc.path
                ));
            };
            if loc.start_line < 1
                || loc.end_line < loc.start_line
                || i32::try_from(loc.end_line).is_err()
                || u64::try_from(loc.end_line).map_or(true, |end| end > file_lines)
            {
                return Err(format!(
                    "fuzzy duplication lines in {} are outside the file",
                    loc.path
                ));
            }
            Ok(serde_json::json!({
                "path": loc.path,
                "start_line": loc.start_line,
                "end_line": loc.end_line,
            }))
        };
        normalized.push(serde_json::json!({
            "level": "warning",
            "original": location(&d.original)?,
            "copy": location(&d.copy)?,
            "similarity_bps": bps,
            "similarity_percent": expected,
        }));
    }
    Ok(Some(Value::Array(normalized)))
}

/// A file's line, branch and function coverage, where the report has them.
fn check_file_coverage(f: &File) -> Result<(), String> {
    if let Some(c) = f.metrics.get("coverage") {
        check_coverage(c)?;
    }
    if let Some(b) = f.metrics.get("branch_coverage") {
        check_branch_coverage(b)?;
    }
    if let Some(c) = f.metrics.get("function_coverage") {
        check_function_coverage(c)?;
    }
    Ok(())
}

/// Exactly one source per file, matching the hash the scan recorded; each
/// distinct content once, by its SHA-256.
fn validate_sources(
    upload_sources: Vec<Source>,
    by_path: &HashMap<&str, [u8; 32]>,
) -> Result<Vec<([u8; 32], String)>, ApiError> {
    if upload_sources.len() != by_path.len() {
        return Err(invalid(format!(
            "{} files but {} sources",
            by_path.len(),
            upload_sources.len()
        )));
    }
    let mut seen_sources = HashSet::with_capacity(upload_sources.len());
    let mut sources: HashMap<[u8; 32], String> = HashMap::new();
    for s in upload_sources {
        let expected = by_path
            .get(s.path.as_str())
            .ok_or_else(|| invalid(format!("source {} is not in the report", s.path)))?;
        let actual: [u8; 32] = Sha256::digest(s.content.as_bytes()).into();
        if actual != *expected {
            return Err(invalid(format!(
                "source {} does not match its sha256",
                s.path
            )));
        }
        if !seen_sources.insert(s.path) {
            return Err(invalid("a source is sent twice".into()));
        }
        sources.entry(actual).or_insert_with(|| storable(s.content));
    }
    Ok(sources.into_iter().collect())
}

/// `content` as the `sources` table can hold it: PostgreSQL's `text` has no
/// room for a NUL byte, which a source file can legitimately contain (a
/// `"\0"` written literally in a string). It becomes U+FFFD, the replacement
/// character, so the file is stored and shown rather than the whole upload
/// failing. The file's `sha256` stays that of its real content.
fn storable(content: String) -> String {
    if content.contains('\0') {
        content.replace('\0', "\u{FFFD}")
    } else {
        content
    }
}

/// Each issue in a file of the report, from a rule this server knows, with
/// a fingerprint of its own.
fn validate_issues(
    report_issues: Vec<Issue>,
    by_path: &HashMap<&str, [u8; 32]>,
) -> Result<Vec<StoredIssue>, ApiError> {
    let mut issues = Vec::with_capacity(report_issues.len());
    let mut fingerprints = HashSet::with_capacity(report_issues.len());
    for i in report_issues {
        let rule = sonda_core::rules::find(&i.rule)
            .ok_or_else(|| invalid(format!("unknown rule {:?}", i.rule)))?;
        if !by_path.contains_key(i.path.as_str()) {
            return Err(invalid(format!(
                "issue in {}, which is not in the report",
                i.path
            )));
        }
        if let Some(step) = i
            .flow
            .iter()
            .filter_map(|s| s.path.as_deref())
            .find(|p| !by_path.contains_key(p))
        {
            return Err(invalid(format!(
                "{}:{}: flow step in {step}, which is not in the report",
                i.path, i.line
            )));
        }
        let fingerprint = parse_fingerprint(&i.fingerprint)
            .ok_or_else(|| invalid(format!("invalid fingerprint {:?}", i.fingerprint)))?;
        if !fingerprints.insert(fingerprint) {
            return Err(invalid(format!(
                "fingerprint {} appears twice",
                i.fingerprint
            )));
        }
        issues.push(stored_issue(i, rule, fingerprint)?);
    }
    Ok(issues)
}

fn stored_issue(
    i: Issue,
    rule: &'static sonda_core::rules::Rule,
    fingerprint: [u8; 16],
) -> Result<StoredIssue, ApiError> {
    let pos = |v: u32| i32::try_from(v).ok().filter(|&v| v >= 1);
    let (Some(line), Some(col), Some(end_line), Some(end_col)) = (
        pos(i.line),
        pos(i.column),
        pos(i.end_line),
        pos(i.end_column),
    ) else {
        return Err(invalid(format!("{}: issue position out of range", i.path)));
    };
    if end_line < line || i.message.len() > MAX_TEXT {
        return Err(invalid(format!("{}:{line}: malformed issue", i.path)));
    }
    let malformed_step = |s: &FlowStep| {
        s.line < 1
            || s.column < 1
            || s.end_column < 1
            || s.end_line < s.line
            || i32::try_from(s.end_line).is_err()
            || s.message.len() > MAX_FLOW_MESSAGE
            || s.message.chars().any(char::is_control)
    };
    if i.flow.len() > MAX_FLOW_STEPS || i.flow.iter().any(malformed_step) {
        return Err(invalid(format!("{}:{line}: malformed flow", i.path)));
    }
    let flow = (!i.flow.is_empty())
        .then(|| serde_json::to_value(&i.flow))
        .transpose()
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(StoredIssue {
        fingerprint,
        rule: rule.id,
        severity: i.severity.as_str(),
        category: rule.category.as_str(),
        message: i.message,
        path: i.path,
        line,
        col,
        end_line,
        end_col,
        effort_minutes: i32::try_from(i.effort_minutes)
            .map_err(|_| invalid("effort out of range".into()))?,
        is_new: i.is_new,
        flow,
    })
}

/// The report's warnings, and one more for each language this server
/// doesn't read.
fn with_language_warnings(
    mut warnings: Vec<String>,
    unknown_languages: &BTreeMap<&str, usize>,
) -> Result<Vec<String>, ApiError> {
    if warnings.len() > MAX_FILES || warnings.iter().any(|w| w.len() > MAX_TEXT) {
        return Err(invalid("the report's warnings are too large".into()));
    }
    for (language, n) in unknown_languages {
        tracing::warn!(
            language,
            files = n,
            "upload has a language this server doesn't know"
        );
        warnings.push(format!(
            "{n} {} in {language}, which this sonda server doesn't know: \
             stored and shown without syntax highlighting. Upgrade the server.",
            if *n == 1 { "file" } else { "files" }
        ));
    }
    Ok(warnings)
}

fn validate_rule_profile(profile: Option<RuleProfileIn>) -> Result<Option<Value>, ApiError> {
    match profile {
        Some(p) if (1..=100).contains(&p.name.len()) && (1..=100).contains(&p.revision.len()) => {
            Ok(Some(
                serde_json::json!({ "name": p.name, "revision": p.revision }),
            ))
        }
        Some(_) => Err(invalid("the report's rule profile is invalid".into())),
        None => Ok(None),
    }
}

fn check_active_rules(ids: Option<&[String]>) -> Result<(), ApiError> {
    if ids.is_some_and(|ids| {
        ids.len() > MAX_RULE_SETTINGS
            || ids
                .iter()
                .any(|id| !(1..=100).contains(&id.len()) || id.chars().any(char::is_control))
    }) {
        return Err(invalid("the report's active rules are invalid".into()));
    }
    Ok(())
}

/// Bounded, sorted and deduplicated, as stored and shown. Rule ids aren't
/// checked against this server's catalog: the CLI may be newer.
fn validate_rule_settings(s: RuleSettingsIn) -> Result<Value, String> {
    let ok = |id: &String| (1..=100).contains(&id.len()) && !id.chars().any(char::is_control);
    let total = s.disabled.len() + s.enabled.len() + s.severity.len();
    if total > MAX_RULE_SETTINGS
        || !s
            .disabled
            .iter()
            .chain(&s.enabled)
            .chain(s.severity.keys())
            .all(ok)
    {
        return Err("the report's rule settings are invalid".into());
    }
    let sorted = |v: Vec<String>| v.into_iter().collect::<BTreeSet<_>>();
    let ignore = validate_ignores(s.ignore)?;
    let mut settings = serde_json::json!({
        "disabled": sorted(s.disabled),
        "enabled": sorted(s.enabled),
        "severity": s.severity,
    });
    if !ignore.is_empty() {
        settings["ignore"] = serde_json::json!(ignore);
    }
    Ok(settings)
}

/// The most `[[rules.ignore]]` entries a report may carry, and the most
/// paths or rules in one.
const MAX_IGNORES: usize = 200;
const MAX_IGNORE_ITEMS: usize = 200;

/// Bounded, with patterns that compile (the server matches findings with
/// them), each list sorted and deduplicated and the entries in an order of
/// their own, as the CLI sends them.
fn validate_ignores(
    list: Vec<sonda_core::config::IgnoreRule>,
) -> Result<Vec<sonda_core::config::IgnoreRule>, String> {
    let invalid = || "the report's rule settings are invalid".to_string();
    let ok = |s: &String| (1..=500).contains(&s.len()) && !s.chars().any(char::is_control);
    if list.len() > MAX_IGNORES
        || !list.iter().all(|e| {
            e.paths.len() <= MAX_IGNORE_ITEMS
                && e.rules.len() <= MAX_IGNORE_ITEMS
                && e.paths.iter().chain(&e.rules).all(ok)
        })
    {
        return Err(invalid());
    }
    sonda_core::config::PathIgnores::new(&list).map_err(|_| invalid())?;
    let sorted = |v: Vec<String>| v.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    let mut out: Vec<sonda_core::config::IgnoreRule> = list
        .into_iter()
        .map(|e| sonda_core::config::IgnoreRule {
            paths: sorted(e.paths),
            rules: sorted(e.rules),
        })
        .collect();
    out.sort_by(|a, b| (&a.rules, &a.paths).cmp(&(&b.rules, &b.paths)));
    out.dedup();
    Ok(out)
}

fn validate_dependencies(deps: Vec<DependencyIn>) -> Result<Vec<StoredDependency>, String> {
    if deps.len() > MAX_DEPENDENCIES {
        return Err("the report lists too many dependencies".into());
    }
    let mut seen = std::collections::HashSet::with_capacity(deps.len());
    let mut stored = Vec::with_capacity(deps.len());
    for d in deps {
        let ecosystem = sonda_core::deps::Ecosystem::ALL
            .iter()
            .map(|e| e.as_str())
            .find(|e| *e == d.ecosystem)
            .ok_or_else(|| {
                format!(
                    "dependency {:?}: unknown ecosystem {:?}",
                    d.name, d.ecosystem
                )
            })?;
        let bounded = |s: &str, max: usize| !s.is_empty() && s.len() <= max;
        if !bounded(&d.name, 512)
            || !bounded(&d.version, 256)
            || !(d.purl.len() <= 1024 && d.purl.starts_with("pkg:"))
            || d.license.as_ref().is_some_and(|l| !bounded(l, 512))
        {
            return Err(format!(
                "dependency {:?}: a field is empty, too long or malformed",
                d.name
            ));
        }
        check_relative_path(&d.source).map_err(|e| e.to_string())?;
        if !seen.insert((d.purl.clone(), d.source.clone())) {
            return Err(format!("{} is listed twice for {}", d.purl, d.source));
        }
        stored.push(StoredDependency {
            ecosystem,
            name: d.name,
            version: d.version,
            purl: d.purl,
            direct: d.direct,
            lockfile: d.source,
            license: d.license,
        });
    }
    Ok(stored)
}

fn parse_fingerprint(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn a_nul_byte_in_a_source_becomes_the_replacement_character() {
        assert_eq!(storable("a\0b".to_string()), "a\u{FFFD}b");
        assert_eq!(storable("plain".to_string()), "plain");
    }

    #[test]
    fn a_small_body_that_inflates_past_the_cap_is_refused() {
        // 64 MiB of spaces: valid JSON whitespace, about 64 KiB gzipped.
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![b' '; 1 << 20];
        for _ in 0..64 {
            e.write_all(&chunk).unwrap();
        }
        let bomb = e.finish().unwrap();
        assert!(bomb.len() < 1 << 20, "{} bytes", bomb.len());
        let err = decode(&bomb, true, 32 << 20).err().unwrap();
        assert!(matches!(err, ApiError::PayloadTooLarge(_)), "{err:?}");
    }

    #[test]
    fn fingerprints_must_be_32_hex_digits() {
        assert!(parse_fingerprint("04d724dbbd800b9d4c64c4649cd55415").is_some());
        for bad in [
            "",
            "04d7",
            "04d724dbbd800b9d4c64c4649cd5541z",
            "+4d724dbbd800b9d4c64c4649cd55415",
        ] {
            assert!(parse_fingerprint(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn coverage_is_two_ascending_line_lists() {
        use serde_json::json;
        assert!(check_coverage(&json!({ "covered": [1, 4], "uncovered": [] })).is_ok());
        for bad in [
            json!([1, 2]),
            json!({ "covered": [1] }),
            json!({ "covered": [1], "uncovered": [2], "extra": [] }),
            json!({ "covered": [2, 1], "uncovered": [] }),
            json!({ "covered": [0], "uncovered": [] }),
            json!({ "covered": [1.5], "uncovered": [] }),
            json!({ "covered": ["1"], "uncovered": [] }),
            json!({ "covered": [], "uncovered": [5_000_000_000u64] }),
        ] {
            assert!(check_coverage(&bad).is_err(), "{bad}");
        }
    }

    fn fuzzy_fixture() -> (HashMap<&'static str, [u8; 32]>, HashMap<&'static str, u64>) {
        (
            HashMap::from([("a.js", [0u8; 32])]),
            HashMap::from([("a.js", 10)]),
        )
    }

    #[test]
    fn fuzzy_duplications_are_validated_and_normalized() {
        use serde_json::json;
        let (by_path, lines) = fuzzy_fixture();
        let good = json!([{
            "level": "warning",
            "original": { "path": "a.js", "start_line": 1, "end_line": 2 },
            "copy": { "path": "a.js", "start_line": 8, "end_line": 10 },
            "similarity_bps": 8888,
            "similarity_percent": 88.88
        }]);
        // The stored percent is derived from bps, not trusted.
        let wrong_percent = json!([{
            "level": "warning",
            "original": { "path": "a.js", "start_line": 1, "end_line": 2 },
            "copy": { "path": "a.js", "start_line": 8, "end_line": 10 },
            "similarity_bps": 8888,
            "similarity_percent": 99.0
        }]);
        assert!(validate_fuzzy_duplications(Some(wrong_percent), &by_path, &lines).is_err());
        let stored = validate_fuzzy_duplications(Some(good.clone()), &by_path, &lines)
            .unwrap()
            .unwrap();
        assert_eq!(stored[0]["similarity_percent"], 88.88);
        assert_eq!(stored[0]["similarity_bps"], 8888);
        // Absent stays absent; an empty array is stored as one.
        assert_eq!(
            validate_fuzzy_duplications(None, &by_path, &lines).unwrap(),
            None
        );
        assert_eq!(
            validate_fuzzy_duplications(Some(json!([])), &by_path, &lines).unwrap(),
            Some(json!([]))
        );

        let valid = json!({
            "level": "warning",
            "original": { "path": "a.js", "start_line": 1, "end_line": 2 },
            "copy": { "path": "a.js", "start_line": 8, "end_line": 10 },
            "similarity_bps": 8000,
            "similarity_percent": 80.0
        });
        // Wrong level, bps or percent are refused.
        let mut cases = Vec::new();
        for (field, value) in [
            ("level", json!("info")),
            ("similarity_bps", json!(10_001)),
            ("similarity_bps", json!(-1)),
            ("similarity_percent", json!(81.0)),
            ("similarity_percent", json!("80.0")),
        ] {
            let mut entry = valid.clone();
            entry[field] = value;
            cases.push(json!([entry]));
        }
        // Unsafe, missing or out-of-range locations are refused.
        for (field, value) in [
            ("path", json!("../a.js")),
            ("path", json!("other.js")),
            ("start_line", json!(0)),
            ("end_line", json!(2)),
            ("end_line", json!(11)),
            ("end_line", json!(5_000_000_000u64)),
        ] {
            let mut entry = valid.clone();
            entry["original"]["start_line"] = json!(5);
            entry["original"]["end_line"] = json!(6);
            entry["original"][field] = value;
            cases.push(json!([entry]));
        }
        for bad in cases {
            assert!(
                validate_fuzzy_duplications(Some(bad.clone()), &by_path, &lines).is_err(),
                "{bad}"
            );
        }
        assert!(validate_fuzzy_duplications(Some(json!({})), &by_path, &lines).is_err());
        let too_many = json!(vec![valid.clone(); MAX_FUZZY_DUPLICATIONS + 1]);
        assert!(validate_fuzzy_duplications(Some(too_many), &by_path, &lines).is_err());
        let exact_cap = json!(vec![valid; MAX_FUZZY_DUPLICATIONS]);
        assert!(validate_fuzzy_duplications(Some(exact_cap), &by_path, &lines).is_ok());
    }

    #[test]
    fn missing_line_counts_are_only_required_for_fuzzy_references() {
        use serde_json::json;
        let sha = "0".repeat(64);
        let file = |include_lines: bool| -> File {
            let mut value = json!({
                "path": "a.js",
                "language": "javascript",
                "sha256": sha,
            });
            if include_lines {
                value["lines"] = json!(10);
            }
            serde_json::from_value(value).unwrap()
        };
        let missing_lines = [file(false)];
        let (stored, by_path, lines, _) = validate_files(&missing_lines).unwrap();
        assert_eq!(stored.len(), 1);
        assert!(lines.is_empty(), "a missing line count is stored as absent");
        let entry = json!([{
            "level": "warning",
            "original": { "path": "a.js", "start_line": 1, "end_line": 2 },
            "copy": { "path": "a.js", "start_line": 8, "end_line": 10 },
            "similarity_bps": 8000,
            "similarity_percent": 80.0
        }]);
        // No fuzzy entries need line counts.
        assert_eq!(
            validate_fuzzy_duplications(None, &by_path, &lines).unwrap(),
            None
        );
        assert_eq!(
            validate_fuzzy_duplications(Some(json!([])), &by_path, &lines).unwrap(),
            Some(json!([]))
        );
        // A referenced file without `lines` is a clear error, not a range error.
        let err = validate_fuzzy_duplications(Some(entry.clone()), &by_path, &lines).unwrap_err();
        assert!(err.contains("no reported line count"), "{err}");
        let present_lines = [file(true)];
        let (_, _, with_lines, _) = validate_files(&present_lines).unwrap();
        assert!(validate_fuzzy_duplications(Some(entry), &by_path, &with_lines).is_ok());
        // A present but non-integer line count is still refused.
        let bad = serde_json::from_value::<File>(json!({
            "path": "a.js",
            "language": "javascript",
            "sha256": "0".repeat(64),
            "lines": "ten",
        }))
        .unwrap();
        assert!(validate_files(&[bad]).is_err());
    }

    #[test]
    fn branch_and_function_coverage_are_checked() {
        use serde_json::json;
        assert!(
            check_branch_coverage(&json!([
                { "line": 1, "taken": 0, "total": 2 },
                { "line": 4, "taken": 2, "total": 2 }
            ]))
            .is_ok()
        );
        for bad in [
            json!({}),
            json!([{ "line": 1, "taken": 3, "total": 2 }]),
            json!([{ "line": 1, "taken": 0, "total": 0 }]),
            json!([{ "line": 0, "taken": 0, "total": 1 }]),
            json!([{ "line": 2, "taken": 0, "total": 1 }, { "line": 2, "taken": 0, "total": 1 }]),
            json!([{ "line": 1, "taken": 0, "total": 1, "x": 1 }]),
        ] {
            assert!(check_branch_coverage(&bad).is_err(), "{bad}");
        }
        assert!(check_function_coverage(&json!([{ "name": "f", "line": 3, "calls": 0 }])).is_ok());
        for bad in [
            json!([{ "name": "", "line": 3, "calls": 0 }]),
            json!([{ "name": "a\nb", "line": 3, "calls": 0 }]),
            json!([{ "name": "f", "line": 0, "calls": 0 }]),
            json!([{ "name": "f", "line": 3, "calls": -1 }]),
            json!([{ "name": "f", "line": 3 }]),
        ] {
            assert!(check_function_coverage(&bad).is_err(), "{bad}");
        }
    }
}
