//! End-to-end tests of the `sonda` binary: exit codes, output formats and
//! commands, as a user or CI pipeline sees them.

use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn sonda() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sonda"));
    cmd.env_remove("RUST_LOG");
    // These tests run in GitHub Actions too, whose pull request or push
    // would otherwise decide new code (ADR-0010).
    for var in [
        "GITHUB_ACTIONS",
        "GITHUB_BASE_REF",
        "GITHUB_EVENT_NAME",
        "GITHUB_EVENT_PATH",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn run(args: &[&str], dir: &Path) -> Output {
    sonda().args(args).arg(dir).output().unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn project(files: &[(&str, &str)]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, content) in files {
        let full = dir.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, content).unwrap();
    }
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "git {args:?} failed");
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("valid JSON on stdout")
}

const FUZZY_LEFT: &str = "def compute(items):\n    total = 0\n    count = 0\n    for value in items:\n        total += value * 2\n        count += 1\n        if value > 0:\n            total += value\n        else:\n            count -= 1\n    return total + count\n";
const FUZZY_RIGHT: &str = "def calculate(values):\n    result = 0\n    seen = 0\n    for item in values:\n        result += item * 3\n        seen += 1\n        if item > 0:\n            result += item\n        else:\n            seen -= 1\n    return result + seen\n";
const FUZZY_TOML: &str = "[duplication]\nmin_tokens = 10\nmin_lines = 3\n\n[duplication.fuzzy]\nenabled = true\nmin_similarity_bps = 8000\nnormalization = \"identifiers_and_literals\"\n";

#[test]
fn fuzzy_duplications_are_warnings_with_metrics_and_outputs() {
    let dir = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", FUZZY_TOML),
    ]);
    let out = run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        dir.path(),
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report = json(&out);
    assert!(report["duplications"].as_array().unwrap().is_empty());
    let fuzzy = report["fuzzy_duplications"].as_array().unwrap();
    assert_eq!(fuzzy.len(), 1, "{report}");
    assert_eq!(fuzzy[0]["level"], "warning");
    assert_eq!(fuzzy[0]["original"]["path"], "src/a_original.py");
    assert_eq!(fuzzy[0]["original"]["start_line"], 1);
    assert_eq!(fuzzy[0]["original"]["end_line"], 11);
    assert_eq!(fuzzy[0]["copy"]["path"], "src/b_copy.py");
    assert_eq!(fuzzy[0]["similarity_bps"], 10_000);
    assert_eq!(fuzzy[0]["similarity_percent"], 100.0);
    let bps = fuzzy[0]["similarity_bps"].as_u64().unwrap() as f64;
    let pct = fuzzy[0]["similarity_percent"].as_f64().unwrap();
    assert_eq!((pct * 100.0).round() as u64, bps as u64);
    assert_eq!(report["measures"]["fuzzy_duplicated_lines"], 22.0);
    assert_eq!(report["measures"]["fuzzy_duplicated_lines_density"], 100.0);
    assert_eq!(report["measures"]["new_fuzzy_duplicated_lines"], 22.0);
    assert_eq!(
        report["measures"]["new_fuzzy_duplicated_lines_density"],
        100.0
    );

    let text = run(&["scan", "--no-gate", "--new-code", "none"], dir.path());
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    let text = stdout(&text);
    assert!(
        text.contains("Fuzzy duplicated blocks (warnings)"),
        "{text}"
    );
    assert!(
        text.contains("warning src/b_copy.py:1-11  similar to  src/a_original.py:1-11"),
        "{text}"
    );
    assert!(text.contains("Fuzzy duplication 100.0%"), "{text}");

    let sarif = run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "sarif"],
        dir.path(),
    );
    assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
    let sarif: Value = serde_json::from_str(&stdout(&sarif)).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let fuzzy_result = results
        .iter()
        .find(|r| r["ruleId"] == "duplication/fuzzy")
        .unwrap();
    assert_eq!(fuzzy_result["level"], "warning");
    assert_eq!(
        fuzzy_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/b_copy.py"
    );
    assert_eq!(
        fuzzy_result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/a_original.py"
    );
    assert_eq!(fuzzy_result["properties"]["similarity_bps"], 10_000);
}

#[test]
fn fuzzy_same_file_requires_opt_in() {
    let src = format!("{FUZZY_LEFT}\n{FUZZY_RIGHT}");
    let off = project(&[("app.py", src.as_str()), ("sonda.toml", FUZZY_TOML)]);
    let report = json(&run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        off.path(),
    ));
    assert!(report.get("fuzzy_duplications").is_none(), "{report}");

    let same_file_toml = format!("{FUZZY_TOML}same_file = true\n");
    let on = project(&[
        ("app.py", src.as_str()),
        ("sonda.toml", same_file_toml.as_str()),
    ]);
    let report = json(&run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        on.path(),
    ));
    let fuzzy = report["fuzzy_duplications"].as_array().unwrap();
    assert_eq!(fuzzy.len(), 1, "{report}");
    assert_eq!(fuzzy[0]["original"]["path"], "app.py");
    assert_eq!(fuzzy[0]["copy"]["path"], "app.py");
    assert_eq!(fuzzy[0]["similarity_bps"], 10_000);
}

#[test]
fn fuzzy_gate_condition_is_optional_and_can_fail_ci() {
    let base = [
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", FUZZY_TOML),
    ];
    let warning_only = project(&base);
    let out = run(
        &["scan", "--new-code", "none", "-f", "json"],
        warning_only.path(),
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report = json(&out);
    assert_eq!(report["gate"]["passed"], true);
    assert!(!report["fuzzy_duplications"].as_array().unwrap().is_empty());

    let gated_toml = format!(
        "{FUZZY_TOML}\n[[gate.conditions]]\nmetric = \"new_fuzzy_duplicated_lines_density\"\nop = \"gt\"\nthreshold = 3\n"
    );
    let gated = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", gated_toml.as_str()),
    ]);
    let out = run(&["scan", "--new-code", "none", "-f", "json"], gated.path());
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let report = json(&out);
    assert_eq!(report["gate"]["passed"], false);
    let condition = &report["gate"]["conditions"][0];
    assert_eq!(condition["status"], "error");
    assert_eq!(condition["actual"], 100.0);
    assert_eq!(
        code(&run(
            &["scan", "--no-gate", "--new-code", "none"],
            gated.path()
        )),
        0
    );
}

#[test]
fn disabled_fuzzy_metrics_explain_no_data() {
    let toml = "[[gate.conditions]]\nmetric = \"new_fuzzy_duplicated_lines_density\"\nop = \"gt\"\nthreshold = 3\n";
    let src: String = (0..25).map(|i| format!("x{i} = {i}\n")).collect();
    let dir = project(&[("app.py", src.as_str()), ("sonda.toml", toml)]);
    let out = run(&["scan", "--new-code", "none", "-f", "json"], dir.path());
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report = json(&out);
    assert!(report.get("fuzzy_duplications").is_none());
    assert!(report["measures"].get("fuzzy_duplicated_lines").is_none());
    let condition = &report["gate"]["conditions"][0];
    assert_eq!(condition["status"], "no_data");
    assert_eq!(condition["actual"], Value::Null);
    let reason = condition["reason"].as_str().unwrap();
    assert!(
        reason.contains("fuzzy") && reason.contains("disabled"),
        "{reason}"
    );
}

#[test]
fn disabled_fuzzy_reports_are_byte_identical_and_exact_results_stay_unchanged() {
    let default_toml = "[duplication]\nmin_tokens = 10\nmin_lines = 3\n";
    let explicit_toml = format!(
        "{default_toml}\n[duplication.fuzzy]\nenabled = false\nmin_similarity_bps = 8000\nnormalization = \"identifiers_and_literals\"\n"
    );
    let default = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", default_toml),
    ]);
    let explicit = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", explicit_toml.as_str()),
    ]);
    for format in ["json", "text", "sarif"] {
        let args = ["scan", "--no-gate", "--new-code", "none", "-f", format];
        let a = run(&args, default.path());
        let b = run(&args, explicit.path());
        assert_eq!(a.stdout, b.stdout, "{format}");
        assert_eq!(stdout(&a), stdout(&b), "{format}");
    }
    let report = json(&run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        default.path(),
    ));
    assert!(report.get("fuzzy_duplications").is_none());
    assert!(
        !stdout(&run(
            &["scan", "--no-gate", "--new-code", "none"],
            default.path()
        ))
        .contains("Fuzzy")
    );
    let enabled = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", FUZZY_TOML),
    ]);
    let enabled_report = json(&run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        enabled.path(),
    ));
    assert_eq!(report["duplications"], enabled_report["duplications"]);
    for metric in [
        "duplicated_lines",
        "duplicated_lines_density",
        "new_duplicated_lines",
        "new_duplicated_lines_density",
    ] {
        assert_eq!(
            report["measures"][metric],
            enabled_report["measures"][metric]
        );
    }
}

#[test]
fn fuzzy_exact_overlap_masks_copies_and_subtracts_exact_lines() {
    let dir = project(&[
        ("a.py", FUZZY_LEFT),
        ("b.py", FUZZY_LEFT),
        ("c.py", FUZZY_RIGHT),
        ("sonda.toml", FUZZY_TOML),
    ]);
    let report = json(&run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        dir.path(),
    ));
    let exact = report["duplications"].as_array().unwrap();
    assert_eq!(exact.len(), 1, "{report}");
    assert_eq!(exact[0]["original"]["path"], "a.py");
    assert_eq!(exact[0]["copy"]["path"], "b.py");
    let fuzzy = report["fuzzy_duplications"].as_array().unwrap();
    assert_eq!(fuzzy.len(), 1, "{report}");
    assert_eq!(fuzzy[0]["original"]["path"], "a.py");
    assert_eq!(fuzzy[0]["copy"]["path"], "c.py");
    assert_eq!(fuzzy[0]["similarity_bps"], 10_000);
    // Exact-covered lines on a.py and b.py are subtracted: only c.py's 11
    // fuzzy-copy lines are counted.
    assert_eq!(report["measures"]["duplicated_lines"], 22.0);
    assert_eq!(report["measures"]["fuzzy_duplicated_lines"], 11.0);
    assert_eq!(report["measures"]["fuzzy_duplicated_lines_density"], 33.3);
}

#[test]
fn worker_isolation_does_not_change_the_fuzzy_report() {
    let dir = project(&[
        ("src/a_original.py", FUZZY_LEFT),
        ("src/b_copy.py", FUZZY_RIGHT),
        ("sonda.toml", FUZZY_TOML),
    ]);
    let isolated = run(
        &["scan", "--no-gate", "--new-code", "none", "-f", "json"],
        dir.path(),
    );
    let in_process = run(
        &[
            "scan",
            "--no-gate",
            "--new-code",
            "none",
            "-f",
            "json",
            "--no-isolation",
        ],
        dir.path(),
    );
    assert_eq!(code(&isolated), 0, "{}", stderr(&isolated));
    let report = json(&isolated);
    assert!(!report["fuzzy_duplications"].as_array().unwrap().is_empty());
    assert_eq!(stdout(&isolated), stdout(&in_process));
}

#[test]
fn exit_code_reflects_the_quality_gate() {
    let clean = project(&[("app.py", "x = 1\n")]);
    let out = run(&["scan"], clean.path());
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("Quality gate: PASSED"));

    let vulnerable = project(&[("app.js", "eval(x);\n")]);
    let out = run(&["scan"], vulnerable.path());
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).contains("Quality gate: FAILED"));

    assert_eq!(code(&run(&["scan", "--no-gate"], vulnerable.path())), 0);
}

#[test]
fn errors_exit_with_2_and_a_message() {
    let dir = project(&[("app.py", "x = 1\n")]);
    let missing = dir.path().join("nope");
    let cases: Vec<(Vec<&str>, &Path, &str)> = vec![
        (vec!["scan"], &missing, "is not a directory"),
        // `--new-code -x` is already refused by clap; the `=` form reaches
        // sonda's own validation.
        (
            vec!["scan", "--new-code=-x"],
            dir.path(),
            "invalid --new-code reference",
        ),
        (
            vec!["scan", "--new-code", "-x"],
            dir.path(),
            "unexpected argument",
        ),
        (vec!["scan", "--new-code", "main"], dir.path(), "git"),
        (
            vec!["scan", "--coverage", "/no/such/lcov.info"],
            dir.path(),
            "cannot read",
        ),
    ];
    for (args, path, expected) in cases {
        let out = run(&args, path);
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(
            stderr(&out).contains(expected),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty(), "{args:?}: no report on error");
    }
}

#[test]
fn bad_repository_config_is_an_error_not_ignored() {
    for (toml, expected) in [
        (
            "[rules]\ndisabled = [\"js/nope\"]\n",
            "unknown rule 'js/nope'",
        ),
        (
            "[[gate.conditions]]\nmetric = \"bugz\"\nop = \"gt\"\nthreshold = 0\n",
            "unknown variant `bugz`",
        ),
        ("[thresholds]\nparams = 3\n", "unknown field `params`"),
        (
            "[[rules.ignore]]\npaths = [\"a/**\"]\nrules = [\"js/nope\"]\n",
            "unknown rule 'js/nope' in rules.ignore",
        ),
        (
            "[[rules.ignore]]\npaths = [\"a/**\"]\nrules = [\"nope/*\"]\n",
            "unknown rule 'nope/*' in rules.ignore",
        ),
        (
            "[[rules.ignore]]\npaths = []\nrules = [\"js/no-var\"]\n",
            "rules.ignore #1",
        ),
        (
            "[[rules.ignore]]\npaths = [\"a/**\"]\nrule = [\"js/no-var\"]\n",
            "unknown field `rule`",
        ),
        ("[scan]\nfile_timeout_secs = 0\n", "scan.file_timeout_secs"),
        (
            "[duplication.fuzzy]\nmin_similarity_bps = 10001\n",
            "min_similarity_bps",
        ),
        (
            "[duplication.fuzzy]\nmin_unique_gram_bps = 10001\n",
            "min_unique_gram_bps",
        ),
        ("[scan]\ngenerated_markers = [\"\"]\n", "generated_markers"),
        (
            "[duplication.fuzzy]\nnormalization = \"bogus\"\n",
            "unknown variant",
        ),
        ("[duplication.fuzzy]\nbreak_gate = true\n", "unknown field"),
    ] {
        let dir = project(&[("app.py", "x = 1\n"), ("sonda.toml", toml)]);
        let out = run(&["scan"], dir.path());
        assert_eq!(code(&out), 2, "{toml}");
        assert!(stderr(&out).contains(expected), "{toml}: {}", stderr(&out));
    }
}

#[test]
fn json_report_has_measures_gate_and_issues() {
    let dir = project(&[("src/app.js", "var x = 1;\neval(x);\n")]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    assert_eq!(report["tool"], "sonda");
    assert_eq!(report["measures"]["files"], 1.0);
    assert_eq!(report["measures"]["vulnerabilities"], 1.0);
    assert_eq!(report["gate"]["passed"], false);
    let rules: Vec<&str> = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["js/no-var", "js/no-eval"]);
    assert_eq!(report["issues"][1]["path"], "src/app.js");
    assert_eq!(report["issues"][1]["line"], 2);
    // The fields `sonda upload` and the server rely on (ADR-0005).
    assert_eq!(report["report_version"], 1);
    assert!(is_hex(&report["issues"][1]["fingerprint"], 32));
    assert_ne!(
        report["issues"][0]["fingerprint"],
        report["issues"][1]["fingerprint"]
    );
    assert!(is_hex(&report["files"][0]["sha256"], 64));
}

#[test]
fn json_report_carries_the_rule_settings_from_sonda_toml() {
    // ADR-0016: the server shows why a rule reports nothing.
    let toml = "[rules]\ndisabled = [\"js/no-var\", \"js/eqeqeq\"]\nenabled = [\"js/prefer-const\"]\n\n[rules.severity]\n\"js/no-eval\" = \"minor\"\n";
    let dir = project(&[("app.js", "var x = 1;\neval(x);\n"), ("sonda.toml", toml)]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    let settings = &report["rule_settings"];
    // Sorted, so the report stays deterministic.
    assert_eq!(
        settings["disabled"],
        serde_json::json!(["js/eqeqeq", "js/no-var"])
    );
    assert_eq!(settings["enabled"], serde_json::json!(["js/prefer-const"]));
    assert_eq!(
        settings["severity"],
        serde_json::json!({ "js/no-eval": "minor" })
    );
    // The rules the scan ran, sorted, as sonda.toml left them.
    let active: Vec<&str> = report["active_rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(active.contains(&"js/prefer-const") && active.contains(&"js/no-eval"));
    assert!(!active.contains(&"js/no-var") && !active.contains(&"js/eqeqeq"));
    assert!(active.windows(2).all(|w| w[0] < w[1]), "sorted");
    // Without a sonda.toml, empty rather than absent.
    let plain = project(&[("app.js", "eval(x);\n")]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], plain.path()));
    assert_eq!(
        report["rule_settings"],
        serde_json::json!({ "disabled": [], "enabled": [], "severity": {} })
    );
}

#[test]
fn a_rule_ignored_in_a_path_still_leaves_the_file_and_the_other_rules() {
    let toml = "[[rules.ignore]]\npaths = [\"legacy/**\"]\nrules = [\"js/no-var\", \"js/no-eval\"]\n\n[[rules.ignore]]\npaths = [\"*.generated.js\"]\nrules = [\"js/*\"]\n";
    let src = "var x = 1;\neval(x);\nvar y = 2;\n";
    let dir = project(&[
        ("app/a.js", src),
        ("legacy/b.js", src),
        ("legacy/c.py", "x = 1\n"),
        ("lib/d.generated.js", src),
        ("sonda.toml", toml),
    ]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    let rules_in = |path: &str| -> Vec<String> {
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["path"] == path)
            .map(|i| i["rule"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(rules_in("app/a.js").contains(&"js/no-var".to_string()));
    assert!(rules_in("app/a.js").contains(&"js/no-eval".to_string()));
    // Ignored there, by id; and every `js/` rule, in the generated file.
    assert!(!rules_in("legacy/b.js").contains(&"js/no-var".to_string()));
    assert!(!rules_in("legacy/b.js").contains(&"js/no-eval".to_string()));
    assert!(rules_in("lib/d.generated.js").is_empty());
    // The files are still analyzed and measured.
    assert_eq!(report["measures"]["files"], 4.0);
}

#[test]
fn json_report_lists_the_rules_ignored_by_path_only_when_there_are_some() {
    // ADR-0034: the server shows them, and doesn't count what they leave out as fixed.
    let toml = "[[rules.ignore]]\npaths = [\"legacy/**\", \"a/**\"]\nrules = [\"js/no-var\", \"js/eqeqeq\"]\n\n[[rules.ignore]]\npaths = [\"x/**\"]\nrules = [\"common/*\"]\n";
    let dir = project(&[("app.js", "var x = 1;\n"), ("sonda.toml", toml)]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    assert_eq!(
        report["rule_settings"]["ignore"],
        json!([
            { "paths": ["x/**"], "rules": ["common/*"] },
            { "paths": ["a/**", "legacy/**"], "rules": ["js/eqeqeq", "js/no-var"] },
        ])
    );
}

fn is_hex(v: &Value, len: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// A taint finding (ADR-0027) carries its path to the JSON report as
/// `flow`, and to SARIF as `codeFlows`, through the worker processes.
#[test]
fn taint_findings_carry_their_path_in_json_and_sarif() {
    let dir = project(&[(
        "Orders.cs",
        "using Microsoft.AspNetCore.Mvc;\nusing Microsoft.Data.SqlClient;\n\
         public class Orders : ControllerBase {\n\
         public void Get(string id, SqlConnection c) {\n\
         var q = \"SELECT * FROM o WHERE id = \" + id;\n\
         var cmd = new SqlCommand(q, c);\n\
         }\n}\n",
    )]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    let issue = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rule"] == "cs/sql-injection")
        .expect("the injection is reported");
    let steps: Vec<(&str, u64)> = issue["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["message"].as_str().unwrap(), s["line"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        steps,
        [
            ("request parameter `id`", 4),
            ("concatenated into `q`", 5),
            ("passed to `SqlCommand`", 6)
        ]
    );
    // Other issues have no flow at all, not an empty one.
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["rule"] != "cs/sql-injection")
            .all(|i| i.get("flow").is_none())
    );

    let sarif = json(&run(&["scan", "--no-gate", "-f", "sarif"], dir.path()));
    let result = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "cs/sql-injection")
        .unwrap();
    let locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert_eq!(locations.len(), 3);
    assert_eq!(
        locations[0]["location"]["message"]["text"],
        "request parameter `id`"
    );
    assert_eq!(
        locations[2]["location"]["physicalLocation"]["region"]["startLine"],
        6
    );
}

/// A path across files (ADR-0027, T4): the issue is at the sink, in its
/// file, and the steps in the caller's file name it, in JSON and SARIF.
#[test]
fn taint_paths_cross_files_in_json_and_sarif() {
    let dir = project(&[
        (
            "src/routes.js",
            "const { findUser } = require('./users');\n\
             app.get('/u', (req, res) => {\n  findUser(req.query.id);\n});\n",
        ),
        (
            "src/users.js",
            "exports.findUser = (id) => {\n  return db.query('SELECT * FROM u WHERE id = ' + id);\n};\n",
        ),
    ]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    let issue = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rule"] == "js/sql-injection")
        .expect("the injection is reported");
    assert_eq!(issue["path"], "src/users.js");
    let steps: Vec<(Option<&str>, &str)> = issue["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["path"].as_str(), s["message"].as_str().unwrap()))
        .collect();
    assert_eq!(
        steps,
        [
            (Some("src/routes.js"), "the request's `query`"),
            (Some("src/routes.js"), "passed to `findUser`"),
            (None, "`findUser`'s parameter `id`"),
            (None, "passed to `query`"),
        ]
    );

    let sarif = json(&run(&["scan", "--no-gate", "-f", "sarif"], dir.path()));
    let result = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "js/sql-injection")
        .unwrap();
    let uris: Vec<&str> = result["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(
        uris,
        [
            "src/routes.js",
            "src/routes.js",
            "src/users.js",
            "src/users.js"
        ]
    );
}

#[test]
fn sarif_report_is_valid_2_1_0() {
    let dir = project(&[("app.js", "eval(x);\n")]);
    let sarif = json(&run(&["scan", "--no-gate", "-f", "sarif"], dir.path()));
    assert_eq!(sarif["version"], "2.1.0");
    let run0 = &sarif["runs"][0];
    let rule_count = stdout(&sonda().arg("rules").output().unwrap())
        .lines()
        .count();
    assert_eq!(
        run0["tool"]["driver"]["rules"].as_array().unwrap().len(),
        rule_count
    );
    let result = &run0["results"][0];
    assert_eq!(result["ruleId"], "js/no-eval");
    assert_eq!(result["level"], "error");
    // ruleIndex must point at the rule it names.
    let index = result["ruleIndex"].as_u64().unwrap() as usize;
    let rule = &run0["tool"]["driver"]["rules"][index];
    assert_eq!(rule["id"], "js/no-eval");
    // CWE-95, A05:2025 and A03:2021, as GitHub's tag and as taxa the run declares.
    assert!(
        rule["properties"]["tags"]
            .as_array()
            .unwrap()
            .contains(&"external/cwe/cwe-095".into())
    );
    let targets: Vec<String> = rule["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rel| {
            let target = &rel["target"];
            let taxonomy =
                &run0["taxonomies"][target["toolComponent"]["index"].as_u64().unwrap() as usize];
            assert!(
                taxonomy["taxa"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|t| t["id"] == target["id"]),
                "{target}"
            );
            format!(
                "{} {}",
                taxonomy["name"].as_str().unwrap(),
                taxonomy["version"].as_str().unwrap_or_default()
            )
            .trim()
            .to_string()
                + " "
                + target["id"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        targets,
        ["CWE 95", "OWASP Top 10 2025 A05", "OWASP Top 10 2021 A03"]
    );
    let location = &result["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "app.js");
    assert_eq!(location["region"]["startLine"], 1);
    // Same identity as the JSON report's, so tools can correlate the two.
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    assert_eq!(
        result["partialFingerprints"]["sonda/v1"],
        report["issues"][0]["fingerprint"]
    );
}

#[test]
fn sbom_lists_lockfile_dependencies_in_both_formats() {
    let dir = project(&[
        (
            "package-lock.json",
            r#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4"}},
               "node_modules/lodash": {"version": "4.17.20", "license": "MIT"}}}"#,
        ),
        ("requirements.txt", "flask==3.0.0\nrequests>=2\n"),
    ]);
    let sbom = |format: &str| {
        let out = sonda()
            .env("SOURCE_DATE_EPOCH", "1793361600")
            .args(["sbom", "--format", format])
            .arg(dir.path())
            .output()
            .unwrap();
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        (stdout(&out), stderr(&out))
    };
    let (cdx, warnings) = sbom("cyclonedx");
    assert!(
        warnings
            .contains("requirements.txt: requirements without an exact `==` version: 1 not listed")
    );
    let cdx: Value = serde_json::from_str(&cdx).unwrap();
    assert_eq!(cdx["specVersion"], "1.6");
    assert_eq!(cdx["metadata"]["timestamp"], "2026-10-30T12:00:00Z");
    let purls: Vec<&str> = cdx["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    assert_eq!(purls, ["pkg:npm/lodash@4.17.20", "pkg:pypi/flask@3.0.0"]);
    assert_eq!(
        cdx["dependencies"][0]["dependsOn"],
        serde_json::json!(["pkg:npm/lodash@4.17.20"])
    );

    let (spdx, _) = sbom("spdx");
    let spdx: Value = serde_json::from_str(&spdx).unwrap();
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    assert_eq!(spdx["creationInfo"]["created"], "2026-10-30T12:00:00Z");
    assert_eq!(spdx["packages"].as_array().unwrap().len(), 3);
    // Reproducible with SOURCE_DATE_EPOCH.
    assert_eq!(sbom("spdx").0, sbom("spdx").0);

    // And in the scan report.
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], dir.path()));
    assert_eq!(report["dependencies"][0]["purl"], "pkg:npm/lodash@4.17.20");
    assert_eq!(report["dependencies"][0]["direct"], true);
}

#[test]
fn advisories_fill_the_dependency_gate_metrics() {
    let dir = project(&[
        (
            "package-lock.json",
            r#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4"}},
               "node_modules/lodash": {"version": "4.17.20"}}}"#,
        ),
        (
            "sonda.toml",
            "[[gate.conditions]]\nmetric = \"severe_vulnerable_dependencies\"\nop = \"gt\"\nthreshold = 0\n",
        ),
    ]);
    let osv = project(&[(
        "npm/GHSA-35jh-r3h4-6jhm.json",
        r#"{"id": "GHSA-35jh-r3h4-6jhm", "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash", "aliases": ["CVE-2021-23337"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}"#,
    )]);

    // Without advisories: ignored, so the gate passes.
    let out = run(&["scan", "-f", "json"], dir.path());
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report = json(&out);
    assert_eq!(report["gate"]["conditions"][0]["status"], "ignored");
    assert_eq!(
        report["gate"]["conditions"][0]["reason"],
        "no advisory data"
    );
    assert!(report.get("vulnerabilities").is_none());

    let out = sonda()
        .args(["scan", "-f", "json", "--advisories"])
        .arg(osv.path())
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(
        code(&out),
        1,
        "the severe vulnerability fails the gate: {}",
        stderr(&out)
    );
    let report = json(&out);
    assert_eq!(report["measures"]["severe_vulnerable_dependencies"], 1.0);
    assert_eq!(
        report["vulnerabilities"][0]["advisory"],
        "GHSA-35jh-r3h4-6jhm"
    );
    assert_eq!(report["vulnerabilities"][0]["fixed_in"], "4.17.21");

    let text = stdout(
        &sonda()
            .args(["scan", "--no-gate", "--advisories"])
            .arg(osv.path())
            .arg(dir.path())
            .output()
            .unwrap(),
    );
    assert!(
        text.contains("CRITICAL  lodash 4.17.20  GHSA-35jh-r3h4-6jhm"),
        "{text}"
    );

    let missing = sonda()
        .args(["scan", "--advisories", "/nonexistent/osv"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&missing), 2, "{}", stderr(&missing));
}

#[test]
fn output_file_receives_the_report_and_stdout_stays_empty() {
    let dir = project(&[("app.js", "eval(x);\n")]);
    let target = dir.path().join("out.sarif");
    let out = sonda()
        .args(["scan", "--no-gate", "-f", "sarif", "-o"])
        .arg(&target)
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&out), 0);
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("quality gate FAILED"));
    let written: Value = serde_json::from_str(&std::fs::read_to_string(target).unwrap()).unwrap();
    assert_eq!(written["runs"][0]["results"][0]["ruleId"], "js/no-eval");
}

#[test]
fn new_code_follows_the_pull_request_push_or_branch() {
    let dir = project(&[("old.js", "eval(a);\n")]);
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "t@example.com"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "old"]);
    let new_paths = |report: &Value| -> Vec<String> {
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["is_new"] == true)
            .map(|i| i["path"].as_str().unwrap().to_string())
            .collect()
    };

    // Locally on main: uncommitted changes, so existing code isn't new.
    std::fs::write(root.join("wip.js"), "eval(w);\n").unwrap();
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], root));
    assert_eq!(report["new_code_basis"], "uncommitted");
    assert_eq!(new_paths(&report), ["wip.js"]);
    let text = stdout(&run(&["scan", "--no-gate"], root));
    assert!(
        text.contains("new code = uncommitted changes, against HEAD, marked *"),
        "{text}"
    );
    std::fs::remove_file(root.join("wip.js")).unwrap();

    // A branch: its merge base with main.
    git(root, &["checkout", "-qb", "feature"]);
    std::fs::write(root.join("feature.js"), "eval(f);\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "feature"]);
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], root));
    assert_eq!(report["new_code_basis"], "default_branch");
    assert_eq!(new_paths(&report), ["feature.js"]);

    // In GitHub Actions: the pull request's base, or the push's range.
    let in_actions = |vars: &[(&str, &str)]| {
        let mut cmd = sonda();
        cmd.args(["scan", "--no-gate", "-f", "json"])
            .arg(root)
            .env("GITHUB_ACTIONS", "true");
        for (k, v) in vars {
            cmd.env(k, v);
        }
        json(&cmd.output().unwrap())
    };
    let report = in_actions(&[("GITHUB_BASE_REF", "main")]);
    assert_eq!(report["new_code_basis"], "pull_request");
    assert_eq!(
        report["new_code_description"],
        "changes in this pull request, against main"
    );
    let before = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["rev-parse", "HEAD~1"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let event = root.join("event.json");
    std::fs::write(&event, format!("{{\"before\": \"{}\"}}", before.trim())).unwrap();
    let report = in_actions(&[
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_EVENT_PATH", event.to_str().unwrap()),
    ]);
    assert_eq!(report["new_code_basis"], "push");
    assert_eq!(new_paths(&report), ["feature.js"]);

    // `none`, and a sonda.toml setting, win over auto.
    let report = json(&run(
        &["scan", "--no-gate", "-f", "json", "--new-code", "none"],
        root,
    ));
    assert_eq!(report["new_code_basis"], "whole_project");
    std::fs::write(root.join("sonda.toml"), "[scan]\nnew_code = \"main\"\n").unwrap();
    let report = json(&run(&["scan", "--no-gate", "-f", "json"], root));
    assert_eq!(
        (
            report["new_code_basis"].as_str(),
            report["new_code_reference"].as_str()
        ),
        (Some("given"), Some("main"))
    );
}

/// git is optional (as in a container without it): the scan counts the
/// whole project as new code and says why, and a reference, which needs git,
/// says where it was set and how to scan without git.
#[test]
fn scans_without_git() {
    let dir = project(&[("app.py", "x = 1\n")]);
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    let no_git = tempfile::tempdir().unwrap();
    let scan = |args: &[&str]| {
        sonda()
            .env("PATH", no_git.path())
            .args(args)
            .arg(root)
            .output()
            .unwrap()
    };

    let report = json(&scan(&["scan", "--no-gate", "-f", "json"]));
    assert_eq!(report["new_code_basis"], "whole_project");
    assert_eq!(
        report["new_code_description"],
        "the whole project (git is not installed)"
    );

    let out = scan(&["scan", "--new-code", "main"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).contains("new code is set to \"main\" (--new-code), which needs git"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("--new-code none"), "{}", stderr(&out));

    std::fs::write(root.join("sonda.toml"), "[scan]\nnew_code = \"main\"\n").unwrap();
    let out = scan(&["scan"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).contains("(scan.new_code in sonda.toml)"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn only_new_lists_new_issues_but_gate_sees_everything() {
    let dir = project(&[("old.js", "eval(a);\n")]);
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "t@example.com"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "old"]);
    git(root, &["checkout", "-qb", "feature"]);
    std::fs::write(root.join("new.js"), "eval(b);\n").unwrap();

    let out = run(
        &["scan", "--new-code", "main", "--only-new", "-f", "json"],
        root,
    );
    assert_eq!(
        code(&out),
        1,
        "the new vulnerability fails the default gate"
    );
    let report = json(&out);
    assert_eq!(report["new_code_reference"], "main");
    let paths: Vec<&str> = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["new.js"]);
    assert_eq!(report["measures"]["vulnerabilities"], 2.0);
    assert_eq!(report["measures"]["new_vulnerabilities"], 1.0);
}

#[test]
fn new_vulnerable_dependencies_are_the_ones_the_change_brought() {
    let lock = |minimist: &str, lodash: Option<&str>| {
        let lodash = lodash.map_or(String::new(), |v| {
            format!(r#", "node_modules/lodash": {{"version": "{v}"}}"#)
        });
        format!(
            r#"{{"lockfileVersion": 3, "packages": {{"": {{}},
                "node_modules/minimist": {{"version": "{minimist}"}}{lodash}}}}}"#
        )
    };
    let advisory = |id: &str, name: &str, fixed: &str| {
        format!(
            r#"{{"id": "{id}", "modified": "2024-01-01T00:00:00Z", "summary": "{name} is vulnerable",
                "affected": [{{"package": {{"ecosystem": "npm", "name": "{name}"}},
                  "ranges": [{{"type": "SEMVER", "events": [{{"introduced": "0"}}, {{"fixed": "{fixed}"}}]}}]}}]}}"#
        )
    };
    let osv = project(&[
        (
            "a.json",
            advisory("GHSA-aaaa-aaaa-aaaa", "minimist", "1.2.6").as_str(),
        ),
        (
            "b.json",
            advisory("GHSA-bbbb-bbbb-bbbb", "lodash", "4.17.21").as_str(),
        ),
    ]);
    // Committed: minimist, already vulnerable.
    let dir = project(&[("package-lock.json", lock("1.2.0", None).as_str())]);
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "t@example.com"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "old"]);
    // The change: minimist moves within the affected range, and lodash
    // arrives vulnerable. Only lodash is new.
    std::fs::write(
        root.join("package-lock.json"),
        lock("1.2.5", Some("4.17.20")),
    )
    .unwrap();
    let out = sonda()
        .args(["scan", "-f", "json", "--new-code", "HEAD", "--advisories"])
        .arg(osv.path())
        .arg(root)
        .output()
        .unwrap();
    let report = json(&out);
    assert_eq!(
        report["measures"]["vulnerable_dependencies"],
        2.0,
        "{}",
        stderr(&out)
    );
    assert_eq!(report["measures"]["new_vulnerable_dependencies"], 1.0);
    let new: Vec<(&str, bool)> = report["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["name"].as_str().unwrap(), v["is_new"].as_bool().unwrap()))
        .collect();
    assert_eq!(new, [("lodash", true), ("minimist", false)]);

    // Without a reference, every finding is new.
    let out = sonda()
        .args(["scan", "-f", "json", "--new-code", "none", "--advisories"])
        .arg(osv.path())
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(json(&out)["measures"]["new_vulnerable_dependencies"], 2.0);
}

#[test]
fn coverage_report_feeds_the_coverage_measures() {
    let dir = project(&[
        ("app.js", "const a = 1;\nconst b = 2;\n"),
        (
            "lcov.info",
            "SF:app.js\nFN:1,setup\nFNDA:0,setup\nBRDA:1,0,0,3\nBRDA:1,0,1,-\nDA:1,3\nDA:2,0\nend_of_record\n",
        ),
    ]);
    let lcov = dir.path().join("lcov.info");
    let out = sonda()
        .args(["scan", "-f", "json", "--coverage"])
        .arg(&lcov)
        .arg(dir.path())
        .output()
        .unwrap();
    let report = json(&out);
    assert_eq!(report["measures"]["coverage"], 50.0);
    assert_eq!(report["measures"]["new_coverage"], 50.0);
    // Per file too, for the server's new code period (ADR-0011).
    let app = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "app.js")
        .unwrap();
    assert_eq!(app["coverage"], json!({ "covered": [1], "uncovered": [2] }));
    assert_eq!(
        app["branch_coverage"],
        json!([{ "line": 1, "taken": 1, "total": 2 }])
    );
    assert_eq!(
        app["function_coverage"],
        json!([{ "name": "setup", "line": 1, "calls": 0 }])
    );
    // Two new lines: too few for coverage on new code to decide the gate.
    let condition = report["gate"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["metric"] == "new_coverage")
        .unwrap();
    assert_eq!(
        (condition["status"].as_str(), condition["actual"].as_f64()),
        (Some("ignored"), Some(50.0))
    );
    assert_eq!(code(&out), 0);

    // Twenty, half of them covered: 50% < 80% fails the default gate.
    let code_lines: String = (0..20).map(|i| format!("const v{i} = {i};\n")).collect();
    let hits: String = (1..=20).map(|i| format!("DA:{i},{}\n", i % 2)).collect();
    let dir = project(&[
        ("app.js", code_lines.as_str()),
        ("lcov.info", &format!("SF:app.js\n{hits}end_of_record\n")),
    ]);
    let out = sonda()
        .args(["scan", "--coverage"])
        .arg(dir.path().join("lcov.info"))
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&out), 1, "{}", String::from_utf8_lossy(&out.stdout));
}

/// The `files` entry of `path` in a JSON report.
fn file_report<'a>(report: &'a Value, path: &str) -> &'a Value {
    report["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap()
}

#[test]
fn jacoco_report_is_matched_to_files_by_package_path() {
    let java = "package com.acme;\nclass Util {\n    int add(int a, int b) {\n        return a + b;\n    }\n}\n";
    let jacoco = "<?xml version=\"1.0\"?>\n<!DOCTYPE report PUBLIC \"-//JACOCO//DTD Report 1.1//EN\" \"report.dtd\">\n\
        <report name=\"x\"><package name=\"com/acme\">\
        <class name=\"com/acme/Util\" sourcefilename=\"Util.java\">\
        <method name=\"add\" desc=\"(II)I\" line=\"3\"><counter type=\"METHOD\" missed=\"0\" covered=\"1\"/></method></class>\
        <sourcefile name=\"Util.java\"><line nr=\"3\" mi=\"0\" ci=\"2\"/><line nr=\"4\" mi=\"2\" ci=\"0\" mb=\"1\" cb=\"1\"/></sourcefile>\
        </package></report>";
    let dir = project(&[
        ("src/main/java/com/acme/Util.java", java),
        ("target/site/jacoco/jacoco.xml", jacoco),
    ]);
    let out = sonda()
        .args(["scan", "--no-gate", "-f", "json", "--coverage"])
        .arg(dir.path().join("target/site/jacoco/jacoco.xml"))
        .arg(dir.path())
        .output()
        .unwrap();
    let report = json(&out);
    assert_eq!(report["measures"]["coverage"], 50.0);
    let file = file_report(&report, "src/main/java/com/acme/Util.java");
    assert_eq!(
        file["coverage"],
        json!({ "covered": [3], "uncovered": [4] })
    );
    assert_eq!(
        file["branch_coverage"],
        json!([{ "line": 4, "taken": 1, "total": 2 }])
    );
    assert_eq!(
        file["function_coverage"],
        json!([{ "name": "add", "line": 3, "calls": 1 }])
    );
}

#[test]
fn cobertura_report_is_matched_through_its_sources_or_the_filename() {
    let cobertura = |source: &str| {
        format!(
            "<?xml version=\"1.0\" ?><coverage><sources><source>{source}</source></sources>\
             <packages><package name=\"pkg\"><classes><class name=\"m.py\" filename=\"pkg/m.py\">\
             <lines><line number=\"1\" hits=\"1\"/><line number=\"2\" hits=\"0\"/></lines>\
             </class></classes></package></packages></coverage>"
        )
    };
    let dir = project(&[("src/pkg/m.py", "x = 1\ny = 2\n")]);
    let root = dir.path().to_string_lossy().into_owned();
    // `filename` is relative to a source directory; a CI's own checkout path
    // matches nothing here, so the filename alone is tried after it.
    for (source, report_dir) in [
        (format!("{root}/src"), "."),
        ("/ci/work".to_string(), "src"),
    ] {
        std::fs::write(dir.path().join("coverage.xml"), cobertura(&source)).unwrap();
        let out = sonda()
            .args(["scan", "--no-gate", "-f", "json", "--coverage"])
            .arg(dir.path().join("coverage.xml"))
            .arg(dir.path())
            .output()
            .unwrap();
        let report = json(&out);
        assert_eq!(
            report["measures"]["coverage"], 50.0,
            "{source} {report_dir}"
        );
        let file = file_report(&report, "src/pkg/m.py");
        assert_eq!(
            file["coverage"],
            json!({ "covered": [1], "uncovered": [2] })
        );
    }
}

#[test]
fn an_xml_file_that_is_not_a_coverage_report_is_an_error() {
    let dir = project(&[("app.py", "x = 1\n"), ("other.xml", "<project/>")]);
    let out = sonda()
        .args(["scan", "--coverage"])
        .arg(dir.path().join("other.xml"))
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("not a JaCoCo or Cobertura report"));
}

#[test]
fn a_baseline_hides_the_issues_it_lists_and_only_those() {
    let dir = project(&[("src/app.js", "var x = 1;\neval(x);\n")]);
    let root = dir.path();
    let scan = |extra: &[&str]| {
        sonda()
            .args(["scan", "-f", "json"])
            .args(extra)
            .arg(root)
            .output()
            .unwrap()
    };
    let issues = |out: &Output| json(out)["issues"].as_array().unwrap().len();

    let before = scan(&[]);
    assert_eq!(code(&before), 1, "the eval fails the gate");
    let found = issues(&before);
    assert!(found >= 2);

    // Writing accepts what is there: exit 0, whatever the gate says.
    let file = root.join("baseline.json");
    let written = scan(&["--write-baseline", file.to_str().unwrap()]);
    assert_eq!(code(&written), 0, "{}", stderr(&written));
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("{\n  \"version\": 1,\n  \"issues\": [\n    {\"fingerprint\":\""));
    assert!(text.ends_with("  ]\n}\n"));
    assert_eq!(text.matches("\"fingerprint\"").count(), found);

    let hidden = scan(&["--baseline", file.to_str().unwrap()]);
    assert_eq!(code(&hidden), 0, "{}", stderr(&hidden));
    let report = json(&hidden);
    assert_eq!(report["issues"].as_array().unwrap().len(), 0);
    assert_eq!(report["measures"]["vulnerabilities"], 0.0);
    assert_eq!(
        report["baseline"],
        json!({ "file": file.to_str().unwrap(), "hidden": found, "unmatched": 0 })
    );

    // Without a baseline nothing is left out, and no `baseline` is reported.
    let off = scan(&["--no-baseline"]);
    assert_eq!((code(&off), issues(&off)), (1, found));
    assert!(json(&off).get("baseline").is_none());

    // `sonda-baseline.json` in the project is read without being asked.
    std::fs::rename(&file, root.join("sonda-baseline.json")).unwrap();
    let auto = scan(&[]);
    assert_eq!((code(&auto), issues(&auto)), (0, 0));
    assert_eq!(json(&auto)["baseline"]["file"], "sonda-baseline.json");
    assert_eq!(code(&scan(&["--no-baseline"])), 1);

    // A new issue is reported; an edited line is a different issue.
    std::fs::write(root.join("src/app.js"), "var x = 1;\neval(x);\neval(y);\n").unwrap();
    let grown = scan(&[]);
    assert_eq!(code(&grown), 1);
    let new = json(&grown);
    let lines: Vec<_> = new["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["line"].clone())
        .collect();
    assert!(
        !lines.is_empty() && lines.iter().all(|l| *l == 3),
        "{lines:?}"
    );
    std::fs::write(root.join("src/app.js"), "var x = 2;\neval(x);\n").unwrap();
    assert_eq!(code(&scan(&[])), 0, "the line edited is a var, not an eval");
    assert!(
        issues(&scan(&[])) >= 1,
        "var x = 2 is not the baselined line"
    );

    // Entries that match nothing are counted and said, not an error.
    std::fs::write(root.join("src/app.js"), "const x = 1;\n").unwrap();
    let stale = scan(&[]);
    assert_eq!((code(&stale), issues(&stale)), (0, 0));
    assert_eq!(json(&stale)["baseline"]["unmatched"], found);
    let out = run(&["scan"], root);
    assert!(
        stdout(&out).contains(&format!("{found} entries match no issue now")),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("--write-baseline sonda-baseline.json"));
}

#[test]
fn a_baseline_that_cannot_be_read_is_an_error_not_an_empty_one() {
    let dir = project(&[
        ("app.js", "eval(x);\n"),
        ("bad.json", "{\"version\":2,\"issues\":[]}"),
        ("junk.json", "not json"),
    ]);
    let root = dir.path();
    for (args, expected) in [
        (vec!["--baseline", "bad.json"], "version 2"),
        (vec!["--baseline", "junk.json"], "not a baseline"),
        (vec!["--baseline", "missing.json"], "cannot read"),
    ] {
        let mut cmd = sonda();
        cmd.arg("scan").current_dir(root).args(&args).arg(".");
        let out = cmd.output().unwrap();
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(
            stderr(&out).contains(expected),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    // `scan.baseline` stays inside the project, and must exist.
    for (toml, expected) in [
        ("[scan]\nbaseline = \"../x.json\"\n", "inside the project"),
        ("[scan]\nbaseline = \"/etc/x.json\"\n", "inside the project"),
        ("[scan]\nbaseline = \"missing.json\"\n", "cannot read"),
    ] {
        std::fs::write(root.join("sonda.toml"), toml).unwrap();
        let out = run(&["scan"], root);
        assert_eq!(code(&out), 2, "{toml}");
        assert!(stderr(&out).contains(expected), "{toml}: {}", stderr(&out));
    }
    std::fs::write(root.join("sonda.toml"), "[scan]\nbaseline = \"bad.json\"\n").unwrap();
    assert_eq!(
        code(&run(&["scan"], root)),
        2,
        "a configured baseline is read"
    );
    // One baseline at a time, and none while uploading or writing.
    for args in [
        vec!["--baseline", "a.json", "--no-baseline"],
        vec!["--baseline", "a.json", "--write-baseline", "b.json"],
        vec!["--no-baseline", "--write-baseline", "b.json"],
        vec![
            "--baseline",
            "a.json",
            "--save-upload",
            "u.json",
            "--project",
            "p",
            "--branch",
            "b",
            "--commit",
            "ab",
        ],
    ] {
        let out = run(&[&["scan"], args.as_slice()].concat(), root);
        assert_eq!(code(&out), 2, "{args:?}");
    }
}

#[test]
fn init_writes_a_working_config_once() {
    let dir = project(&[("app.py", "x = 1\n")]);
    let config = dir.path().join("sonda.toml");
    let out = run(&["init"], dir.path());
    assert_eq!(code(&out), 0);
    let written = std::fs::read_to_string(&config).unwrap();
    assert!(written.contains("[[gate.conditions]]"));
    assert_eq!(
        code(&run(&["scan"], dir.path())),
        0,
        "the written config loads"
    );

    std::fs::write(&config, "# mine\n").unwrap();
    let again = run(&["init"], dir.path());
    assert_eq!(code(&again), 2);
    assert!(stderr(&again).contains("already exists"));
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        "# mine\n",
        "not overwritten"
    );

    assert_eq!(code(&run(&["init", "--force"], dir.path())), 0);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), written);
}

/// The library's events have the target `sonda_core`, not `sonda`; `-v` must
/// still show them.
#[test]
fn verbose_shows_the_librarys_log_events() {
    let dir = project(&[("a.py", "x = 1\n")]);
    let out = run(&["-v", "scan"], dir.path());
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stderr(&out).contains("compiled rules"), "{}", stderr(&out));
}

#[test]
fn rules_command_lists_every_rule() {
    let text = stdout(&sonda().arg("rules").output().unwrap());
    assert!(text.lines().count() >= 30);
    assert!(text.lines().any(|l| l.starts_with("js/no-eval ")));
    let md = stdout(
        &sonda()
            .args(["rules", "--format", "markdown"])
            .output()
            .unwrap(),
    );
    assert!(md.starts_with("# Rules"));
    assert!(md.contains("Noncompliant:"));
}

#[test]
fn worker_isolation_does_not_change_the_report() {
    let shared = "function shared(a, b) {\n  if (a == b) { return a + b; }\n  for (let i = 0; i < a; i++) { b += i * 2; }\n  return b - a;\n}\n";
    let dir = project(&[
        ("src/a.js", &format!("var x = 1;\n{shared}")),
        ("src/b.js", &format!("{shared}eval(y);\n")),
        ("tool.py", "def f(a=[]):\n    return a  # TODO\n"),
        ("broken.py", "def (:\n"),
        ("Main.java", "class Main { void f() { System.exit(1); } }\n"),
        (
            "sonda.toml",
            "[duplication]\nmin_tokens = 20\nmin_lines = 3\n",
        ),
    ]);
    std::fs::write(dir.path().join("latin1.py"), b"x = '\xff'\n").unwrap();
    let isolated = run(&["scan", "--no-gate", "-f", "json"], dir.path());
    let in_process = run(
        &["scan", "--no-gate", "-f", "json", "--no-isolation"],
        dir.path(),
    );
    assert_eq!(code(&isolated), 0, "{}", stderr(&isolated));
    let report = json(&isolated);
    assert!(!report["duplications"].as_array().unwrap().is_empty());
    assert!(report["warnings"].as_array().unwrap().len() >= 2);
    assert_eq!(stdout(&isolated), stdout(&in_process));
}

/// ADR-0003: a parser crash loses only the file being parsed. Debug builds
/// abort a worker on a file containing `SONDA_TEST_WORKER_ABORT`.
#[cfg(debug_assertions)]
#[test]
fn a_parser_crash_loses_only_that_file() {
    let marker = "SONDA_ABORT_MARKER_42";
    // The crashing file comes first; with one worker, every later file
    // needs the restarted worker.
    let dir = project(&[
        ("a-crash.py", &format!("x = '{marker}'\n")),
        ("b.js", "eval(x);\n"),
        ("c.js", "var y = 1;\n"),
    ]);
    let out = sonda()
        .args(["scan", "--no-gate", "-f", "json", "--jobs", "1"])
        .arg(dir.path())
        .env("SONDA_TEST_WORKER_ABORT", marker)
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report = json(&out);
    let rules: Vec<&str> = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["rule"].as_str().unwrap())
        .collect();
    assert_eq!(
        rules,
        ["js/no-eval", "js/no-var"],
        "the other files are analyzed"
    );
    let warnings = report["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .starts_with("a-crash.py: skipped, the parser crashed"),
        "{warnings:?}"
    );
}

/// ADR-0004: inside the sandbox a worker cannot read files, connect to the
/// network or run programs. Debug builds make a worker try all three on a
/// file containing `SONDA_TEST_WORKER_ESCAPE`.
#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
#[test]
fn sandboxed_workers_cannot_escape() {
    let marker = "SONDA_ESCAPE_MARKER_7";
    // Connecting succeeds as soon as the listener exists; no accept needed.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let dir = project(&[("escape.py", &format!("x = '{marker}'\n"))]);
    let scan = |sandbox: &str| {
        sonda()
            .args([
                "scan",
                "--no-gate",
                "-f",
                "json",
                "--jobs",
                "1",
                "--sandbox",
                sandbox,
            ])
            .arg(dir.path())
            .env("SONDA_TEST_WORKER_ESCAPE", marker)
            .env("SONDA_TEST_WORKER_ESCAPE_PORT", &port)
            .output()
            .unwrap()
    };
    let warning = |out: &Output| {
        assert_eq!(code(out), 0, "{}", stderr(out));
        json(out)["warnings"][0].as_str().unwrap().to_string()
    };

    // The seam works: without a sandbox every attempt succeeds.
    assert_eq!(
        warning(&scan("off")),
        "escape.py: skipped, escape attempt: read=true connect=true exec=true"
    );
    // `require` fails the run unless the worker is fully sandboxed.
    let locked = warning(&scan("require"));
    assert!(
        locked == "escape.py: skipped, escape attempt: read=false connect=false exec=false"
            || locked.contains("killed by the sandbox"),
        "{locked}"
    );
}

/// Regression: verbose logs printed a file name's raw escape sequence to
/// the terminal (tracing-subscriber does not escape `%`-formatted values).
#[cfg(unix)]
#[test]
fn logs_escape_control_characters_from_the_repository() {
    let dir = tempfile::tempdir().unwrap();
    // Invalid UTF-8 content makes the file name appear in a debug log.
    std::fs::write(dir.path().join("evil\x1b[2J.py"), b"x = '\xff'\n").unwrap();

    let out = run(&["scan", "--no-gate", "-vv"], dir.path());
    assert_eq!(code(&out), 0);
    let stderr = stderr(&out);
    assert!(stderr.contains("evil\\u{1b}[2J.py"), "{stderr}");
    assert!(!stderr.contains('\x1b'), "raw escape in logs");
    assert!(!out.stdout.contains(&0x1b), "raw escape in report");
}

// ------------------------------------------------------------------ upload

/// What the fake server received.
struct Request {
    head: String,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

/// An HTTP server on localhost that answers one request with `status` and
/// `reply`, then hands back what it received.
fn fake_server(
    status: &'static str,
    reply: &'static str,
) -> (String, std::thread::JoinHandle<Request>) {
    let (url, handle) = fake_server_seq(vec![(status, reply)]);
    let one = std::thread::spawn(move || handle.join().unwrap().remove(0));
    (url, one)
}

/// As `fake_server`, answering one request per reply, in order.
fn fake_server_seq(
    replies: Vec<(&'static str, &'static str)>,
) -> (String, std::thread::JoinHandle<Vec<Request>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let mut received = Vec::new();
        for (status, reply) in replies {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            let request = Request {
                head,
                body: Vec::new(),
            };
            // A GET has no body.
            let len: usize = request
                .header("content-length")
                .map_or(0, |l| l.parse().unwrap());
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            received.push(Request { body, ..request });
        }
        received
    });
    (url, handle)
}

/// The JSON upload in a request's gzipped body.
fn uploaded(request: &Request) -> Value {
    let mut json = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&request.body[..]),
        &mut json,
    )
    .unwrap();
    serde_json::from_slice(&json).unwrap()
}

/// A server without rule profiles (ADR-0018), as before them.
const NO_PROFILES: (&str, &str) = ("404 Not Found", r#"{"error":"not found"}"#);

/// A scanned project and its JSON report, kept outside the project.
fn scanned(files: &[(&str, &str)]) -> (TempDir, TempDir) {
    let dir = project(files);
    let out = tempfile::tempdir().unwrap();
    let report = out.path().join("report.json");
    let status = sonda()
        .args(["scan", "--no-gate", "-f", "json", "-o"])
        .arg(&report)
        .arg(dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    (dir, out)
}

fn upload(dir: &Path, out: &Path, server: &str) -> Command {
    upload_commit(dir, out, server, "0123abc")
}

fn upload_commit(dir: &Path, out: &Path, server: &str, commit: &str) -> Command {
    let mut cmd = sonda();
    cmd.args([
        "upload",
        "--project",
        "payments",
        "--branch",
        "main",
        "--commit",
        commit,
    ])
    .arg("--server")
    .arg(server)
    .arg("--root")
    .arg(dir)
    .arg(out.join("report.json"))
    .env("SONDA_TOKEN", "s3cret")
    .env_remove("SONDA_TOKEN_FILE")
    .env_remove("SONDA_SERVER");
    // The fake server is on localhost; never route through a proxy.
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn upload_sends_the_report_and_sources() {
    let (dir, out) = scanned(&[("src/app.js", "var x = 1;\n")]);
    let (url, server) = fake_server(
        "201 Created",
        r#"{"analysis_id":7,"issues":{"open":1,"new":1,"reopened":0,"fixed":2}}"#,
    );
    let result = upload(dir.path(), out.path(), &url)
        .args(["--project-version", "2.3.0"])
        .output()
        .unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert!(
        stderr(&result).contains("uploaded 1 files for payments/main to http://127.0.0.1:"),
        "{}",
        stderr(&result)
    );
    assert!(
        stderr(&result).contains(": 1 open issues (1 new, 2 fixed)"),
        "{}",
        stderr(&result)
    );

    let request = server.join().unwrap();
    assert!(
        request.head.starts_with("POST /api/analyses HTTP/1.1"),
        "{}",
        request.head
    );
    assert_eq!(request.header("authorization"), Some("Bearer s3cret"));
    assert_eq!(request.header("content-encoding"), Some("gzip"));
    let mut json = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&request.body[..]),
        &mut json,
    )
    .unwrap();
    let body: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(body["project"], "payments");
    assert_eq!(body["branch"], "main");
    assert_eq!(body["commit"], "0123abc");
    assert_eq!(body["version"], "2.3.0");
    let report: Value =
        serde_json::from_slice(&std::fs::read(out.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(body["report"], report);
    assert_eq!(body["sources"][0]["path"], "src/app.js");
    assert_eq!(body["sources"][0]["content"], "var x = 1;\n");
}

#[test]
fn upload_sends_the_commit_subject_from_git() {
    let (dir, out) = scanned(&[("app.js", "var x = 1;\n")]);
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "t@example.com"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "."]);
    git(
        root,
        &[
            "commit",
            "-qm",
            "Fix refunds rounding\n\nThe body isn't sent.",
        ],
    );
    let head = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head = String::from_utf8(head.stdout).unwrap();
    let (url, server) = fake_server("201 Created", "{}");
    let result = upload_commit(root, out.path(), &url, head.trim())
        .output()
        .unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    let request = server.join().unwrap();
    let mut json = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&request.body[..]),
        &mut json,
    )
    .unwrap();
    let body: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(body["commit_message"], "Fix refunds rounding");
}

/// `sonda scan --upload` of `dir` to `server`.
fn scan_upload(dir: &Path, server: &str) -> Command {
    let mut cmd = sonda();
    cmd.args(["scan", "--upload", "--server"])
        .arg(server)
        .args([
            "--project",
            "payments",
            "--branch",
            "main",
            "--commit",
            "0123abc",
        ])
        .arg(dir)
        .env("SONDA_TOKEN", "s3cret")
        .env_remove("SONDA_TOKEN_FILE");
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn scan_save_upload_writes_what_upload_would_send_without_a_server() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("sonda-upload.json.gz");
    // No server, no token: none is needed (ADR-0028).
    let result = sonda()
        .args(["scan", "--no-gate", "-f", "text", "--save-upload"])
        .arg(&file)
        .args(["--project", "payments", "--branch", "fix/login"])
        .args(["--commit", "0123abc"])
        .arg(dir.path())
        .env_remove("SONDA_TOKEN")
        .env_remove("SONDA_SERVER")
        .env_remove("GITHUB_ACTIONS")
        .output()
        .unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert!(
        stderr(&result).contains("saved the upload of 1 files for payments"),
        "{}",
        stderr(&result)
    );
    let mut json = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&std::fs::read(&file).unwrap()[..]),
        &mut json,
    )
    .unwrap();
    let body: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        (&body["project"], &body["branch"], &body["commit"]),
        (&json!("payments"), &json!("fix/login"), &json!("0123abc"))
    );
    // The full JSON report, whatever this run printed, and its sources.
    assert_eq!(body["report"]["tool"], "sonda");
    assert_eq!(body["sources"][0]["path"], "app.js");
    assert!(body["scan_duration_ms"].is_u64());
}

#[test]
fn scan_save_upload_needs_what_upload_needs_and_not_both() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("u.json.gz");
    let missing = sonda()
        .args(["scan", "--save-upload"])
        .arg(&file)
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&missing), 2, "{}", stderr(&missing));
    assert!(
        stderr(&missing).contains("--project"),
        "{}",
        stderr(&missing)
    );
    let both = sonda()
        .args(["scan", "--upload", "--save-upload"])
        .arg(&file)
        .args(["--project", "p", "--branch", "b", "--commit", "0123abc"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(code(&both), 2, "{}", stderr(&both));
    assert!(
        stderr(&both).contains("cannot be used with"),
        "{}",
        stderr(&both)
    );
    assert!(!file.exists());
}

/// What `scan --save-upload` wrote for `dir`, as JSON, with `edit` applied,
/// gzipped again into `out/saved.json.gz`.
fn saved_upload(dir: &Path, out: &Path, edit: impl FnOnce(&mut Value)) -> std::path::PathBuf {
    let file = out.join("saved.json.gz");
    let status = sonda()
        .args(["scan", "--no-gate", "-f", "json", "-o"])
        .arg(out.join("report.json"))
        .arg("--save-upload")
        .arg(&file)
        .args(["--project", "payments", "--branch", "fix/login"])
        .args(["--commit", "0123abc"])
        .arg(dir)
        .env_remove("GITHUB_ACTIONS")
        .status()
        .unwrap();
    assert!(status.success());
    let mut json = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(&std::fs::read(&file).unwrap()[..]),
        &mut json,
    )
    .unwrap();
    let mut body: Value = serde_json::from_slice(&json).unwrap();
    edit(&mut body);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, body.to_string().as_bytes()).unwrap();
    std::fs::write(&file, gz.finish().unwrap()).unwrap();
    file
}

/// `sonda upload --saved FILE` as a workflow_run job runs it (ADR-0028).
fn upload_saved(file: &Path, server: &str) -> Command {
    let mut cmd = sonda();
    cmd.args(["upload", "--saved"])
        .arg(file)
        .args(["--server", server, "--project", "payments"])
        .args(["--branch", "fix/login", "--commit", &"c".repeat(40)])
        .args(["--pull-request", "12", "--pull-request-base", "main"])
        .args(["--pull-request-head-sha", &"C".repeat(40)])
        .args(["--repository", "acme/payments"])
        .env("SONDA_TOKEN", "s3cret")
        .env_remove("SONDA_TOKEN_FILE")
        .env_remove("SONDA_SERVER")
        .env_remove("GITHUB_ACTIONS");
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn upload_saved_sends_the_file_with_its_own_pull_request_not_the_files() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let out = tempfile::tempdir().unwrap();
    // The file comes from the pull request's CI: whatever it claims is
    // replaced by what the uploading workflow says.
    let file = saved_upload(dir.path(), out.path(), |body| {
        body["project"] = json!("someone-elses");
        body["version"] = json!("9.9.9");
        body["pull_request"] = json!({
            "number": 999, "base": "evil", "head": "x",
            "head_sha": "e".repeat(40), "repository": "someone/else",
        });
    });
    let (url, server) = fake_server(
        "201 Created",
        r#"{"analysis_id":7,"issues":{"open":1,"new":1,"reopened":0,"fixed":0}}"#,
    );
    let result = upload_saved(&file, &url).output().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert!(
        stderr(&result).contains("uploaded 1 files for payments/pull request #12"),
        "{}",
        stderr(&result)
    );
    let body = uploaded(&server.join().unwrap());
    assert_eq!(
        (&body["project"], &body["branch"], &body["commit"]),
        (
            &json!("payments"),
            &json!("fix/login"),
            &json!("c".repeat(40))
        )
    );
    assert_eq!(
        body["pull_request"],
        json!({
            "number": 12, "base": "main", "head": "fix/login",
            "head_sha": "c".repeat(40), "repository": "acme/payments",
        })
    );
    assert!(body.get("version").is_none(), "{}", body["version"]);
    // The rest as scanned.
    assert_eq!(body["report"]["tool"], "sonda");
    assert_eq!(body["sources"][0]["path"], "app.js");
}

#[test]
fn upload_saved_refuses_what_save_upload_didnt_write() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let out = tempfile::tempdir().unwrap();
    let unknown = saved_upload(dir.path(), out.path(), |body| {
        body["token"] = json!("steal me");
    });
    let result = upload_saved(&unknown, "http://127.0.0.1:9")
        .output()
        .unwrap();
    assert_eq!(code(&result), 2, "{}", stderr(&result));
    assert!(
        stderr(&result).contains(r#"a field "token" sonda doesn't write"#),
        "{}",
        stderr(&result)
    );
    let plain = out.path().join("plain.json");
    std::fs::write(&plain, "{}").unwrap();
    let result = upload_saved(&plain, "http://127.0.0.1:9").output().unwrap();
    assert!(
        stderr(&result).contains("isn't gzip"),
        "{}",
        stderr(&result)
    );
    // A report or --saved, never both.
    let both = sonda()
        .args(["upload", "report.json", "--saved"])
        .arg(&plain)
        .args(["--server", "http://127.0.0.1:9", "--project", "p"])
        .args(["--branch", "b", "--commit", "0123abc"])
        .output()
        .unwrap();
    assert!(
        stderr(&both).contains("cannot be used with"),
        "{}",
        stderr(&both)
    );
}

#[test]
fn scan_upload_sends_the_full_report_and_how_long_the_scan_took() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let (url, server) = fake_server_seq(vec![
        NO_PROFILES,
        (
            "201 Created",
            r#"{"analysis_id":7,"issues":{"open":1,"new":1,"reopened":0,"fixed":0}}"#,
        ),
    ]);
    let result = scan_upload(dir.path(), &url)
        .args(["-f", "text", "--no-gate"])
        .output()
        .unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    // Its own report is the text one it was asked for.
    assert!(
        stdout(&result).contains("Quality gate"),
        "{}",
        stdout(&result)
    );
    assert!(stderr(&result).contains("uploaded 1 files for payments/main"));
    assert!(
        stderr(&result).contains("has no rule profiles; scanning with sonda.toml alone"),
        "{}",
        stderr(&result)
    );
    let requests = server.join().unwrap();
    let body = uploaded(&requests[1]);
    assert!(body["report"].get("rule_profile").is_none());
    // The server gets the full JSON report, and the duration beside it.
    assert_eq!(body["report"]["tool"], "sonda");
    assert!(body["report"].get("scan_duration_ms").is_none());
    assert!(
        body["scan_duration_ms"].is_u64(),
        "{}",
        body["scan_duration_ms"]
    );
    assert_eq!(body["sources"][0]["path"], "app.js");
}

#[test]
fn upload_exits_on_the_servers_gate() {
    let failed = r#"{"analysis_id":7,"gate":{"passed":false,"state":"failed","failing":["New vulnerabilities > 0"]}}"#;
    let (dir, out) = scanned(&[("app.js", "var x = 1;\n")]);
    let (url, server) = fake_server("201 Created", failed);
    let result = upload(dir.path(), out.path(), &url).output().unwrap();
    server.join().unwrap();
    assert_eq!(code(&result), 1, "{}", stderr(&result));
    assert!(
        stderr(&result).contains(
            "quality gate on the server, reviews included: FAILED (New vulnerabilities > 0)"
        ),
        "{}",
        stderr(&result)
    );

    let (url, server) = fake_server("201 Created", failed);
    let result = upload(dir.path(), out.path(), &url)
        .arg("--no-gate")
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
}

#[test]
fn scan_upload_follows_the_servers_gate_over_its_own() {
    // eval fails the local gate; a review on the server has accepted it.
    let dir = project(&[("app.js", "eval(input);\n")]);
    let passed = r#"{"analysis_id":7,"gate":{"passed":true,"state":"passed","failing":[]}}"#;
    let (url, server) = fake_server_seq(vec![NO_PROFILES, ("201 Created", passed)]);
    let result = scan_upload(dir.path(), &url).output().unwrap();
    server.join().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert!(
        stderr(&result).contains("quality gate on the server, reviews included: PASSED"),
        "{}",
        stderr(&result)
    );

    // A server that sends no gate leaves the local one deciding.
    let (url, server) = fake_server_seq(vec![NO_PROFILES, ("201 Created", r#"{"analysis_id":7}"#)]);
    let result = scan_upload(dir.path(), &url).output().unwrap();
    server.join().unwrap();
    assert_eq!(code(&result), 1, "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("on the server"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn scan_upload_applies_the_servers_rule_profile() {
    // ADR-0018: where the server sets a rule, it wins over sonda.toml.
    let toml = "[rules]\ndisabled = [\"js/no-var\"]\n";
    let dir = project(&[
        (
            "app.js",
            "var x = 1;\neval(x);\nlet y = 2;\nconsole.log(y);\n",
        ),
        ("sonda.toml", toml),
    ]);
    let profile = r#"{"profile":"Strict","revision":"3.7.1","rules":[
        {"rule":"js/no-var","on":true},
        {"rule":"js/no-eval","on":false},
        {"rule":"js/prefer-const","on":true,"severity":"blocker"},
        {"rule":"js/from-a-newer-server","on":false}]}"#;
    let (url, server) = fake_server_seq(vec![
        ("200 OK", profile),
        (
            "201 Created",
            r#"{"analysis_id":7,"issues":{"open":3,"new":0,"reopened":0,"fixed":0,"set_aside":1}}"#,
        ),
    ]);
    let result = scan_upload(dir.path(), &url)
        .args(["--no-gate", "-f", "json"])
        .output()
        .unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    let err = stderr(&result);
    assert!(
        err.contains(r#"rule profile "Strict": 4 rules set on the server"#),
        "{err}"
    );
    assert!(
        err.contains("(0 new, 0 fixed, 1 set aside: their rules didn't run)"),
        "{err}"
    );
    assert!(
        err.contains(
            "skipped rules this sonda doesn't know (the server is newer): js/from-a-newer-server"
        ),
        "{err}"
    );
    let requests = server.join().unwrap();
    // The settings are fetched with the token, before the upload.
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/projects/payments/rule-profile HTTP/1.1"),
        "{}",
        requests[0].head
    );
    assert_eq!(requests[0].header("authorization"), Some("Bearer s3cret"));
    let body = uploaded(&requests[1]);
    let issues: Vec<(String, String)> = body["report"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["rule"].as_str().unwrap().to_string(),
                i["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        issues.contains(&("js/no-var".into(), "minor".into())),
        "{issues:?}"
    );
    assert!(
        issues.contains(&("js/prefer-const".into(), "blocker".into())),
        "{issues:?}"
    );
    assert!(!issues.iter().any(|(r, _)| r == "js/no-eval"), "{issues:?}");
    assert_eq!(
        body["report"]["rule_profile"],
        serde_json::json!({ "name": "Strict", "revision": "3.7.1" })
    );
    // The repository's own settings, for the server to show beside its own.
    assert_eq!(
        body["report"]["rule_settings"]["disabled"],
        serde_json::json!(["js/no-var"])
    );
    // The local report says the same as the uploaded one.
    let local: Value = serde_json::from_str(&stdout(&result)).unwrap();
    assert_eq!(local["rule_profile"]["name"], "Strict");
}

#[test]
fn scan_upload_fails_before_scanning_without_the_rule_settings() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    for (status, reply, expected) in [
        (
            "500 Internal Server Error",
            r#"{"error":"down"}"#,
            "answered 500",
        ),
        (
            "403 Forbidden",
            r#"{"error":"this token reads project \"shop\"'s settings only"}"#,
            "answered 403",
        ),
        ("200 OK", r#"{"profile":"x"}"#, "reading the rule settings"),
    ] {
        let (url, server) = fake_server_seq(vec![(status, reply)]);
        let result = scan_upload(dir.path(), &url).output().unwrap();
        // Only the one request: nothing was scanned or uploaded.
        assert_eq!(server.join().unwrap().len(), 1);
        assert_eq!(code(&result), 2, "{}", stderr(&result));
        assert!(stderr(&result).contains(expected), "{}", stderr(&result));
        assert!(stdout(&result).is_empty(), "nothing was scanned");
    }
}

#[test]
fn scan_upload_checks_the_server_before_scanning() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let out = sonda()
        .args(["scan", "--upload", "--server", "http://example.com"])
        .args([
            "--project",
            "payments",
            "--branch",
            "main",
            "--commit",
            "0123abc",
        ])
        .arg(dir.path())
        .env("SONDA_TOKEN", "s3cret")
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("plain http"), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "nothing was scanned");
    // SONDA_SERVER alone doesn't make a scan upload.
    let out = sonda()
        .args(["scan", "--no-gate"])
        .arg(dir.path())
        .env("SONDA_SERVER", "http://example.com")
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", stderr(&out));
}

#[test]
fn upload_reports_the_servers_refusal() {
    let (dir, out) = scanned(&[("a.js", "var x;\n")]);
    let (url, server) = fake_server("401 Unauthorized", r#"{"error":"bad token"}"#);
    let result = upload(dir.path(), out.path(), &url).output().unwrap();
    server.join().unwrap();
    assert_eq!(code(&result), 2);
    assert!(stderr(&result).contains("401"), "{}", stderr(&result));
    assert!(stderr(&result).contains("bad token"), "{}", stderr(&result));
}

/// These fail before connecting: nothing listens on the URL they get.
#[test]
fn upload_refuses_before_sending_anything() {
    let nowhere = "http://127.0.0.1:9";
    let (dir, out) = scanned(&[("a.js", "var x;\n")]);

    std::fs::write(dir.path().join("a.js"), "var y;\n").unwrap();
    let changed = stderr(&upload(dir.path(), out.path(), nowhere).output().unwrap());
    assert!(changed.contains("changed since the scan"), "{changed}");

    let insecure = stderr(
        &upload(dir.path(), out.path(), "http://example.com")
            .output()
            .unwrap(),
    );
    assert!(insecure.contains("plain http"), "{insecure}");

    let no_token = upload(dir.path(), out.path(), nowhere)
        .env_remove("SONDA_TOKEN")
        .output()
        .unwrap();
    assert_eq!(code(&no_token), 2);
    assert!(
        stderr(&no_token).contains("SONDA_TOKEN"),
        "{}",
        stderr(&no_token)
    );

    // SONDA_TOKEN_FILE works like --token-file, and never alongside SONDA_TOKEN.
    let token_file = out.path().join("token");
    std::fs::write(&token_file, "s3cret\n").unwrap();
    let both = stderr(
        &upload(dir.path(), out.path(), nowhere)
            .env("SONDA_TOKEN_FILE", &token_file)
            .output()
            .unwrap(),
    );
    assert!(both.contains("not both"), "{both}");
    let from_file = stderr(
        &upload(dir.path(), out.path(), nowhere)
            .env_remove("SONDA_TOKEN")
            .env("SONDA_TOKEN_FILE", &token_file)
            .output()
            .unwrap(),
    );
    assert!(
        !from_file.contains("token"),
        "the token was read: {from_file}"
    );

    let report = out.path().join("report.json");
    let text = std::fs::read_to_string(&report).unwrap();
    std::fs::write(&report, text.replace("\"a.js\"", "\"../a.js\"")).unwrap();
    let unsafe_path = stderr(&upload(dir.path(), out.path(), nowhere).output().unwrap());
    assert!(unsafe_path.contains("unsafe path"), "{unsafe_path}");
}

/// A GitHub Actions `pull_request` event for pull request 12 of acme/shop,
/// from `head_repo`.
fn pull_request_event(dir: &Path, head_repo: &str) -> std::path::PathBuf {
    let path = dir.join("event.json");
    let event = serde_json::json!({"pull_request": {
        "number": 12,
        "base": {"ref": "main", "repo": {"full_name": "acme/shop"}},
        "head": {"ref": "fix/login", "sha": "b".repeat(40), "repo": {"full_name": head_repo}},
    }});
    std::fs::write(&path, event.to_string()).unwrap();
    path
}

#[test]
fn scan_upload_sends_a_pull_request_and_falls_back_on_an_older_server() {
    // ADR-0021.
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let older = (
        "400 Bad Request",
        r#"{"error":"the body is not a sonda upload: unknown field `pull_request`"}"#,
    );
    let (url, server) = fake_server_seq(vec![
        NO_PROFILES,
        older,
        ("201 Created", r#"{"analysis_id":7}"#),
    ]);
    let result = scan_upload(dir.path(), &url)
        .args(["--pull-request", "7", "--pull-request-base", "develop"])
        .output()
        .unwrap();
    let requests = server.join().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert_eq!(
        uploaded(&requests[1])["pull_request"],
        serde_json::json!({"number": 7, "base": "develop", "head": "main"})
    );
    // The older server gets the branch, as before pull requests.
    assert!(uploaded(&requests[2]).get("pull_request").is_none());
    assert!(
        stderr(&result)
            .contains("doesn't know pull requests yet; uploading to branch main instead"),
        "{}",
        stderr(&result)
    );

    // Both options, or neither.
    let result = scan_upload(dir.path(), "http://127.0.0.1:9")
        .args(["--pull-request", "7"])
        .output()
        .unwrap();
    assert_eq!(code(&result), 2, "{}", stderr(&result));
}

#[test]
fn scan_upload_reads_github_pull_requests_and_skips_forks() {
    let dir = project(&[("app.js", "var x = 1;\n")]);
    let events = tempfile::tempdir().unwrap();
    let github = |cmd: &mut Command, event: &Path| {
        cmd.env("GITHUB_ACTIONS", "true")
            .env("GITHUB_EVENT_NAME", "pull_request")
            .env("GITHUB_EVENT_PATH", event);
    };

    let own = pull_request_event(events.path(), "acme/shop");
    let (url, server) = fake_server_seq(vec![NO_PROFILES, ("201 Created", r#"{"analysis_id":7}"#)]);
    let mut cmd = scan_upload(dir.path(), &url);
    github(&mut cmd, &own);
    let result = cmd.output().unwrap();
    let requests = server.join().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert_eq!(
        uploaded(&requests[1])["pull_request"],
        serde_json::json!({
            "number": 12, "base": "main", "head": "fix/login",
            "head_sha": "b".repeat(40), "repository": "acme/shop",
        })
    );
    assert!(
        stderr(&result).contains("for payments/pull request #12"),
        "{}",
        stderr(&result)
    );

    // A fork's: scanned, not uploaded. Nothing listens on this port.
    let fork = pull_request_event(events.path(), "someone/shop");
    let mut cmd = scan_upload(dir.path(), "http://127.0.0.1:9");
    github(&mut cmd, &fork);
    let result = cmd.output().unwrap();
    assert_eq!(code(&result), 0, "{}", stderr(&result));
    assert!(
        stderr(&result).contains("pull request #12 comes from a fork"),
        "{}",
        stderr(&result)
    );
}
