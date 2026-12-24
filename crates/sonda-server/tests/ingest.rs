//! `POST /api/analyses`: auth, validation, and issue tracking across
//! analyses. Upload bodies are built by sonda-core exactly as `sonda upload`
//! builds them: scan a project, render the JSON report, `upload::prepare`.
//! Database tests skip without SONDA_TEST_DATABASE_URL (see server.rs).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TOKEN, TestDb, gzip, post, state, unreachable_pool, upload, upload_json};
use serde_json::Value;
use sonda_server::{db, http};
use tower::ServiceExt;

#[tokio::test]
async fn uploads_need_the_token() {
    let app = || http::router(state(unreachable_pool()), None);
    let body = gzip(b"{}");
    for token in [None, Some("wrong"), Some(&TOKEN[1..])] {
        let (status, json) = post(app(), token, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{token:?}");
        assert_eq!(json["error"], "sign in, or send a token");
    }
}

#[tokio::test]
async fn uploads_are_counted_by_result() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let state = state(db.pool.clone());
    let metrics = state.metrics.clone();
    let app = http::router(state, None);
    let dir = tempfile::tempdir().unwrap();
    let body = upload_json(dir.path(), &[("a.js", "var x = 1;\n")], "main");
    let body = gzip(&serde_json::to_vec(&body).unwrap());
    let (status, json) = post(app.clone(), Some(TOKEN), body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    let (status, _) = post(app.clone(), Some(TOKEN), b"not gzip".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Refused before the handler: a request, not an upload.
    let (status, _) = post(app, None, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let text = metrics.encode().unwrap();
    for line in [
        r#"sonda_uploads_total{result="stored"} 1"#,
        r#"sonda_uploads_total{result="rejected"} 1"#,
        r#"sonda_uploads_total{result="failed"} 0"#,
        r#"sonda_uploads_total{result="cancelled"} 0"#,
        "sonda_upload_duration_seconds_count 1",
        r#"sonda_http_requests_total{method="POST",route="/api/analyses",status="401"} 1"#,
    ] {
        assert!(text.contains(line), "{line} not in\n{text}");
    }
}

/// PostgreSQL's `text` cannot hold a NUL byte; a source file can. The
/// upload is stored, with the byte shown as U+FFFD, instead of failing
/// whole with a 500 (seen on a real repository with one such byte).
#[tokio::test]
async fn a_source_with_a_nul_byte_is_stored() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let body = upload_json(dir.path(), &[("a.js", "const sep = \"\0\";\n")], "main");
    let (status, json) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    let content: String = sqlx::query_scalar("SELECT content FROM sources")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(content, "const sep = \"\u{FFFD}\";\n");
}

#[tokio::test]
async fn malformed_bodies_are_rejected() {
    let app = || http::router(state(unreachable_pool()), None);
    let (status, _) = post(app(), Some(TOKEN), b"not gzip".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post(app(), Some(TOKEN), gzip(b"{\"project\": 1}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let request = Request::post("/api/analyses")
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Encoding", "br")
        .body(Body::from("x"))
        .unwrap();
    let response = app().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn issues_are_tracked_across_analyses() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();

    // 1. Two issues: js/no-var and js/no-eval.
    let first = upload_json(dir.path(), &[("a.js", "var x = 1;\neval(x);\n")], "main");
    let (status, summary) = upload(&db, &first).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    assert_eq!(
        summary["issues"],
        serde_json::json!({ "open": 2, "new": 2, "reopened": 0, "fixed": 0 })
    );
    let var_id: i64 = sqlx::query_scalar("SELECT id FROM issues WHERE rule = 'js/no-var'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    // A human accepts the var issue. (The API for this comes next.)
    sqlx::query("UPDATE issues SET status = 'accepted' WHERE id = $1")
        .bind(var_id)
        .execute(&db.pool)
        .await
        .unwrap();

    // 2. eval removed, and the var line moved down: one fixed, the other
    //    kept, at its new line, still accepted.
    let second = upload_json(dir.path(), &[("a.js", "// moved\n\nvar x = 1;\n")], "main");
    let (_, summary) = upload(&db, &second).await;
    assert_eq!(
        summary["issues"],
        serde_json::json!({ "open": 1, "new": 0, "reopened": 0, "fixed": 1 })
    );
    let (line, status): (i32, String) =
        sqlx::query_as("SELECT line, status::text FROM issues WHERE id = $1")
            .bind(var_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!((line, status.as_str()), (3, "accepted"));

    // 3. eval comes back: the same issue reopens; nothing is new.
    let third = upload_json(
        dir.path(),
        &[("a.js", "// moved\n\nvar x = 1;\neval(x);\n")],
        "main",
    );
    let (_, summary) = upload(&db, &third).await;
    assert_eq!(
        summary["issues"],
        serde_json::json!({ "open": 2, "new": 0, "reopened": 1, "fixed": 0 })
    );
    let tracked: i64 = sqlx::query_scalar("SELECT count(*) FROM issues")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(tracked, 2, "reopened, not duplicated");

    // Another branch tracks its issues separately.
    let (_, summary) = upload(&db, &upload_json(dir.path(), &[], "feature/x")).await;
    assert_eq!(summary["issues"]["new"], 2);

    // Unchanged files are stored once however many analyses include them.
    let (analyses, sources): (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM analyses), (SELECT count(*) FROM sources)")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!((analyses, sources), (4, 3));
}

/// Changes a valid upload into an invalid one.
type Tamper = Box<dyn Fn(&mut Value)>;

#[tokio::test]
async fn tampered_uploads_are_rejected_and_store_nothing() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let good = upload_json(dir.path(), &[("src/a.js", "var x = 1;\n")], "main");

    let cases: Vec<(&str, Tamper)> = vec![
        (
            "does not match its sha256",
            Box::new(|b| b["sources"][0]["content"] = "var y;\n".into()),
        ),
        (
            "invalid language",
            Box::new(|b| b["report"]["files"][0]["language"] = "Java Script".into()),
        ),
        (
            "unknown rule",
            Box::new(|b| b["report"]["issues"][0]["rule"] = "js/evil".into()),
        ),
        (
            "unsafe path",
            Box::new(|b| {
                b["report"]["files"][0]["path"] = "../etc/passwd".into();
            }),
        ),
        (
            "not in the report",
            Box::new(|b| b["sources"][0]["path"] = "other.js".into()),
        ),
        (
            "which is not in the report",
            Box::new(|b| b["report"]["issues"][0]["path"] = "x.js".into()),
        ),
        (
            "invalid fingerprint",
            Box::new(|b| b["report"]["issues"][0]["fingerprint"] = "zz".into()),
        ),
        (
            "invalid project key",
            Box::new(|b| b["project"] = "../x".into()),
        ),
        (
            "report_version",
            Box::new(|b| b["report"]["report_version"] = 99.into()),
        ),
        (
            "files but",
            Box::new(|b| b["sources"] = Value::Array(vec![])),
        ),
        (
            "CODEOWNERS file is too large",
            Box::new(|b| b["codeowners"] = "x".repeat(200_000).into()),
        ),
    ];
    for (expected, tamper) in cases {
        let mut body = good.clone();
        tamper(&mut body);
        let (status, json) = upload(&db, &body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{expected}: {json}"
        );
        let error = json["error"].as_str().unwrap();
        assert!(
            error.contains(expected),
            "expected {expected:?} in {error:?}"
        );
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM projects")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn fuzzy_duplications_are_validated_and_stored() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let source: String = (1..=10).map(|i| format!("let v{i} = {i};\n")).collect();
    let base = upload_json(dir.path(), &[("a.js", &source)], "main");

    // Absent from the report stays null in storage, and [] in the API.
    let (status, summary) = upload(&db, &base).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let id = summary["analysis_id"].as_i64().unwrap();
    let stored: Option<Value> =
        sqlx::query_scalar("SELECT fuzzy_duplications FROM analyses WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(stored, None);
    let detail = common::analysis_detail(&db, id).await;
    assert_eq!(detail["fuzzyDuplications"], serde_json::json!([]));

    // A valid entry round-trips normalized, with bps as the canonical score.
    let entry = serde_json::json!({
        "level": "warning",
        "original": { "path": "a.js", "start_line": 1, "end_line": 4 },
        "copy": { "path": "a.js", "start_line": 7, "end_line": 10 },
        "similarity_bps": 8888,
        "similarity_percent": 88.88
    });
    let mut body = base.clone();
    body["report"]["fuzzy_duplications"] = serde_json::json!([entry]);
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let id = summary["analysis_id"].as_i64().unwrap();
    let detail = common::analysis_detail(&db, id).await;
    assert_eq!(
        detail["fuzzyDuplications"],
        serde_json::json!([{
            "level": "warning",
            "original": { "path": "a.js", "startLine": 1, "endLine": 4 },
            "copy": { "path": "a.js", "startLine": 7, "endLine": 10 },
            "similarityBps": 8888,
            "similarityPercent": 88.88
        }])
    );
    assert_eq!(
        detail["warnings"],
        serde_json::json!([]),
        "not diagnostic warnings"
    );

    // A present empty array is distinct from an absent field in storage.
    let mut body = base.clone();
    body["report"]["fuzzy_duplications"] = serde_json::json!([]);
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let id = summary["analysis_id"].as_i64().unwrap();
    let stored: Option<Value> =
        sqlx::query_scalar("SELECT fuzzy_duplications FROM analyses WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(stored, Some(serde_json::json!([])));

    // `metrics.lines` is only required for files a fuzzy warning references.
    let mut no_lines = base.clone();
    no_lines["report"]["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("lines");
    let (status, summary) = upload(&db, &no_lines).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let mut empty_fuzzy = no_lines.clone();
    empty_fuzzy["report"]["fuzzy_duplications"] = serde_json::json!([]);
    let (status, summary) = upload(&db, &empty_fuzzy).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let mut referenced_no_lines = no_lines.clone();
    referenced_no_lines["report"]["fuzzy_duplications"] = serde_json::json!([entry]);
    let (status, json) = upload(&db, &referenced_no_lines).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    let error = json["error"].as_str().unwrap();
    assert!(
        error.contains("no reported line count"),
        "expected a clear line-count error in {error:?}"
    );

    // Malformed entries are 422 and store nothing.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    type Case<'a> = Box<dyn Fn(&mut Value) + 'a>;
    let cases: Vec<(&str, Case<'_>)> = vec![
        (
            "must be an array",
            Box::new(|b| b["report"]["fuzzy_duplications"] = "x".into()),
        ),
        (
            "too many",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = Value::Array(vec![entry.clone(); 10_001]);
            }),
        ),
        (
            "level",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "info",
                    "original": entry["original"], "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "not in the report",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": { "path": "other.js", "start_line": 1, "end_line": 2 },
                    "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "unsafe path",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": { "path": "../a.js", "start_line": 1, "end_line": 2 },
                    "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "outside the file",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": { "path": "a.js", "start_line": 0, "end_line": 2 },
                    "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "outside the file",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": { "path": "a.js", "start_line": 5, "end_line": 4 },
                    "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "outside the file",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": { "path": "a.js", "start_line": 1, "end_line": 11 },
                    "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 88.88
                }]);
            }),
        ),
        (
            "similarity_bps",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": entry["original"], "copy": entry["copy"],
                    "similarity_bps": 10_001, "similarity_percent": 100.0
                }]);
            }),
        ),
        (
            "similarity_bps",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": entry["original"], "copy": entry["copy"],
                    "similarity_bps": -1, "similarity_percent": 0.0
                }]);
            }),
        ),
        (
            "similarity_percent",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{
                    "level": "warning",
                    "original": entry["original"], "copy": entry["copy"],
                    "similarity_bps": 8888, "similarity_percent": 90.0
                }]);
            }),
        ),
        (
            "malformed",
            Box::new(|b| {
                b["report"]["fuzzy_duplications"] = serde_json::json!([{}]);
            }),
        ),
    ];
    for (expected, tamper) in cases {
        let mut bad = base.clone();
        tamper(&mut bad);
        let (status, json) = upload(&db, &bad).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{expected}: {json}"
        );
        let error = json["error"].as_str().unwrap();
        assert!(
            error.contains(expected),
            "expected {expected:?} in {error:?}"
        );
    }
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(after, before, "rejected uploads store nothing");
}

#[tokio::test]
async fn fuzzy_measures_are_stored_in_measures_and_preserved_by_recount() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut body = upload_json(dir.path(), &[("a.js", "var x = 1;\n")], "main");
    body["report"]["measures"]["fuzzy_duplicated_lines"] = 4.0.into();
    body["report"]["measures"]["fuzzy_duplicated_lines_density"] = 25.0.into();
    body["report"]["measures"]["new_fuzzy_duplicated_lines"] = 4.0.into();
    body["report"]["measures"]["new_fuzzy_duplicated_lines_density"] = 25.0.into();
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let id = summary["analysis_id"].as_i64().unwrap();
    let detail = common::analysis_detail(&db, id).await;
    assert_eq!(detail["measures"]["overall"]["fuzzyDuplicatedLines"], 4.0);
    assert_eq!(detail["measures"]["overall"]["fuzzyDuplication"], 25.0);
    assert_eq!(detail["measures"]["newCode"]["fuzzyDuplicatedLines"], 4.0);
    assert_eq!(detail["measures"]["newCode"]["fuzzyDuplication"], 25.0);

    // Another upload to main refreshes and recounts the latest analysis.
    let mut next = upload_json(dir.path(), &[("a.js", "var x = 1;\n")], "main");
    next["report"]["measures"]["fuzzy_duplicated_lines"] = 1.0.into();
    next["report"]["measures"]["fuzzy_duplicated_lines_density"] = 5.0.into();
    next["report"]["measures"]["new_fuzzy_duplicated_lines"] = 1.0.into();
    next["report"]["measures"]["new_fuzzy_duplicated_lines_density"] = 5.0.into();
    let (status, summary) = upload(&db, &next).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let next_id = summary["analysis_id"].as_i64().unwrap();
    let detail = common::analysis_detail(&db, next_id).await;
    assert_eq!(detail["measures"]["overall"]["fuzzyDuplicatedLines"], 1.0);
    assert_eq!(detail["measures"]["overall"]["fuzzyDuplication"], 5.0);
    assert_eq!(detail["measures"]["newCode"]["fuzzyDuplicatedLines"], 1.0);
    assert_eq!(detail["measures"]["newCode"]["fuzzyDuplication"], 5.0);
}

#[tokio::test]
async fn concurrent_uploads_to_a_branch_all_land() {
    // Uploads to one branch run one at a time, and so must what each does
    // after (new code, counts): unlocked, those updated the same issues in a
    // different order from the next upload and deadlocked, failing it.
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    // Two versions of a file, overlapping: each upload fixes some issues and
    // reopens others.
    let lines = |from: usize, to: usize| -> String {
        (from..to).map(|i| format!("eval(input{i});\n")).collect()
    };
    let bodies: Vec<Value> = [lines(0, 200), lines(100, 300)]
        .iter()
        .map(|src| {
            let dir = tempfile::tempdir().unwrap();
            upload_json(dir.path(), &[("app.js", src)], "main")
        })
        .collect();
    let app = http::router(state(db.pool.clone()), None);
    let mut uploads = tokio::task::JoinSet::new();
    let mut statuses = Vec::new();
    for i in 0..64 {
        let body = gzip(&serde_json::to_vec(&bodies[i % 2]).unwrap());
        let app = app.clone();
        uploads.spawn(async move { post(app, Some(TOKEN), body).await });
        if uploads.len() == 8 {
            statuses.push(uploads.join_next().await.unwrap().unwrap());
        }
    }
    while let Some(done) = uploads.join_next().await {
        statuses.push(done.unwrap());
    }
    let failed: Vec<_> = statuses
        .iter()
        .filter(|(s, _)| *s != StatusCode::CREATED)
        .collect();
    assert!(
        failed.is_empty(),
        "{} of 64 failed: {:?}",
        failed.len(),
        failed.first()
    );
    // The latest analysis's counts are the last upload's issues: 200.
    let open: i64 = sqlx::query_scalar(
        "SELECT (measures->>'issues')::float8::bigint FROM analyses ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(open, 200);
}
