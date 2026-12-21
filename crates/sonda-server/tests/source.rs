//! `GET /api/analyses/{id}/source`: a stored file's bounded line range,
//! highlighted, with no filesystem access. Database tests skip without
//! SONDA_TEST_DATABASE_URL (see server.rs).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TOKEN, TestDb, state_with, upload, upload_json_for};
use serde_json::{Value, json};
use sonda_server::{db, http};
use tower::ServiceExt;

async fn get(app: &axum::Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn source_ranges_are_highlighted_bounded_and_clamped() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let app = http::router(state_with(db.pool.clone(), true), None);
    let dir = tempfile::tempdir().unwrap();
    let long: String = (1..=600).map(|i| format!("let v{i} = {i};\n")).collect();
    let mut body = upload_json_for(dir.path(), &[("src/a.js", &long)], "shop", "main");
    // An unknown language is stored and shown plain, without highlighting.
    body["report"]["files"][0]["language"] = json!("cobol");
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let id = summary["analysis_id"].as_i64().unwrap();

    // The source route follows the read auth (reads require auth here).
    let url = format!("/api/analyses/{id}/source?path=src/a.js&start=1&end=2");
    assert_eq!(get(&app, &url, None).await.0, StatusCode::UNAUTHORIZED);
    let (status, range) = get(&app, &url, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{range}");
    assert_eq!(range["path"], "src/a.js");
    assert_eq!(range["language"], "cobol");
    assert_eq!(
        (&range["startLine"], &range["endLine"]),
        (&json!(1), &json!(2))
    );
    assert_eq!(range["truncated"], false);
    let lines = range["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["number"], 1);
    assert_eq!(
        lines[0]["tokens"],
        json!([{ "text": "let v1 = 1;", "role": "plain" }])
    );

    // A known language uses the server lexer.
    let dir2 = tempfile::tempdir().unwrap();
    let js = "let a = 1;\nif (a) {\n  a++;\n}\n";
    let body = upload_json_for(dir2.path(), &[("a.js", js)], "shop", "main");
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let js_id = summary["analysis_id"].as_i64().unwrap();
    let (status, range) = get(
        &app,
        &format!("/api/analyses/{js_id}/source?path=a.js&start=1&end=3"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{range}");
    assert_eq!(range["language"], "javascript");
    assert_eq!(range["lines"].as_array().unwrap().len(), 3);
    let tokens = range["lines"][0]["tokens"].as_array().unwrap();
    assert!(
        tokens
            .iter()
            .any(|t| t["text"] == "let" && t["role"] == "keyword"),
        "{tokens:?}"
    );

    // The range is capped at 500 lines and clamped to the file's length.
    let (status, capped) = get(
        &app,
        &format!("/api/analyses/{id}/source?path=src/a.js&start=1&end=600"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{capped}");
    assert_eq!(capped["lines"].as_array().unwrap().len(), 500);
    assert_eq!(
        (&capped["startLine"], &capped["endLine"]),
        (&json!(1), &json!(500))
    );
    assert_eq!(capped["truncated"], true);

    let (_, tail) = get(
        &app,
        &format!("/api/analyses/{id}/source?path=src/a.js&start=550&end=650"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(tail["lines"].as_array().unwrap().len(), 51);
    assert_eq!(
        (&tail["startLine"], &tail["endLine"]),
        (&json!(550), &json!(600))
    );
    assert_eq!(tail["truncated"], true);

    let (_, past) = get(
        &app,
        &format!("/api/analyses/{id}/source?path=src/a.js&start=700&end=710"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(past["lines"], json!([]));
    assert_eq!(past["truncated"], true);

    // Invalid ranges are 400; missing analyses or files are 404.
    for path in [
        format!("/api/analyses/{id}/source?path=src/a.js&start=0&end=2"),
        format!("/api/analyses/{id}/source?path=src/a.js&start=3&end=2"),
        format!("/api/analyses/{id}/source?path=src/a.js&start=1"),
        format!("/api/analyses/{id}/source?path=src/a.js&start=1&end=2&bogus=1"),
    ] {
        assert_eq!(
            get(&app, &path, Some(TOKEN)).await.0,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    for path in [
        format!("/api/analyses/{id}/source?path=nope.js&start=1&end=2"),
        "/api/analyses/999999/source?path=a.js&start=1&end=2".to_string(),
    ] {
        assert_eq!(
            get(&app, &path, Some(TOKEN)).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}
