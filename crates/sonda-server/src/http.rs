//! Interface: the HTTP routes. The API lives under `/api`; every other path
//! serves the web app, when one is configured.

use crate::api::{ApiError, Caller};
use crate::config::Token;
use crate::users::{self, User};
use crate::{
    analyses, api, components, coverage, db, deleted_projects, dependencies, drill, gates,
    github_app, ingest, issues, new_code, observability, overview, profiles, project_settings,
    projects, quality_gates, review, rule_settings, rules, security, session, source, throttle,
    tokens,
};
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::timeout::TimeoutLayer;

#[derive(Clone)]
pub struct State {
    pub pool: sqlx::PgPool,
    /// The shared `SONDA_TOKEN`, when set; users' tokens are in the
    /// database (ADR-0012).
    pub token: Option<Arc<Token>>,
    /// True unless the server listens on loopback only (see `api::require_read`).
    pub reads_require_auth: bool,
    /// Request counts and durations (ADR-0019), served on the metrics
    /// listener, never on this router.
    pub metrics: Arc<observability::Metrics>,
    /// The GitHub App that decorates pull requests (ADR-0021), if any:
    /// configured, or created from the web app (ADR-0024).
    pub github: Arc<crate::github_app::Connection>,
    /// The session cookie: `Secure` unless SONDA_PLAIN_HTTP.
    pub cookie: session::Cookie,
    /// A newer release than this server, once the update check found one
    /// (ADR-0035).
    pub latest_release: Arc<crate::update_check::Latest>,
}

pub fn router(state: State, web_dir: Option<&Path>) -> Router {
    let metrics = state.metrics.clone();
    let headers = Arc::new(security_headers(&state.github.web_url()));
    let writes = Router::new()
        .route("/analyses", post(ingest::create))
        .layer(DefaultBodyLimit::max(ingest::MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_upload,
        ));
    let reads = Router::new()
        .route("/rules", get(rules::list))
        .route("/overview", get(overview::get_overview))
        .route("/drill/{metric}", get(drill::get_drill))
        .route("/analyses", get(analyses::list_analyses))
        .route("/analyses/{id}", get(analyses::get_analysis))
        .route("/analyses/{id}/source", get(source::get_source))
        .route("/projects", get(projects::list_projects))
        .route("/projects/{key}", get(projects::get_project))
        .route(
            "/projects/{key}/components/{component}",
            get(components::get_component),
        )
        .route(
            "/projects/{key}/dependencies",
            get(dependencies::get_dependencies),
        )
        .route("/projects/{key}/coverage", get(coverage::get_coverage))
        .route("/projects/{key}/rules", get(rule_settings::get_project))
        .route("/projects/{key}/settings", get(project_settings::get))
        .route(
            "/projects/{key}/coverage/file",
            get(coverage::get_file_coverage),
        )
        .route("/components", get(components::list_components))
        .route("/security", get(security::get_security))
        .route("/security/review", get(review::get_review))
        .route("/gates", get(gates::list_gates))
        .route("/rule-profiles", get(profiles::list))
        .route("/rule-profiles/{id}", get(profiles::get))
        .route("/issues", get(issues::list_issues))
        .route("/issues/prompt", get(issues::prompt))
        .route("/issues/counts", get(issues::counts))
        .route("/issues/{id}", get(issues::get_issue))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_read,
        ));
    let triage = Router::new()
        .route("/issues/{id}", patch(issues::patch_issue))
        .route(
            "/projects/{key}/dependencies/reviews",
            patch(dependencies::patch_review),
        )
        .layer(DefaultBodyLimit::max(4096))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_write,
        ));
    let profile_read = Router::new()
        .route("/projects/{key}/rule-profile", get(profiles::get_effective))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_profile_read,
        ));
    let account = Router::new()
        .route("/me/password", put(users::change_own_password))
        .route("/me/tokens", get(tokens::list_mine).post(tokens::create))
        .route("/me/tokens/{id}", delete(tokens::revoke_mine))
        .layer(DefaultBodyLimit::max(4096))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_session,
        ));
    let admin = Router::new()
        .route("/users", get(users::list_users).post(users::create_user))
        .route("/projects/{key}/new-code", put(new_code::put_period))
        .route("/projects/{key}/settings", patch(project_settings::patch))
        .route("/projects", post(projects::create_project))
        .route("/projects/{key}", delete(deleted_projects::delete))
        .route("/deleted-projects", get(deleted_projects::list))
        .route("/quality-gates", post(quality_gates::post))
        .route(
            "/quality-gates/{id}",
            put(quality_gates::put).delete(quality_gates::delete),
        )
        .route(
            "/deleted-projects/{id}/allow",
            post(deleted_projects::allow),
        )
        .route("/rule-settings", put(rule_settings::put_global))
        .route("/rule-profiles", post(profiles::post))
        .route(
            "/rule-profiles/{id}",
            patch(profiles::patch).delete(profiles::delete),
        )
        .route("/rule-profiles/{id}/rules", put(profiles::put_rule))
        .route("/projects/{key}/rule-profile", put(profiles::put_project))
        .route(
            "/projects/{key}/rule-settings",
            put(rule_settings::put_project),
        )
        .route("/users/{id}", patch(users::update_user))
        .route("/tokens", get(tokens::list_all).post(tokens::create_for))
        .route("/tokens/{id}", delete(tokens::revoke_any))
        .route(
            "/github/app",
            get(github_app::get)
                .post(github_app::create)
                .delete(github_app::disconnect),
        )
        .route("/github/app/manifest", post(github_app::manifest))
        .route("/github/app/installations", get(github_app::installations))
        .layer(DefaultBodyLimit::max(4096))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api::require_admin,
        ));
    let sessions = Router::new()
        .route(
            "/session",
            get(session_status).post(sign_in).delete(sign_out),
        )
        .layer(DefaultBodyLimit::max(4096));
    let api = Router::new()
        .route("/health", get(health))
        .merge(writes)
        .merge(reads)
        .merge(triage)
        .merge(account)
        .merge(profile_read)
        .merge(admin)
        .merge(sessions)
        // An unknown API path is a 404, never the web app's index.html.
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                axum::Json(json!({ "error": "not found" })),
            )
        })
        .with_state(state);
    let api = Router::new().nest("/api", api);
    let app = match web_dir {
        // Client-side routes (/issues, /rules, ...) all load index.html.
        Some(dir) => api
            .fallback_service(ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")))),
        None => api,
    };
    app.layer(middleware::map_response_with_state(
        headers,
        add_security_headers,
    ))
    .layer(TimeoutLayer::with_status_code(
        StatusCode::REQUEST_TIMEOUT,
        Duration::from_secs(30),
    ))
    // Outermost, so timeouts are logged and the duration includes them.
    .layer(middleware::from_fn_with_state(
        metrics,
        observability::log_request,
    ))
}

/// The headers every response carries, for the browser: the web app's
/// content policy and the like. `github` is GitHub's web pages, the one
/// place outside the server a form is posted to (the App's manifest).
/// HSTS is the reverse proxy's, which knows whether HTTPS is for good.
fn security_headers(github: &str) -> Vec<(header::HeaderName, header::HeaderValue)> {
    // Only an origin from the configuration: nothing that could end the
    // directive and start another.
    let safe = github
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b"';,\"\\".contains(&b));
    let github = if safe { github } else { "" };
    let csp = format!(
        "default-src 'self'; script-src 'self'; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; \
         connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
         form-action 'self' {github}"
    );
    let value = |v: &str| header::HeaderValue::from_str(v.trim()).expect("a header value");
    vec![
        (header::CONTENT_SECURITY_POLICY, value(&csp)),
        (header::X_CONTENT_TYPE_OPTIONS, value("nosniff")),
        (header::X_FRAME_OPTIONS, value("DENY")),
        (header::REFERRER_POLICY, value("same-origin")),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            value("same-origin"),
        ),
    ]
}

async fn add_security_headers(
    axum::extract::State(headers): axum::extract::State<
        Arc<Vec<(header::HeaderName, header::HeaderValue)>>,
    >,
    mut response: Response,
) -> Response {
    for (name, value) in headers.iter() {
        response
            .headers_mut()
            .entry(name)
            .or_insert_with(|| value.clone());
    }
    response
}

/// The metrics listener's routes (`SONDA_METRICS_LISTEN`): `GET /metrics`
/// and nothing else. Unauthenticated, so it must not share the API's
/// address; whoever can reach it is up to the operator (ADR-0019).
pub fn metrics_router(metrics: Arc<observability::Metrics>, pool: sqlx::PgPool) -> Router {
    Router::new()
        .route(
            "/metrics",
            get(
                |axum::extract::State((metrics, pool)): axum::extract::State<(
                    Arc<observability::Metrics>,
                    sqlx::PgPool,
                )>| async move {
                    metrics.observe_pool(
                        pool.size(),
                        pool.num_idle(),
                        pool.options().get_max_connections(),
                    );
                    match metrics.encode() {
                        Ok(text) => (
                            [(
                                header::CONTENT_TYPE,
                                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                            )],
                            text,
                        )
                            .into_response(),
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                },
            ),
        )
        .with_state((metrics, pool))
}

/// For load balancers and `docker compose`: 200 when the database answers.
/// Unauthenticated, and says nothing beyond up or down.
async fn health(
    axum::extract::State(state): axum::extract::State<State>,
) -> (StatusCode, axum::Json<Value>) {
    if db::ping(&state.pool, Duration::from_secs(2)).await {
        (StatusCode::OK, axum::Json(json!({ "status": "ok" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({ "status": "database unavailable" })),
        )
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionStatus {
    /// The signed-in user; null when signed out, or for the API token.
    user: Option<User>,
    authenticated: bool,
    /// Whether the web app must sign in before it can read anything.
    reads_require_auth: bool,
    /// The server's version, for whoever can read; null otherwise, so a
    /// server that requires sign-in doesn't tell strangers what it runs.
    version: Option<&'static str>,
    /// A newer release's version, to the same readers, once the update
    /// check found one (ADR-0035); null otherwise.
    latest_version: Option<String>,
}

async fn session_status(
    axum::extract::State(state): axum::extract::State<State>,
    headers: HeaderMap,
) -> Result<Json<SessionStatus>, ApiError> {
    let caller = api::caller(&state, &headers).await?;
    let authenticated = !matches!(caller, Caller::Anonymous);
    let readable = authenticated || !state.reads_require_auth;
    Ok(Json(SessionStatus {
        authenticated,
        user: match caller {
            Caller::User(u) | Caller::UserToken(u, _) => Some(u),
            _ => None,
        },
        reads_require_auth: state.reads_require_auth,
        version: readable.then_some(env!("CARGO_PKG_VERSION")),
        latest_version: readable.then(|| state.latest_release.newer()).flatten(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    username: String,
    password: String,
}

/// Signs a user in with username and password (ADR-0006). Every failure,
/// unknown user, wrong password or disabled account, gets the same answer
/// after the same amount of hashing, so nothing reveals which usernames
/// exist.
async fn sign_in(
    axum::extract::State(state): axum::extract::State<State>,
    Json(body): Json<SignIn>,
) -> Result<Response, ApiError> {
    // Throttled names are refused before any hashing, so a flood of guesses
    // costs the server almost nothing.
    let key = throttle::key(&body.username);
    if let Some(wait) = throttle::blocked_for(&state.pool, &key).await? {
        return Err(ApiError::TooManyAttempts(wait));
    }
    let found: Option<(i64, Option<String>, bool)> =
        sqlx::query_as("SELECT id, password_hash, disabled FROM users WHERE username = $1")
            .bind(&key)
            .fetch_optional(&state.pool)
            .await?;
    let (id, stored, disabled) = match found {
        Some((id, hash, disabled)) => (Some(id), hash, disabled),
        None => (None, None, false),
    };
    let valid = users::verify_password(stored, body.password).await;
    let Some(id) = id.filter(|_| valid && !disabled) else {
        tracing::warn!("failed sign-in");
        throttle::record_failure(&state.pool, &key).await?;
        return Err(ApiError::SignInFailed);
    };
    throttle::clear(&state.pool, &key).await?;
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    let token = session::create(&state.pool, id).await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            session::set_cookie(Some(&token), state.cookie),
        )],
    )
        .into_response())
}

async fn sign_out(
    axum::extract::State(state): axum::extract::State<State>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = session::from_headers(&headers, state.cookie) {
        session::delete(&state.pool, token).await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session::set_cookie(None, state.cookie))],
    )
        .into_response())
}
