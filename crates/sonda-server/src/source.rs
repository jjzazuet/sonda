//! `GET /api/analyses/{id}/source`: a bounded line range of one file as
//! that analysis stored it, highlighted with the server's small lexer.
//! Source comes from the analysis's own `analysis_files`/`sources` rows,
//! never the filesystem.

use crate::api::ApiError;
use crate::http::State;
use axum::Json;
use axum::extract::{Path, Query};
use serde::{Deserialize, Serialize};
use sonda_core::highlight::{self, Line};
use sonda_core::lang::Lang;

/// Most lines one request returns; a longer range is cut and `truncated`.
const MAX_LINES: i64 = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceQuery {
    path: String,
    start: i64,
    end: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceRange {
    pub path: String,
    pub language: String,
    pub start_line: i64,
    pub end_line: i64,
    pub lines: Vec<Line>,
    pub truncated: bool,
}

pub async fn get_source(
    axum::extract::State(state): axum::extract::State<State>,
    Path(id): Path<i64>,
    Query(q): Query<SourceQuery>,
) -> Result<Json<SourceRange>, ApiError> {
    if q.start < 1 || q.end < q.start {
        return Err(ApiError::BadRequest(
            "start must be at least 1 and end must be at least start".into(),
        ));
    }
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT f.language, src.content
         FROM analysis_files f JOIN sources src ON src.sha256 = f.sha256
         WHERE f.analysis_id = $1 AND f.path = $2",
    )
    .bind(id)
    .bind(&q.path)
    .fetch_optional(&state.pool)
    .await?;
    let (language, source) = row.ok_or(ApiError::NotFound)?;
    let total = source.lines().count() as i64;
    let capped_end = q.end.min(q.start.saturating_add(MAX_LINES - 1));
    let last = capped_end.min(total);
    let (lines, end_line) = if last >= q.start {
        let lang = sonda_core::lang::ALL
            .iter()
            .copied()
            .find(|l: &Lang| l.name() == language);
        let mut lines = match lang {
            Some(lang) => highlight::highlight(lang, &source, q.start as usize, last as usize),
            None => highlight::plain(&source, q.start as usize, last as usize),
        };
        // Not the empty "line" after a final line break.
        lines.truncate((last - q.start + 1) as usize);
        (lines, last)
    } else {
        (Vec::new(), q.start)
    };
    Ok(Json(SourceRange {
        path: q.path,
        language,
        start_line: q.start,
        end_line,
        lines,
        truncated: capped_end < q.end || q.end > total,
    }))
}
