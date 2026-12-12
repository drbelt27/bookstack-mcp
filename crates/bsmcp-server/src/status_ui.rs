//! `/status` body: summary table plus embed and index job tables.

use bsmcp_common::index::IndexJob;
use bsmcp_common::types::EmbedJob;

use crate::admin_ui::esc;

fn format_timestamp(ts: Option<i64>) -> String {
    let Some(epoch) = ts else {
        return "-".to_string();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let diff = now - epoch;
    if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h {}m ago", diff / 3600, (diff % 3600) / 60)
    } else {
        format!("{}d ago", diff / 86400)
    }
}

fn status_class(status: &str) -> &'static str {
    match status {
        "running" => "running",
        "succeeded" | "completed" => "succeeded",
        "failed" => "failed",
        "pending" => "pending",
        "cancelled" => "cancelled",
        "closed" => "closed",
        _ => "none",
    }
}

/// Fields both job kinds share; `kind` is only set for index jobs.
struct Row<'a> {
    id: i64,
    scope: &'a str,
    kind: Option<&'a str>,
    status: &'a str,
    resolved_status: Option<&'a str>,
    done: i64,
    total: i64,
    started_at: Option<i64>,
    finished_at: Option<i64>,
    retry_of: Option<i64>,
    error: Option<&'a str>,
    cancel_path: &'static str,
}

fn row(j: &Row) -> String {
    let class = status_class(j.status);
    let label = match (j.status, j.resolved_status) {
        ("closed", Some(r)) => format!("closed ({})", esc(r)),
        _ => esc(j.status),
    };
    let resolved = match j.resolved_status {
        Some(r) if j.status != "closed" => {
            format!(r#"<div class="sub">resolved: {}</div>"#, esc(r))
        }
        _ => String::new(),
    };
    let mut scope = esc(j.scope);
    scope.push_str(&format!(r#" <span class="sub">#{}</span>"#, j.id));
    if let Some(k) = j.kind {
        scope.push_str(&format!(r#"<div class="sub">kind: {}</div>"#, esc(k)));
    }
    if let Some(p) = j.retry_of {
        scope.push_str(&format!(r#"<div class="sub">retry of #{p}</div>"#));
    }
    if let Some(e) = j.error {
        scope.push_str(&format!(r#"<div class="err">Error: {}</div>"#, esc(e)));
    }
    let progress = if matches!(j.status, "running" | "succeeded" | "completed" | "failed") {
        let cls = if j.status == "failed" { "p-failed" } else { "" };
        format!(
            r#"<progress class="{cls}" value="{d}" max="{t}"></progress> <span class="sub">{d}/{t}</span>"#,
            d = j.done,
            t = j.total.max(j.done),
        )
    } else {
        String::new()
    };
    let cancel = if matches!(j.status, "pending" | "running") {
        format!(
            r#"<form class="inline" method="post" action="{}/{}/cancel"><button class="quiet" type="submit">Cancel</button></form>"#,
            j.cancel_path, j.id
        )
    } else {
        String::new()
    };
    let dim = if j.status == "closed" {
        r#" class="dim""#
    } else {
        ""
    };
    format!(
        r#"<tr{dim}><td><span class="st st-{class}">{label}</span>{resolved}</td><td>{scope}</td><td>{progress}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{cancel}</td></tr>"#,
        format_timestamp(j.started_at),
        format_timestamp(j.finished_at),
    )
}

fn table(title: &str, rows: Vec<String>, empty: &str) -> String {
    if rows.is_empty() {
        return format!(r#"<h2>{title}</h2><p class="muted">{empty}</p>"#);
    }
    format!(
        r#"<h2>{title}</h2><div class="scroll" tabindex="0" role="region" aria-label="{title}"><table><thead><tr><th scope="col">Status</th><th scope="col">Scope</th><th scope="col">Progress</th><th scope="col" class="num">Started</th><th scope="col" class="num">Finished</th><th scope="col"><span class="sr">Action</span></th></tr></thead><tbody>{}</tbody></table></div>"#,
        rows.concat()
    )
}

pub fn render_body(
    total_pages: i64,
    total_chunks: i64,
    queue: &str,
    system: &str,
    jobs: &[EmbedJob],
    index_jobs: &[IndexJob],
) -> String {
    let embed_rows = jobs
        .iter()
        .map(|j| {
            row(&Row {
                id: j.id,
                scope: &j.scope,
                kind: None,
                status: &j.status,
                resolved_status: j.resolved_status.as_deref(),
                done: j.done_pages,
                total: j.total_pages,
                started_at: j.started_at,
                finished_at: j.finished_at,
                retry_of: j.retry_of,
                error: j.error.as_deref(),
                cancel_path: "/jobs/embed",
            })
        })
        .collect();
    let index_rows = index_jobs
        .iter()
        .map(|j| {
            row(&Row {
                id: j.id,
                scope: &j.scope,
                kind: Some(&j.kind),
                status: &j.status,
                resolved_status: j.resolved_status.as_deref(),
                done: j.progress,
                total: j.total,
                started_at: j.started_at,
                finished_at: j.finished_at,
                retry_of: j.retry_of,
                error: j.error.as_deref(),
                cancel_path: "/jobs/index",
            })
        })
        .collect();
    format!(
        r#"<h1>Status</h1>
<p class="lede">Embedding and index state. Refreshes every 5 s while jobs are active.</p>
{system}
<h2>Index</h2>
<table class="kv"><tbody>
<tr><th scope="row">Indexed pages</th><td>{total_pages}</td></tr>
<tr><th scope="row">Total chunks</th><td>{total_chunks}</td></tr>
<tr><th scope="row">Queue</th><td>{}</td></tr>
</tbody></table>
{}
{}"#,
        esc(queue),
        table("Embed job queue", embed_rows, "No embed jobs found"),
        table("Index job queue", index_rows, "No index jobs found"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_ui::{page, test_util::assert_clean, Features};

    fn embed(status: &str, scope: &str) -> EmbedJob {
        EmbedJob {
            id: 7,
            scope: scope.into(),
            status: status.into(),
            total_pages: 10,
            done_pages: 4,
            started_at: Some(1),
            finished_at: None,
            error: Some("<img src=x onerror=alert(1)>".into()),
            worker_id: None,
            resolved_status: None,
            prev_status: None,
            resolved_at: None,
            retry_of: Some(3),
        }
    }

    #[test]
    fn status_page_is_clean_escapes_and_marks_current() {
        let body = render_body(
            5,
            9,
            "1 running",
            "",
            &[embed("running", "<script>x</script>")],
            &[],
        );
        let h = page(Some("/status"), Features::ALL, "Status", "", &body);
        assert_clean(&h);
        assert!(h.contains(r#"href="/status" aria-current="page""#));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains(r#"<progress class="" value="4" max="10">"#));
        assert!(h.contains(r#"action="/jobs/embed/7/cancel""#));
    }

    #[test]
    fn empty_queues_render_a_message_not_a_table() {
        let body = render_body(0, 0, "idle", "", &[], &[]);
        assert!(body.contains("No embed jobs found") && !body.contains("<tbody><tr"));
    }
}
