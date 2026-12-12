//! Bounded, secret-free record of embedding failures (issue #47).
//!
//! The embedder writes; the server's Statistics page reads. Only a page id,
//! a unix time and a reason from a fixed vocabulary are kept: raw provider
//! errors (URLs, keys, response bodies) never reach storage or the page.
//! The failed-page list lives in `index_meta` (same on SQLite and PostgreSQL);
//! the recent-error ring is in memory and resets on restart.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

pub const META_KEY: &str = "embed_failed_pages";
pub const MAX_PAGES: usize = 50;
const MAX_RECENT: usize = 10;
/// Failures older than this are dropped (page deleted, or fixed out of band).
const RETENTION_SECS: i64 = 7 * 86_400;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailedPage {
    pub page_id: i64,
    pub at: i64,
    pub reason: String,
}

/// Map a raw error to a fixed label. The input is only inspected, never kept.
pub fn classify(err: &str) -> &'static str {
    let e = err.to_ascii_lowercase();
    // Status codes match whole tokens only ("4013" is not 413).
    let words: Vec<&str> = e.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let has = |p: &[&str]| {
        p.iter().any(|s| {
            if s.bytes().all(|b| b.is_ascii_digit()) {
                words.contains(s)
            } else {
                e.contains(s)
            }
        })
    };
    if has(&["413", "payload too large"]) {
        "payload too large"
    } else if has(&["429", "rate limit", "too many requests"]) {
        "rate limited"
    } else if has(&["401", "403", "unauthorized", "forbidden"]) {
        "auth rejected"
    } else if has(&["timed out", "timeout"]) {
        "timeout"
    } else if has(&["error 500", "error 502", "error 503", "error 504"]) {
        "provider error"
    } else if has(&["connect", "dns", "refused"]) {
        "connection error"
    } else {
        "other"
    }
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn parse(s: &str) -> Vec<FailedPage> {
    serde_json::from_str(s).unwrap_or_default()
}

/// Entries still within retention at `now` (read-time filter: nothing may
/// show as current just because no later job pruned the stored list).
pub fn live(list: Vec<FailedPage>, now: i64) -> Vec<FailedPage> {
    list.into_iter()
        .filter(|f| now - f.at < RETENTION_SECS)
        .collect()
}

/// New list: drop pages that now succeeded and stale entries, upsert this
/// run's failures, keep the newest `MAX_PAGES`.
pub fn apply(
    mut prev: Vec<FailedPage>,
    succeeded: &[i64],
    failed: &[(i64, String)],
    now: i64,
) -> Vec<FailedPage> {
    prev.retain(|f| {
        !succeeded.contains(&f.page_id)
            && !failed.iter().any(|(id, _)| *id == f.page_id)
            && now - f.at < RETENTION_SECS
    });
    prev.extend(failed.iter().map(|(id, e)| FailedPage {
        page_id: *id,
        at: now,
        reason: classify(e).to_string(),
    }));
    prev.sort_by_key(|f| std::cmp::Reverse(f.at));
    prev.truncate(MAX_PAGES);
    prev
}

/// In-memory ring of the latest embedder errors: time and label only.
#[derive(Default)]
pub struct RecentErrors(Mutex<VecDeque<(i64, &'static str)>>);

impl RecentErrors {
    pub fn push(&self, now: i64, err: &str) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() == MAX_RECENT {
            q.pop_back();
        }
        q.push_front((now, classify(err)));
    }

    /// Newest first.
    pub fn snapshot(&self) -> Vec<(i64, &'static str)> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect()
    }
}

pub fn recent() -> &'static RecentErrors {
    static R: OnceLock<RecentErrors> = OnceLock::new();
    R.get_or_init(Default::default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_maps_to_fixed_labels_and_never_echoes_input() {
        assert_eq!(
            classify("OpenAI embed error 413 Payload Too Large: x"),
            "payload too large"
        );
        assert_eq!(classify("HTTP 429"), "rate limited");
        assert_eq!(classify("request timed out"), "timeout");
        assert_eq!(classify("key sk-SECRET at http://h/?t=abc"), "other");
    }

    #[test]
    fn apply_clears_fixed_pages_upserts_prunes_and_bounds() {
        let old = vec![
            FailedPage {
                page_id: 1,
                at: 100,
                reason: "other".into(),
            },
            FailedPage {
                page_id: 2,
                at: 100,
                reason: "other".into(),
            },
            FailedPage {
                page_id: 3,
                at: 0,
                reason: "other".into(),
            },
        ];
        let now = 100 + 60;
        let out = apply(old, &[1], &[(2, "429".into())], now);
        assert_eq!(out.len(), 2, "1 fixed, 3 untouched");
        assert!(out.iter().any(|f| f.page_id == 3));
        assert_eq!(
            out.iter().find(|f| f.page_id == 2).unwrap().reason,
            "rate limited"
        );
        // retention
        let out = apply(out, &[], &[], now + RETENTION_SECS + 1);
        assert!(out.is_empty());
        // bound
        let many: Vec<(i64, String)> = (0..200).map(|i| (i, "x".into())).collect();
        assert_eq!(apply(vec![], &[], &many, 1).len(), MAX_PAGES);
    }

    #[test]
    fn ring_is_bounded_newest_first_and_label_only() {
        let r = RecentErrors::default();
        for i in 0..50 {
            r.push(i, "secret-token 429");
        }
        let s = r.snapshot();
        assert_eq!(s.len(), MAX_RECENT);
        assert_eq!(s[0], (49, "rate limited"));
    }

    #[test]
    fn live_hides_stale_entries_and_status_codes_match_whole_tokens() {
        let l = vec![
            FailedPage {
                page_id: 1,
                at: 0,
                reason: "other".into(),
            },
            FailedPage {
                page_id: 2,
                at: RETENTION_SECS,
                reason: "other".into(),
            },
        ];
        let out = live(l, RETENTION_SECS + 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].page_id, 2);
        assert_eq!(classify("page 4013 failed"), "other");
        assert_eq!(classify("embed error 413: x"), "payload too large");
    }

    #[test]
    fn parse_tolerates_garbage() {
        assert!(parse("not json").is_empty());
    }
}
