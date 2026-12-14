//! BookStack indexing credentials, resolved at every job boundary.
//!
//! Precedence: dashboard-stored pair (DB) > environment pair. A stored pair
//! that cannot be read is an error, never a reason to use the environment.

use bsmcp_common::db::DbBackend;

pub(crate) enum Creds {
    Ready(String, String),
    /// Neither the DB nor the environment has a pair yet: keep waiting.
    Absent,
    /// Stored pair unreadable: do not start work, do not fall back to env.
    Unreadable(String),
}

/// Environment pair: the first complete pair wins; never mix token families.
pub(crate) fn env_pair(ids: &[&str], secrets: &[&str]) -> Option<(String, String)> {
    ids.iter().zip(secrets).find_map(|(id, secret)| {
        let id = std::env::var(id).ok().filter(|v| !v.is_empty())?;
        let secret = std::env::var(secret).ok().filter(|v| !v.is_empty())?;
        Some((id, secret))
    })
}

pub(crate) async fn resolve(db: &dyn DbBackend, env: Option<(String, String)>) -> Creds {
    match db.get_index_credentials().await {
        Ok(Some((i, s))) => Creds::Ready(i, s),
        Ok(None) => env.map_or(Creds::Absent, |(i, s)| Creds::Ready(i, s)),
        Err(e) => Creds::Unreadable(e),
    }
}

pub(crate) enum Step<T> {
    Waiting,
    Unreadable(String),
    Claimed(T),
}

/// The job-loop boundary: credentials are resolved first and `claim` runs
/// only with a usable pair, so nothing is claimed while waiting/unreadable.
/// `claim` builds the per-job client from the pair it is handed.
pub(crate) async fn claim_with_creds<T, Fut>(
    db: &dyn DbBackend,
    env: Option<(String, String)>,
    claim: impl FnOnce(String, String) -> Fut,
) -> Step<T>
where
    Fut: std::future::Future<Output = T>,
{
    match resolve(db, env).await {
        Creds::Ready(i, s) => Step::Claimed(claim(i, s).await),
        Creds::Absent => Step::Waiting,
        Creds::Unreadable(e) => Step::Unreadable(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsmcp_db_sqlite::SqliteDb;

    fn db(key: &str) -> (SqliteDb, std::path::PathBuf) {
        let p = std::env::temp_dir().join(format!("bsmcp-creds-{}.db", uuid::Uuid::new_v4()));
        (SqliteDb::open(&p, key), p)
    }
    const K1: &str = "0123456789abcdef0123456789abcdef-one";
    const K2: &str = "0123456789abcdef0123456789abcdef-two";
    fn env() -> Option<(String, String)> {
        Some(("env-id".into(), "env-secret".into()))
    }

    #[tokio::test]
    async fn absent_then_env_then_db_wins_then_remove_then_rotate() {
        let (db, p) = db(K1);
        assert!(matches!(resolve(&db, None).await, Creds::Absent));
        assert!(matches!(resolve(&db, env()).await, Creds::Ready(i, _) if i == "env-id"));
        db.set_index_credentials("db-id", "db-secret")
            .await
            .unwrap();
        assert!(
            matches!(resolve(&db, env()).await, Creds::Ready(i, s) if i == "db-id" && s == "db-secret")
        );
        db.set_index_credentials("db-id2", "db-secret2")
            .await
            .unwrap();
        assert!(matches!(resolve(&db, env()).await, Creds::Ready(i, _) if i == "db-id2"));
        db.clear_index_credentials().await.unwrap();
        assert!(matches!(resolve(&db, env()).await, Creds::Ready(i, _) if i == "env-id"));
        assert!(matches!(resolve(&db, None).await, Creds::Absent));
        std::fs::remove_file(p).ok();
    }

    #[tokio::test]
    async fn unreadable_ciphertext_never_falls_back_to_env() {
        let (db, p) = db(K1);
        db.set_index_credentials("db-id", "db-secret")
            .await
            .unwrap();
        let other = SqliteDb::open(&p, K2);
        match resolve(&other, env()).await {
            Creds::Unreadable(e) => assert!(!e.contains("db-secret")),
            _ => panic!("must be Unreadable, not env fallback"),
        }
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn env_pair_prefers_first_name_and_needs_both() {
        std::env::set_var("T5_A_ID", "a");
        std::env::set_var("T5_B_ID", "b");
        std::env::set_var("T5_B_SECRET", "s");
        assert_eq!(
            env_pair(&["T5_A_ID", "T5_B_ID"], &["T5_A_SECRET", "T5_B_SECRET"]),
            Some(("b".into(), "s".into()))
        );
        assert_eq!(env_pair(&["T5_NONE"], &["T5_B_SECRET"]), None);
    }

    #[tokio::test]
    async fn job_boundary_claims_only_with_credentials_and_rotates_per_job() {
        use std::sync::Mutex;
        let (db, p) = db(K1);
        let claims = Mutex::new(Vec::<String>::new());
        async fn step(db: &SqliteDb, claims: &Mutex<Vec<String>>) -> Step<String> {
            claim_with_creds(db, None, |id, _| {
                claims.lock().unwrap().push(id.clone());
                async move { id }
            })
            .await
        }
        // Absent: waits, claim never runs.
        assert!(matches!(step(&db, &claims).await, Step::Waiting));
        assert!(claims.lock().unwrap().is_empty());
        // Saved: the very next boundary claims with it.
        db.set_index_credentials("old-id", "s").await.unwrap();
        let in_flight = match step(&db, &claims).await {
            Step::Claimed(id) => id,
            _ => panic!("expected claim"),
        };
        // Rotation after that claim: the in-flight job keeps its client id,
        // the next boundary gets the new one.
        db.set_index_credentials("new-id", "s").await.unwrap();
        assert_eq!(in_flight, "old-id");
        assert!(matches!(step(&db, &claims).await, Step::Claimed(id) if id == "new-id"));
        // Unreadable: no claim, no env fallback.
        let n = claims.lock().unwrap().len();
        let other = SqliteDb::open(&p, K2);
        let r = claim_with_creds(&other, env(), |_, _| async {
            claims.lock().unwrap().push("bad".into());
        })
        .await;
        assert!(matches!(r, Step::Unreadable(_)));
        assert_eq!(claims.lock().unwrap().len(), n);
        std::fs::remove_file(p).ok();
    }
}
