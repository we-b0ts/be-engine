//! A schema inspection may be repeated by a different Target pool connection.
//! The host still has to prove that the next statement belongs to this transaction.
use crate::{
    HandshakeResponse, read_effect::show_table, recorded::RecordedMysqlResponse as Response,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub(super) struct Cache(Mutex<Entries>);

#[derive(Default)]
struct Entries {
    generation: u64,
    projections: HashMap<Key, Option<Arc<[crate::model::MysqlColumn]>>>,
    results: HashMap<Key, Option<Arc<Response>>>,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    user: String,
    database: String,
    settings: Settings,
    sql: String,
}

#[derive(Default, Clone, Hash, PartialEq, Eq)]
pub(super) struct Settings {
    charset: u8,
    flags: u32,
    commands: Vec<String>,
    disabled: bool,
}

pub(super) struct Lookup<'a> {
    cache: &'a Cache,
    key: Key,
    generation: u64,
    pub cached: Option<Arc<Response>>,
}

impl Settings {
    pub fn new(charset: u8, flags: u32) -> Self {
        Self {
            charset,
            flags,
            ..Self::default()
        }
    }

    pub fn observe<'a>(
        &mut self,
        cache: &'a Cache,
        identity: &HandshakeResponse,
        sql: &str,
    ) -> Option<Lookup<'a>> {
        let first = sql
            .trim_start()
            .split(|c: char| !c.is_ascii_alphabetic())
            .next()?;
        if ["select", "insert", "update", "delete", "with"]
            .iter()
            .any(|keyword| first.eq_ignore_ascii_case(keyword))
        {
            return None;
        }
        if first.eq_ignore_ascii_case("show") {
            if self.disabled || sql.len() > 1024 || !show_table(sql) {
                tracing::debug!(disabled = self.disabled, "schema cache lookup not eligible");
                return None;
            }
            let key = Key {
                user: identity.username.clone()?,
                database: identity.database.clone()?,
                settings: self.clone(),
                sql: sql.into(),
            };
            let entries = cache.0.lock().expect("schema results");
            tracing::debug!(
                settings_count = self.commands.len(),
                schema_count = entries.results.len(),
                generation = entries.generation,
                "schema cache scope"
            );
            return Some(Lookup {
                cache,
                cached: entries.results.get(&key).cloned().flatten(),
                key,
                generation: entries.generation,
            });
        }
        if first.eq_ignore_ascii_case("set") {
            // A one-transaction isolation choice changes neither the session
            // defaults nor SHOW CREATE TABLE. Do not accumulate it across
            // pooled checkouts. The transaction matcher still verifies it.
            if matches!(
                crate::isolation::setting(sql),
                Some((crate::isolation::Scope::Next, _))
            ) {
                return None;
            }
            if self.commands.len() >= 16 || sql.len() > 1024 {
                self.disabled = true;
            } else {
                self.commands.push(sql.into());
            }
        } else if [
            "alter", "create", "drop", "rename", "truncate", "grant", "revoke", "call",
        ]
        .iter()
        .any(|k| first.eq_ignore_ascii_case(k))
            || first.is_empty()
        {
            // DDL can affect dependent objects. Invalidate the entire endpoint,
            // including any in-flight inspection, before accepting another hit.
            if sql.to_ascii_lowercase().contains("temporary") {
                self.disabled = true;
            }
            let mut entries = cache.0.lock().expect("schema results");
            entries.results.clear();
            entries.projections.clear();
            entries.generation += 1;
        }
        None
    }
}

// Only column definitions are retained. Neither rows nor query predicates
// can be replayed from this cache. Older captures discarded column metadata
// when an error packet followed the metadata EOF.
pub(super) struct Projection<'a> {
    cache: &'a Cache,
    key: Key,
    generation: u64,
}

impl Settings {
    pub fn projection<'a>(
        &self,
        cache: &'a Cache,
        identity: &HandshakeResponse,
        sql: &str,
    ) -> Option<Projection<'a>> {
        if self.disabled || !sql.get(..7)?.eq_ignore_ascii_case("SELECT ") {
            return None;
        }
        let prefix = sql.get(..sql.find("WHERE ").or_else(|| sql.find("where "))?)?;
        if prefix.len() > 8192
            || !prefix.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b"._,`".contains(&b)
            })
        {
            return None;
        }
        let mut tail = prefix.split_ascii_whitespace().rev();
        let table = tail.next()?;
        if !tail.next()?.eq_ignore_ascii_case("from")
            || table.contains(',')
            || prefix.bytes().filter(|b| *b == b'`').count() % 2 != 0
        {
            return None;
        }
        let key = Key {
            user: identity.username.clone()?,
            database: identity.database.clone()?,
            settings: self.clone(),
            sql: prefix.into(),
        };
        let generation = cache.0.lock().expect("schema results").generation;
        Some(Projection {
            cache,
            key,
            generation,
        })
    }
}
impl Projection<'_> {
    pub fn columns(&self) -> Option<Arc<[crate::model::MysqlColumn]>> {
        let entries = self.cache.0.lock().expect("schema results");
        if self.generation != entries.generation {
            return None;
        }
        entries.projections.get(&self.key)?.clone()
    }
    pub fn delivered(self, response: &Response) {
        if response.columns.is_empty() || response.columns.len() > 128 {
            return;
        }
        let mut entries = self.cache.0.lock().expect("schema results");
        if self.generation != entries.generation {
            return;
        }
        if entries.projections.len() >= 4096 && !entries.projections.contains_key(&self.key) {
            return;
        }
        entries
            .projections
            .entry(self.key)
            .and_modify(|value| {
                if value.as_deref() != Some(response.columns.as_slice()) {
                    *value = None;
                }
            })
            .or_insert_with(|| Some(response.columns.as_slice().into()));
    }
}

impl Lookup<'_> {
    pub fn valid(&self) -> bool {
        let entries = self.cache.0.lock().expect("schema results");
        entries.generation == self.generation
            && entries.results.get(&self.key).is_some_and(Option::is_some)
    }
    pub fn delivered(self, response: Arc<Response>) {
        let mut entries = self.cache.0.lock().expect("schema results");
        if self.generation != entries.generation {
            return;
        }
        let complete = response.status == "resultset"
            && !response.rows_truncated
            && response.wire_prefix.is_empty()
            && matches!(response.columns.as_slice(),[a,b] if a.name=="Table" && b.name=="Create Table")
            && response.rows.len() == 1
            && response.rows[0].len() == 2
            && response.rows[0].iter().all(|v| {
                v.raw
                    .as_ref()
                    .is_none_or(|r| !r.truncated && r.data.len() <= 131072)
                    && v.value
                        .as_ref()
                        .and_then(|s| s.as_str())
                        .is_some_and(|s| s.len() <= 65536)
            });
        if let Some(prior) = entries.results.get_mut(&self.key) {
            if !complete
                || prior.as_ref().is_some_and(|prev| {
                    prev.columns != response.columns || prev.rows != response.rows
                })
            {
                *prior = None;
            }
        } else if entries.results.len() < 64 && complete {
            entries.results.insert(self.key, Some(response));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQL: &str = "SHOW CREATE TABLE `example`";
    fn login() -> HandshakeResponse {
        HandshakeResponse {
            username: Some("reader".into()),
            database: Some("db".into()),
            capability_flags: 0,
            tls_requested: false,
        }
    }
    fn response(ddl: &str) -> Response {
        serde_json::from_value(serde_json::json!({
            "status":"resultset",
            "columns":[{"name":"Table","family":"string","sql_type":"VARCHAR"},{"name":"Create Table","family":"string","sql_type":"VARCHAR"}],
            "rows":[[{"kind":"string","value":"example"},{"kind":"string","value":ddl}]]
        })).unwrap()
    }

    #[test]
    fn projected_metadata_requires_prior_delivery_and_identical_scope() {
        let cache = Cache::default();
        let mut settings = Settings::default();
        let login = login();
        let sql = "SELECT t.id FROM t WHERE id=1";
        let lookup =
            |settings: &Settings, sql: &str| settings.projection(&cache, &login, sql).unwrap();
        assert!(lookup(&settings, sql).columns().is_none());
        let result = response("definition");
        lookup(&settings, sql).delivered(&result);
        assert_eq!(
            lookup(&settings, "SELECT t.id FROM t WHERE id=2")
                .columns()
                .unwrap()
                .as_ref(),
            result.columns
        );
        assert!(
            lookup(&settings, "SELECT t.name FROM t WHERE id=1")
                .columns()
                .is_none()
        );
        settings.observe(&cache, &login, "ALTER TABLE t ADD name TEXT");
        assert!(lookup(&settings, sql).columns().is_none());
    }

    #[test]
    fn only_a_single_table_inspection_is_eligible() {
        assert!(show_table(SQL));
        assert!(show_table("show create table db.example"));
        for sql in [
            "SHOW CREATE VIEW v",
            "SHOW TABLES",
            "SHOW CREATE TABLE t; DROP TABLE t",
            "SHOW CREATE TABLE t /*x*/",
            "SELECT 1",
        ] {
            assert!(!show_table(sql));
        }
    }
    #[test]
    fn results_require_delivery_and_matching_session_settings() {
        let cache = Cache::default();
        let mut settings = Settings::default();
        let user = login();
        let lookup = settings.observe(&cache, &user, SQL).unwrap();
        assert!(lookup.cached.is_none());
        assert!(!settings.observe(&cache, &user, SQL).unwrap().valid());
        lookup.delivered(Arc::new(response("CREATE TABLE example (x int)")));
        assert!(
            Settings::default()
                .observe(&cache, &user, SQL)
                .unwrap()
                .valid()
        );
        for other in [
            HandshakeResponse {
                username: Some("other".into()),
                ..login()
            },
            HandshakeResponse {
                database: Some("other".into()),
                ..login()
            },
        ] {
            assert!(!settings.observe(&cache, &other, SQL).unwrap().valid());
        }
        assert!(
            !settings
                .observe(&cache, &user, "SHOW CREATE TABLE other")
                .unwrap()
                .valid()
        );
        for _ in 0..20 {
            settings.observe(
                &cache,
                &user,
                "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
            );
        }
        assert!(settings.observe(&cache, &user, SQL).unwrap().valid());
        settings.observe(&cache, &user, "SET sql_mode='ANSI'");
        assert!(!settings.observe(&cache, &user, SQL).unwrap().valid());
    }

    #[test]
    fn incomplete_conflicting_or_stale_results_cannot_be_reused() {
        let cache = Cache::default();
        let mut settings = Settings::default();
        let user = login();
        let mut incomplete = response("short");
        incomplete.rows_truncated = true;
        settings
            .observe(&cache, &user, SQL)
            .unwrap()
            .delivered(Arc::new(incomplete));
        let full = settings.observe(&cache, &user, SQL).unwrap();
        assert!(!full.valid());
        full.delivered(Arc::new(response("one")));
        let hit = settings.observe(&cache, &user, SQL).unwrap();
        assert!(hit.valid());
        settings
            .observe(&cache, &user, SQL)
            .unwrap()
            .delivered(Arc::new(response("two")));
        assert!(!hit.valid());
        settings.observe(&cache, &user, "ALTER TABLE example ADD COLUMN y int");
        hit.delivered(Arc::new(response("one")));
        assert!(!settings.observe(&cache, &user, SQL).unwrap().valid());
    }
}
