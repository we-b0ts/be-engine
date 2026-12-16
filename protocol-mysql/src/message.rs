//! Native SQL literal, parameter and physical-column locations for shared rules.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use traffic_model::recording::ProtocolRef;
use traffic_protocol::{
    connection::DriverPrelude,
    message::{ProjectedMessage, ProjectedValue, ProtocolMessage},
};

use crate::{model::MysqlValue, sql::Token};

mod request_evidence;

/// The lexer factors trailing zeroes into an exponent. Restore integral
/// values before JSON decoding would round them through a float.
pub(crate) fn json_number(number: &str) -> std::borrow::Cow<'_, str> {
    if number.contains('e')
        && let Some(integer) = crate::sql::positive_integer(number)
    {
        return integer.into();
    }
    number.into()
}

#[derive(Clone)]
pub struct RequestMessage {
    pub observation: Option<traffic_model::observation::RequestObservation>,
    pub command: String,
    pub sql: Option<String>,
    pub params: Option<Vec<MysqlValue>>,
    pub database: Option<String>,
    pub username: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestLocation {
    Request,
    Parameter {
        index: usize,
    },
    Literal {
        index: usize,
    },
    Field {
        database: Option<String>,
        table: String,
        column: String,
    },
}

pub(crate) fn next_read_committed(sql: &str) -> bool {
    sql.trim_start()
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("set"))
        && crate::isolation::setting(sql)
            == Some((
                crate::isolation::Scope::Next,
                crate::isolation::Level::ReadCommitted,
            ))
}

pub(crate) fn is_plain(sql: &str, commands: &[&str]) -> bool {
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_end();
    commands
        .iter()
        .any(|command| sql.eq_ignore_ascii_case(command))
}

impl ProtocolMessage for RequestMessage {
    fn request_observation(&self) -> Option<&traffic_model::observation::RequestObservation> {
        self.observation.as_ref()
    }

    fn ends_native_transaction(&self) -> bool {
        self.command == "COM_QUERY"
            && self
                .sql
                .as_deref()
                .is_some_and(|sql| is_plain(sql, &["commit", "rollback"]))
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn can_reuse_before(&self, next: &dyn ProtocolMessage) -> bool {
        next.as_any()
            .and_then(|m| m.downcast_ref::<Self>())
            .is_some_and(|msg| {
                msg.command == "COM_QUERY"
                    && msg.sql.as_deref().is_some_and(|sql| {
                        crate::sql::tokens_shared(sql)
                            .and_then(|t| t.first().map(|k| !k.is("show")))
                            .unwrap_or(false)
                    })
            })
    }

    fn same_session_identity(&self, other: &dyn ProtocolMessage) -> bool {
        other
            .as_any()
            .and_then(|other| other.downcast_ref::<Self>())
            .is_some_and(|other| self.database == other.database && self.username == other.username)
    }

    fn local_control_prelude(
        &self,
        next_source: &ProtocolRef,
    ) -> Option<(ProtocolRef, DriverPrelude)> {
        #[derive(Deserialize)]
        struct ConnectionPosition {
            connection_id: uuid::Uuid,
            sequence: u64,
        }
        if next_source.protocol() != "mysql"
            || self.command != "COM_QUERY"
            || self.params.is_some()
            || !self.sql.as_deref().is_some_and(next_read_committed)
        {
            return None;
        }
        let position: ConnectionPosition = next_source.identity().ok()?;
        let previous = position.sequence.checked_sub(1)?;
        Some((
            ProtocolRef::connection("mysql", position.connection_id, previous),
            DriverPrelude::MysqlSqlalchemyPymysql,
        ))
    }

    fn matches_statement_template(&self, source: &dyn ProtocolMessage) -> bool {
        self.command == "COM_STMT_PREPARE"
            && source
                .as_any()
                .and_then(|source| source.downcast_ref::<Self>())
                .is_some_and(|source| {
                    source.command == "COM_QUERY"
                        && source.params.is_none()
                        && self.same_session_identity(source)
                        && self.observation.map(|meta| meta.scope)
                            == source.observation.map(|meta| meta.scope)
                        && self.sql.as_deref().zip(source.sql.as_deref()).is_some_and(
                            |(template, sql)| {
                                crate::sql::bounds::statement_shared(sql).is_some()
                                    && crate::sql_match::metadata_matches(template, sql)
                            },
                        )
                })
    }

    fn exact_request_reordering_of(&self, source: &dyn ProtocolMessage) -> bool {
        let Some(source) = source
            .as_any()
            .and_then(|source| source.downcast_ref::<Self>())
        else {
            return false;
        };
        self.command == "COM_QUERY"
            && source.command == self.command
            && self.params.is_none()
            && source.params.is_none()
            && self.same_session_identity(source)
            && source
                .sql
                .as_deref()
                .zip(self.sql.as_deref())
                .is_some_and(|(source, target)| {
                    crate::sql_match::exact_membership_reordering(source, target)
                })
    }

    fn mapped_request_order(
        &self,
        source: &dyn ProtocolMessage,
        resolve: &dyn Fn(&str) -> Option<String>,
    ) -> Option<ProjectedMessage> {
        let source = source.as_any()?.downcast_ref::<Self>()?;
        if self.command != "COM_QUERY"
            || source.command != self.command
            || self.params.is_some()
            || source.params.is_some()
            || !self.same_session_identity(source)
        {
            return None;
        }
        let ordered = crate::sql_match::mapped_membership_order(
            source.sql.as_deref()?,
            self.sql.as_deref()?,
            resolve,
        )?;
        let mut projection = self.project().ok()?;
        let mut values = BTreeMap::new();
        if project_sql_tokens(&ordered, &mut values) != projection.structure["sql"] {
            return None;
        }
        projection.values = values;
        Some(projection)
    }

    fn command_name(&self) -> Option<&str> {
        Some(&self.command)
    }

    fn replay_wait_for_exact_before_mapping(&self) -> bool {
        true
    }

    fn replay_is_concurrent_read(&self) -> bool {
        matches!(self.command.as_str(), "COM_QUERY" | "COM_STMT_EXECUTE")
            && self
                .sql
                .as_deref()
                .is_some_and(crate::read_effect::is_concurrent_table_read)
    }

    fn replay_read_witness_bytes(&self) -> Option<usize> {
        // The Source text form keeps literals in the SQL string.
        self.params.is_none().then(|| {
            std::mem::size_of::<Self>()
                + self.command.capacity()
                + [&self.sql, &self.database, &self.username]
                    .into_iter()
                    .flatten()
                    .map(String::capacity)
                    .sum::<usize>()
        })
    }

    fn replay_has_isolated_storage(&self) -> bool {
        true
    }

    fn position_context(&self, projected: &ProjectedMessage) -> Result<String> {
        traffic_contract::fingerprint::digest("mysql-statement-positions/v1", &projected.structure)
    }

    fn position_kind(&self) -> &'static str {
        "mysql.request"
    }

    fn project(&self) -> Result<ProjectedMessage> {
        ensure!(
            !matches!(
                self.command.as_str(),
                "COM_QUERY" | "COM_STMT_EXECUTE" | "COM_STMT_PREPARE"
            ) || self.sql.is_some(),
            "MySQL query command has no SQL statement"
        );
        let mut values = BTreeMap::new();
        let sql = self
            .sql
            .as_deref()
            .map(|sql| {
                if matches!(
                    self.command.as_str(),
                    "COM_QUERY" | "COM_STMT_EXECUTE" | "COM_STMT_PREPARE"
                ) {
                    project_sql(sql, &mut values)
                } else {
                    Ok(Value::String(sql.into()))
                }
            })
            .transpose()?;
        let parameters = self
            .params
            .as_ref()
            .map(|params| {
                params
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        let mut projected = project_value(value)?;
                        if value.kind == "string" && value.raw.is_none() {
                            projected = projected.with_identity_suffix();
                        }
                        values.insert(parameter_location(index), projected);
                        Ok(value.kind.clone())
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        Ok(ProjectedMessage {
            structure: json!({"command":self.command, "sql":sql, "parameters":parameters,
                "database":self.database, "username":self.username}),
            values,
        })
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        match serde_json::from_value::<RequestLocation>(selector.clone())? {
            RequestLocation::Request => Ok(self.project()?.values.into_keys().collect()),
            RequestLocation::Parameter { index } => {
                ensure!(
                    self.params
                        .as_ref()
                        .is_some_and(|params| index < params.len()),
                    "MySQL parameter selector is out of range"
                );
                Ok(vec![parameter_location(index)])
            }
            RequestLocation::Literal { index } => {
                let count = self
                    .sql
                    .as_deref()
                    .and_then(crate::sql::tokens_shared)
                    .map_or(0, |tokens| {
                        tokens.iter().filter(|token| token.is_value()).count()
                    });
                ensure!(index < count, "MySQL literal selector is out of range");
                Ok(vec![literal_location(index)])
            }
            RequestLocation::Field {
                database,
                table,
                column,
            } => {
                let Some(tokens) = self.sql.as_deref().and_then(crate::sql::tokens_shared) else {
                    return Ok(Vec::new());
                };
                let Some(analysis) =
                    crate::sql::field_bindings::analyze(&tokens, self.database.as_deref())
                else {
                    return Ok(Vec::new());
                };
                let mut literals = 0;
                let mut parameters = 0;
                let mut locations = Vec::new();
                for (index, token) in tokens.iter().enumerate() {
                    let location = match token {
                        Token::Placeholder => {
                            let location = self
                                .params
                                .as_ref()
                                .filter(|params| parameters < params.len())
                                .map(|_| parameter_location(parameters));
                            parameters += 1;
                            location
                        }
                        token if token.is_value() => {
                            let location = literal_location(literals);
                            literals += 1;
                            Some(location)
                        }
                        _ => None,
                    };
                    if let Some(location) = location
                        && analysis.at_token(index).is_some_and(|field| {
                            field.table == table
                                && field.column == column
                                && database.as_ref().is_none_or(|database| {
                                    field.database.as_ref() == Some(database)
                                })
                        })
                    {
                        locations.push(location);
                    }
                }
                Ok(locations)
            }
        }
    }

    fn evidence(&self, query: &Value) -> Result<Value> {
        let projection = self.project()?;
        let values = self
            .locate(query)?
            .into_iter()
            .map(|location| {
                let capture = traffic_model::capture::capture_body(
                    &projection.values[&location].bytes,
                    usize::MAX,
                );
                json!({"location":location, "capture":capture})
            })
            .collect::<Vec<_>>();
        let mut evidence =
            json!({"command":self.command, "database":self.database, "values":values});
        if query["kind"] == "request"
            && let Some(shape) = request_evidence::sql_shape(&projection)
        {
            evidence["sql_shape"] = json!(shape);
        }
        Ok(evidence)
    }

    fn encode_request_evidence(&self, projected: &ProjectedMessage) -> Result<Vec<u8>> {
        request_evidence::encode(self, projected)
    }
}

fn project_sql(sql: &str, values: &mut BTreeMap<String, ProjectedValue>) -> Result<Value> {
    // Candidate lookup indexes structure before connection-local name validation.
    // Keep the actual name exact unless the transaction proves its binding.
    if let Some(command) = crate::savepoint::parse(sql) {
        let kind = match command.kind {
            crate::savepoint::Kind::Create => "create",
            crate::savepoint::Kind::Release => "release",
            crate::savepoint::Kind::Rollback => "rollback",
        };
        values.insert("savepoint_name".into(), ProjectedValue::bytes(command.name));
        return Ok(json!({"savepoint":kind}));
    }
    let Some(tokens) = crate::sql::tokens_shared(sql).or_else(|| {
        let statement = crate::sql::without_join_index_hint(sql)?;
        (crate::read_effect::classify(&statement) == crate::read_effect::Effect::ReadOnly)
            .then(|| crate::sql::tokens_shared(&statement))
            .flatten()
    }) else {
        return Ok(json!({"opaque_sql":sql}));
    };
    Ok(project_sql_tokens(&tokens, values))
}

pub(crate) fn project_sql_tokens(
    tokens: &[Token],
    values: &mut BTreeMap<String, ProjectedValue>,
) -> Value {
    let mut literal = 0;
    let mut structure = Vec::new();
    for token in tokens.iter() {
        let shape = match token {
            Token::Bytes(bytes) => {
                let location = literal_location(literal);
                literal += 1;
                if let Ok(text) = std::str::from_utf8(bytes) {
                    values.insert(
                        location.clone(),
                        ProjectedValue::bytes(Bytes::copy_from_slice(text.as_bytes()))
                            .with_identity_suffix(),
                    );
                    json!({"text_literal":location})
                } else {
                    values.insert(
                        location.clone(),
                        ProjectedValue::bytes(Bytes::copy_from_slice(bytes)),
                    );
                    json!({"binary_literal":location})
                }
            }
            Token::Number(number) => {
                let location = literal_location(literal);
                literal += 1;
                values.insert(
                    location.clone(),
                    ProjectedValue::json(Bytes::from(json_number(number).into_owned())),
                );
                json!({"numeric_literal":location})
            }
            Token::Null => {
                let location = literal_location(literal);
                literal += 1;
                values.insert(
                    location.clone(),
                    ProjectedValue::json(Bytes::from_static(b"null")),
                );
                json!({"null_literal":location})
            }
            Token::Word(word) => json!({"word":word}),
            Token::Identifier(identifier) => json!({"identifier":identifier}),
            Token::Placeholder => json!({"parameter":true}),
            Token::Symbol(symbol) => json!({"symbol":symbol}),
        };
        structure.push(shape);
    }
    Value::Array(structure)
}

fn parameter_location(index: usize) -> String {
    format!("/params/{index}")
}
fn literal_location(index: usize) -> String {
    format!("/literals/{index}")
}

pub(crate) fn project_value(value: &MysqlValue) -> Result<ProjectedValue> {
    ensure!(
        value.raw.as_ref().is_none_or(|raw| !raw.truncated),
        "truncated MySQL value"
    );
    if value.raw.is_some() {
        return Ok(ProjectedValue::bytes(crate::values::mysql_value_bytes(
            value,
        )?));
    }
    if matches!(value.kind.as_str(), "string" | "json")
        && let Some(Value::String(text)) = &value.value
    {
        return Ok(ProjectedValue::bytes(Bytes::copy_from_slice(
            text.as_bytes(),
        )));
    }
    Ok(ProjectedValue::json(serde_json::to_vec(
        value.value.as_ref().unwrap_or(&Value::Null),
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_transaction_ends_can_inherit_a_delivery_owner() {
        let mut request = RequestMessage {
            observation: None,
            command: "COM_QUERY".into(),
            sql: None,
            params: None,
            database: None,
            username: None,
        };
        for sql in [
            "SELECT 1",
            "ROLLBACK TO SAVEPOINT s",
            "COMMIT AND CHAIN",
            "COMMIT; SELECT 1",
        ] {
            request.sql = Some(sql.into());
            assert!(!request.ends_native_transaction());
        }
        for sql in ["COMMIT", " rollback ; "] {
            request.sql = Some(sql.into());
            assert!(request.ends_native_transaction());
        }
        request.command = "COM_STMT_PREPARE".into();
        assert!(!request.ends_native_transaction());
    }

    #[test]
    fn request_projection_matches_a_valid_join_index_hint_without_masking_values() {
        let project = |sql| {
            let mut values = BTreeMap::new();
            let structure = project_sql(sql, &mut values).unwrap();
            (structure, values)
        };
        let ordinary = project("SELECT id FROM items WHERE id=7");
        let hinted =
            project("SELECT /*+ JOIN_INDEX(items ix_items_id) */ id FROM items WHERE id=7");
        assert_eq!(hinted.0, ordinary.0);
        assert_eq!(
            hinted.1["/literals/0"].bytes,
            ordinary.1["/literals/0"].bytes
        );
        let changed =
            project("SELECT /*+ JOIN_INDEX(items ix_items_id) */ id FROM items WHERE id=8");
        assert_ne!(
            changed.1["/literals/0"].bytes,
            ordinary.1["/literals/0"].bytes
        );
        let unsafe_hint =
            project("SELECT /*+ SET_VAR(sort_buffer_size=1024) */ id FROM items WHERE id=7");
        assert!(unsafe_hint.0.get("opaque_sql").is_some());
        let locked =
            project("SELECT /*+ JOIN_INDEX(items ix_items_id) */ id FROM items FOR UPDATE");
        assert!(locked.0.get("opaque_sql").is_some());
    }

    #[test]
    fn protected_request_evidence_includes_sql_shape_without_inlining_literals() {
        let request = RequestMessage {
            observation: None,
            command: "COM_QUERY".into(),
            sql: Some("SELECT id FROM items WHERE name = 'private value'".into()),
            params: None,
            database: None,
            username: None,
        };
        let evidence = request.evidence(&json!({"kind":"request"})).unwrap();
        assert_eq!(
            evidence["sql_shape"],
            request.project().unwrap().structure["sql"]
        );
        let shape = evidence["sql_shape"].to_string();
        assert!(shape.contains("items"));
        assert!(shape.contains("/literals/0"));
        assert!(!shape.contains("private value"));
    }
}
