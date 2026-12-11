//! Redis storage locations and effects projected from native messages.
use std::sync::Arc;

use bytes::Bytes;
use chrono::TimeDelta;
use traffic_protocol::{
    connection::Endpoint,
    message::{ProjectedMessage, ProtocolMessage},
};

use super::{Mutation, Position, ScopeHistory, Stamp};
use crate::message::RequestMessage;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Location {
    Endpoint,
    Database(i64),
    Key(i64, Bytes),
    String(i64, Bytes),
    Hash(i64, Bytes),
    Field(i64, Bytes, Bytes),
}

impl Location {
    pub fn value(database: i64, position: Position<'_>) -> Self {
        match position.field {
            Some(field) => Self::Field(database, position.key.clone(), field.clone()),
            None => Self::String(database, position.key.clone()),
        }
    }

    pub(super) fn related(&self) -> impl Iterator<Item = Self> {
        let (db, key, hash) = match self {
            Self::String(db, key) => (*db, key, None),
            Self::Field(db, key, _) => (*db, key, Some(Self::Hash(*db, key.clone()))),
            _ => unreachable!("related locations require a Redis value slot"),
        };
        [
            Some(self.clone()),
            hash,
            Some(Self::Key(db, key.clone())),
            Some(Self::Database(db)),
            Some(Self::Endpoint),
        ]
        .into_iter()
        .flatten()
    }
}

pub fn request(message: &dyn ProtocolMessage) -> Option<&RequestMessage> {
    message.as_any()?.downcast_ref()
}

pub struct WriteEffect {
    pub location: Location,
    pub argument: Option<usize>,
    pub value: Option<Arc<ChangedValue>>,
}

/// Evidence needed to relate a recorded read to one stored argument.
pub struct SourceArgument<'a> {
    bytes: &'a Bytes,
    username: Option<&'a str>,
    lifetime: Option<TimeDelta>,
}

impl<'a> SourceArgument<'a> {
    pub fn from_request(request: &'a RequestMessage, argument: usize) -> Option<Self> {
        Some(Self {
            bytes: request.args.get(argument)?,
            username: request.username.as_deref(),
            lifetime: request.set_lifetime().flatten(),
        })
    }
}

/// A live Target write retains its recorded value proof across exchange eviction.
pub struct ChangedValue {
    pub(super) source: Bytes,
    pub(super) username: Option<String>,
    pub(super) lifetime: Option<TimeDelta>,
    pub target: Bytes,
}

impl ChangedValue {
    pub fn source_argument(&self) -> SourceArgument<'_> {
        SourceArgument {
            bytes: &self.source,
            username: self.username.as_deref(),
            lifetime: self.lifetime,
        }
    }
}

pub struct SourceFacts {
    pub effects: Vec<WriteEffect>,
    pub read_has_values: bool,
}

pub fn source_facts(
    request: &RequestMessage,
    response: &ProjectedMessage,
    script_key_count: Option<usize>,
) -> SourceFacts {
    let read = request.storage_read();
    let mutation = if read {
        request.storage_absence(response)
    } else {
        request.storage_mutation_with_script(response, script_key_count)
    };
    SourceFacts {
        effects: effects(request.database, mutation),
        read_has_values: read && !response.values.is_empty(),
    }
}

pub fn delivered_writes(
    source: &RequestMessage,
    target: &RequestMessage,
    response: &ProjectedMessage,
    retain_values: bool,
    script_key_count: Option<usize>,
) -> Vec<WriteEffect> {
    let mut writes = effects(
        target.database,
        target.storage_mutation_with_script(response, script_key_count),
    );
    if retain_values {
        for effect in &mut writes {
            if let Some(argument) = effect.argument
                && let Some(recorded) = source.args.get(argument)
                && let Some(actual) = target.args.get(argument)
                && recorded != actual
            {
                effect.value = Some(Arc::new(ChangedValue {
                    source: recorded.clone(),
                    username: source.username.clone(),
                    lifetime: source.set_lifetime().flatten(),
                    target: actual.clone(),
                }));
            }
        }
    }
    writes
}

fn effects(db: i64, mutation: Mutation<'_>) -> Vec<WriteEffect> {
    let mut effects = Vec::new();
    let mut push = |location, argument| {
        effects.push(WriteEffect {
            location,
            argument,
            value: None,
        })
    };
    match mutation {
        Mutation::None => (),
        Mutation::Write(slots) => {
            if let Some(first) = slots.first().filter(|slot| slot.position.field.is_some()) {
                push(Location::String(db, first.position.key.clone()), None);
            }
            for slot in slots {
                let position = slot.position;
                if position.field.is_none() {
                    push(Location::Hash(db, position.key.clone()), None);
                }
                push(Location::value(db, position), Some(slot.argument));
            }
        }
        Mutation::Slots(slots) => {
            for slot in slots {
                push(Location::value(db, slot), None);
            }
        }
        Mutation::Keys(keys) => {
            for key in keys {
                push(Location::Key(db, key.clone()), None);
            }
        }
        Mutation::Database => push(Location::Database(db), None),
        Mutation::Endpoint => push(Location::Endpoint, None),
    }
    effects
}

pub struct ReadLink {
    pub path: String,
    pub writer: usize,
    pub argument: usize,
    pub target: Location,
}

pub struct ReadQuery<'a> {
    pub endpoint: &'a Endpoint,
    pub stamp: Stamp,
    pub source: &'a RequestMessage,
    pub target: &'a RequestMessage,
    pub response: &'a ProjectedMessage,
}

impl ScopeHistory {
    pub fn read_links<'a>(
        &self,
        run: Option<&Self>,
        query: ReadQuery<'_>,
        mut source_argument: impl FnMut(usize, usize, &Location) -> Option<SourceArgument<'a>>,
    ) -> Vec<ReadLink> {
        let ReadQuery {
            endpoint,
            stamp,
            source,
            target,
            response,
        } = query;
        let target_slots =
            (source.args != target.args).then(|| target.storage_read_slots(response));
        source
            .storage_read_slots(response)
            .into_iter()
            .enumerate()
            .filter_map(|(slot_index, slot)| {
                let bytes = slot.value?;
                let location = Location::value(source.database, slot.position);
                let writer = self.writer(run, endpoint, stamp, &location)?;
                let argument = writer.argument?;
                let writer_index = writer.stamp.index;
                let target = match &target_slots {
                    Some(slots) => {
                        Location::value(target.database, slots.get(slot_index)?.position)
                    }
                    None => location,
                };
                let write = source_argument(writer_index, argument, &target)?;
                if write.username != source.username.as_deref()
                    || write.bytes != bytes
                    || write
                        .lifetime
                        .is_some_and(|lifetime| !writer.stamp.within_lifetime(stamp, lifetime))
                {
                    return None;
                }
                Some(ReadLink {
                    path: slot.path,
                    writer: writer_index,
                    argument,
                    target,
                })
            })
            .collect()
    }
}
