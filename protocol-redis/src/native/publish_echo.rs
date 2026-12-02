//! Recover local Redis Pub/Sub echoes from admitted publications on the Source clock.
use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use traffic_model::recording::CaptureMetadata;
use traffic_protocol::{
    connection::{Endpoint, RecordedExchange},
    message::{MessageEncoder, ProtocolMessage},
};

use super::notification::NotificationMessage;
use crate::message::{RequestMessage, ResponseMessage};

const MAX_OVERLAPPING_PUBLICATIONS: usize = 256;
const MAX_PUBLICATION_BYTES: usize = 16 << 20;

#[derive(Debug)]
struct Publication {
    endpoint: Endpoint,
    started: DateTime<Utc>,
    sequence: u64,
    channel: Bytes,
    changed: bool,
    source: Bytes,
    target: Bytes,
}

impl Publication {
    fn size(&self) -> usize {
        self.channel.len() + self.source.len() + self.target.len()
    }

    fn covers(&self, endpoint: &Endpoint, sequence: u64, started: DateTime<Utc>) -> bool {
        &self.endpoint == endpoint && self.sequence < sequence && self.started <= started
    }
}

#[derive(Debug, Default)]
pub struct PublicationEchoes {
    by_end: BTreeMap<(DateTime<Utc>, u64), Publication>,
    bytes: usize,
    suppressed_until: Option<DateTime<Utc>>,
}

impl PublicationEchoes {
    /// Only ordered request admission can discard earlier Source intervals.
    pub fn advance(&mut self, watermark: DateTime<Utc>) {
        while self
            .by_end
            .first_key_value()
            .is_some_and(|((end, _), _)| *end < watermark)
        {
            let (_, old) = self.by_end.pop_first().expect("checked first publication");
            self.bytes -= old.size();
        }
    }

    pub fn observe(
        &mut self,
        exchange: &RecordedExchange,
        capture: &CaptureMetadata,
        source: &dyn ProtocolMessage,
        target: &dyn ProtocolMessage,
    ) {
        let Some(end) = exchange
            .response
            .as_any()
            .and_then(|any| any.downcast_ref::<ResponseMessage>())
            .and_then(|response| response.published_until)
        else {
            return;
        };
        let Some((channel, source)) = publish(source) else {
            return;
        };
        let Some((target_channel, target)) = publish(target) else {
            return;
        };
        if channel != target_channel || end < capture.started_at {
            return;
        }
        let publication = Publication {
            endpoint: exchange.endpoint.clone(),
            started: capture.started_at,
            sequence: capture.sequence,
            channel: channel.clone(),
            changed: source != target,
            source: source.clone(),
            target: target.clone(),
        };
        self.insert(end, publication);
    }

    fn insert(&mut self, end: DateTime<Utc>, publication: Publication) {
        if self.by_end.len() >= MAX_OVERLAPPING_PUBLICATIONS
            || publication.size() > MAX_PUBLICATION_BYTES - self.bytes
        {
            // Untracked overlap could be the actual publisher. Leave notifications
            // on the usual delivery path until those Source intervals have elapsed.
            let previous = self.by_end.last_key_value().map(|((end, _), _)| *end);
            self.suppressed_until = self.suppressed_until.max(previous).max(Some(end));
            self.by_end.clear();
            self.bytes = 0;
        }
        if self.suppressed_until.is_some_and(|until| end <= until) {
            return;
        }
        self.bytes += publication.size();
        self.by_end.insert((end, publication.sequence), publication);
    }

    fn candidates<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        sequence: u64,
        started: DateTime<Utc>,
        preceding_input: Option<u64>,
    ) -> impl Iterator<Item = &'a Publication> {
        self.by_end
            .iter()
            .filter_map(move |((end, _), publication)| {
                (self.suppressed_until.is_none_or(|until| started > until)
                    // The subscriber and publisher use independent sockets. Redis can
                    // acknowledge PUBLISH just before the subscriber reads its message.
                    && (*end >= started || preceding_input == Some(publication.sequence))
                    && publication.covers(endpoint, sequence, started))
                .then_some(publication)
            })
    }

    /// A pre-rendered notification packet may need the live, admitted publisher.
    pub fn covers(
        &self,
        endpoint: &Endpoint,
        capture: &CaptureMetadata,
        preceding_input: Option<u64>,
    ) -> bool {
        self.candidates(
            endpoint,
            capture.sequence,
            capture.started_at,
            preceding_input,
        )
        .any(|publication| publication.changed)
    }

    pub fn delivery(
        &self,
        endpoint: &Endpoint,
        capture: &CaptureMetadata,
        encoder: &dyn MessageEncoder,
        preceding_input: Option<u64>,
    ) -> Option<Bytes> {
        let push = encoder.as_any()?.downcast_ref::<NotificationMessage>()?;
        let payload = push.publication_payload()?;
        let mut matches = self
            .candidates(
                endpoint,
                capture.sequence,
                capture.started_at,
                preceding_input,
            )
            .filter(|p| &p.channel == push.channel() && &p.source == payload);
        let target = &matches.next()?.target;
        // Overlapping identical Source publications from different Target
        // publishers do not prove which one supplied this subscriber's message.
        (target != payload && matches.all(|p| &p.target == target)).then(|| target.clone())
    }
}

fn publish(message: &dyn ProtocolMessage) -> Option<(&Bytes, &Bytes)> {
    let message = message.as_any()?.downcast_ref::<RequestMessage>()?;
    let [channel, payload] = message.args.as_slice() else {
        return None;
    };
    (message.command == "PUBLISH").then_some((channel, payload))
}

#[cfg(test)]
mod tests;
