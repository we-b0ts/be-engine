//! Typed protocol facts consumed by the connection, recording and Replay framework.
use anyhow::{Result, ensure};
use bytes::BytesMut;
use std::any::Any;
use std::sync::Arc;

pub mod connection;
pub mod evidence;
pub mod execution;
pub mod generated;
mod identity;
pub mod io;
pub mod message;
pub mod observation;
pub mod output;
pub mod transport;
pub use identity::ProtocolId;

/// Connection hints that belong to the protocol, applied when recognition
/// is inconclusive. In-band upgrades such as MySQL SSL remain provider-owned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpDetection {
    pub default_ports: &'static [u16],
    pub reject_initial_tls: bool,
}

/// A process-local provider factory. Connection ownership, scheduling and
/// persistence belong to the framework.
pub trait DependencyProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }
    fn tcp_detection(&self) -> TcpDetection {
        TcpDetection::default()
    }
    fn recognize(&self, probe: Probe<'_>) -> Recognition;
    fn create_session(&self) -> Result<Session>;
    fn generated_fields(&self) -> Option<Box<dyn generated::RequestFields>> {
        None
    }
    fn evidence(&self) -> Option<Arc<dyn evidence::EvidenceAdapter>> {
        None
    }
    fn report_codec(&self) -> Option<Arc<dyn report::ReportCodec>> {
        None
    }
    fn native_protocol(&self) -> Option<Arc<dyn connection::NativeProtocol>> {
        None
    }
}

/// One native session interface, erased at the registration boundary and bound
/// once by its protocol adapter before I/O. Frames retain their native types.
pub struct Session {
    native: Box<dyn Any + Send>,
}

impl Session {
    pub fn new<T: Send + 'static>(native: T) -> Self {
        Self {
            native: Box::new(native),
        }
    }

    pub fn bind<T: Send + 'static>(self) -> Result<T> {
        self.native
            .downcast::<T>()
            .map(|native| *native)
            .map_err(|_| {
                anyhow::anyhow!(
                    "provider session does not implement {}",
                    std::any::type_name::<T>()
                )
            })
    }
}

/// Incremental native byte framing. Framework I/O supplies and bounds the buffer.
pub trait FrameDecoder: Send {
    type Frame;
    fn decode(&mut self, input: &mut BytesMut) -> Result<Option<Self::Frame>>;
    fn encode(&self, frame: &Self::Frame, output: &mut BytesMut) -> Result<()>;
    fn read_size(&self, _input: &[u8]) -> Result<usize> {
        Ok(8192)
    }

    fn parse(
        &mut self,
        input: &mut BytesMut,
        handler: &mut dyn EventHandler<Self::Frame>,
    ) -> Result<()> {
        if let Some(frame) = self.decode(input)? {
            handler.on_event(frame)?;
        }
        Ok(())
    }
}

/// Typed messages stay opaque to common buffering and persistence.
pub trait EventHandler<Message> {
    fn on_event(&mut self, message: Message) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    Client,
    Server,
}

#[derive(Clone, Copy)]
pub struct Probe<'a> {
    pub peer: Peer,
    pub bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recognition {
    Match,
    NeedMore,
    Reject,
}

#[derive(Clone)]
pub struct RegisteredProtocol<Kind> {
    pub kind: Kind,
    pub provider: Arc<dyn DependencyProvider>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection<Kind> {
    Match(Kind),
    NeedMore,
    Reject,
}

/// Inspect the same bounded prefix for every candidate without consuming I/O.
pub fn recognize<Kind: Copy>(
    providers: &[RegisteredProtocol<Kind>],
    probe: Probe<'_>,
) -> Result<Detection<Kind>> {
    let mut matched: Option<&RegisteredProtocol<Kind>> = None;
    let mut incomplete = false;
    for provider in providers {
        match provider.provider.recognize(probe) {
            Recognition::Match => {
                if let Some(first) = matched {
                    anyhow::bail!(
                        "multiple dependency protocols match the {:?} prefix: {} and {}",
                        probe.peer,
                        first.provider.name(),
                        provider.provider.name()
                    );
                }
                matched = Some(provider);
            }
            Recognition::NeedMore => incomplete = true,
            Recognition::Reject => (),
        }
    }
    Ok(match matched {
        Some(entry) => Detection::Match(entry.kind),
        None if incomplete => Detection::NeedMore,
        None => Detection::Reject,
    })
}

impl<Kind> RegisteredProtocol<Kind> {
    pub fn new(kind: Kind, provider: Arc<dyn DependencyProvider>) -> Self {
        Self { kind, provider }
    }
}

mod registry;
pub use registry::ProviderRegistry;

#[cfg(test)]
mod tests;

pub mod capture;

pub mod report;
