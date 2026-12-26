//! Immutable input timing and protocol coverage, without expected output values.
use super::*;
use crate::interaction::model::{InputTranscript, Protocol};

#[derive(Debug)]
pub(super) struct Plan {
    pub input: InputTranscript,
    pub source_start: Option<DateTime<Utc>>,
    pub covered: bool,
    pub fast: Option<fast::Source>,
}

// Probe only the timing discriminator. Dispatch verifies the original request;
// other inputs do not need a second copy of their body or any header secrets.
#[derive(Deserialize)]
struct TimingProbe {
    interaction: Option<Interaction>,
}

#[derive(Deserialize)]
struct Interaction {
    protocol: Protocol,
}

#[derive(Deserialize)]
struct Request {
    timestamp: Option<DateTime<Utc>>,
    interaction: InputTranscript,
}

fn socket_io_request(path: &Path) -> Result<Option<Request>> {
    let raw = std::fs::read(path)?;
    let hint: TimingProbe = serde_json::from_slice(&raw)?;
    if hint.interaction.map(|input| input.protocol) != Some(Protocol::SocketIo) {
        return Ok(None);
    }
    let decoded = crate::request_headers::ReplayRequest::from_bytes(&raw, path)?;
    let request: Request = serde_json::from_value(decoded.into_value())?;
    request.interaction.validate()?;
    ensure!(
        request.interaction.protocol == Protocol::SocketIo,
        "input timing requires Socket.IO"
    );
    Ok(Some(request))
}

pub(super) fn load<R: dependencies::SourceRecord>(
    case: &ReplayCase,
    fast_cap: Option<u64>,
    prepared_dependencies: Option<&[(usize, R)]>,
    evidence: &traffic_protocol::evidence::EvidenceRegistry,
) -> Result<Option<Plan>> {
    let Some(request) = socket_io_request(&case.dir.join("request.json"))? else {
        return Ok(None);
    };
    let mut covered = request.timestamp.is_some();
    let mut fast = fast_cap
        .zip(request.timestamp)
        .filter(|_| !request.interaction.policy.preserve_input_timing)
        .map(|(cap, start)| fast::Source::new(&case.dir, &request.interaction, cap, start));
    let mut observe = |event: Option<&Value>| -> Result<()> {
        let Some(event) = event else {
            // An engine transport failure has no native timing adapter.
            covered = false;
            fast = None;
            return Ok(());
        };
        let kind = event["event_type"]
            .as_str()
            .context("dependency event type missing")?;
        covered &= evidence.supports_input_timing(kind);
        if let Some(fast) = fast.as_mut() {
            fast.record(event, evidence)?;
        }
        Ok(())
    };
    if let Some(records) = prepared_dependencies {
        for (_, record) in records {
            observe(record.native_event())?;
        }
    } else {
        let mut records =
            crate::dependency_index::RecordStream::open_for_replay(&case.dependencies_path)?;
        while let Some((_, _, event)) = records.next_replay_value()? {
            if event.is_some() {
                observe(event.as_ref())?;
            }
        }
    }
    Ok(Some(Plan {
        input: request.interaction,
        source_start: request.timestamp,
        covered,
        fast,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_socket_io_admits_a_timing_program_and_requires_a_valid_input() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        for raw in [
            r#"{"method":"POST","body":{"data":"example"}}"#,
            r#"{"interaction":{"protocol":"web_socket"}}"#,
            r#"{"interaction":{"protocol":"sse"}}"#,
        ] {
            std::fs::write(file.path(), raw)?;
            assert!(socket_io_request(file.path())?.is_none());
        }
        for raw in [
            r#"{"interaction":{"protocol":"socket_io"}}"#,
            r#"{"private_uri":"missing envelope","interaction":{"protocol":"socket_io"}}"#,
            r#"{"interaction":null,"interaction":{"protocol":"socket_io"}}"#,
        ] {
            std::fs::write(file.path(), raw)?;
            assert!(socket_io_request(file.path()).is_err());
        }
        Ok(())
    }
}
