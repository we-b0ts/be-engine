use super::*;
use crate::{EventKind, SequenceBinding, SequenceRuntime, SourceEvent, StreamEvent};
use traffic_model::{
    attribution::DependencyOwner,
    recording::{CaptureMetadata, CapturePhase},
};

struct PermissiveValues;

impl RuleRuntime for PermissiveValues {
    type Bindings = ();
    type Delivery = ();
    type Context = ();
    type Metadata = ();
    type Comparison = usize;
    type Prepared = ProjectedMessage;

    fn prepare(message: &dyn ProtocolMessage, _: &()) -> Result<ProjectedMessage> {
        message.project()
    }
    fn structure(prepared: &ProjectedMessage) -> &Value {
        &prepared.structure
    }
    fn compare(
        prepared: &ProjectedMessage,
        actual: &dyn ProtocolMessage,
        _: (),
        _: &(),
    ) -> Result<usize> {
        let projected = actual.project()?;
        Ok(usize::from(
            prepared.values["value"].bytes != projected.values["value"].bytes,
        ))
    }
    fn passed(_: &usize) -> bool {
        true
    }
    fn inferred_identity_count(comparison: &usize) -> usize {
        *comparison
    }
}

#[test]
fn a_concurrent_exact_request_waits_for_its_source_slot() -> Result<()> {
    for (response_before_second, overlapping_request) in
        [(false, false), (true, false), (true, true)]
    {
        let mut inventory = ExchangeInventory::<PermissiveValues>::default();
        inventory.enable_streaming()?;
        let runtime = SequenceRuntime::streaming_session(None, []);
        inventory
            .lifecycle
            .sequence
            .attach_run(SequenceBinding::streaming_session(runtime.clone()));
        let first = 5;
        let second = 8;
        let epoch = Uuid::new_v4();
        for (sequence, request) in [(first, "a"), (second, "b")] {
            let id = Uuid::new_v4();
            let reference = ProtocolRef::exchange(PROTOCOL.as_str(), id);
            inventory.register(
                PROTOCOL,
                RecordedExchange {
                    endpoint: endpoint(),
                    reference: reference.clone(),
                    lane: None,
                    response_delay: std::time::Duration::ZERO,
                    input: traffic_protocol::connection::RecordedInput::Request(Arc::new(Message(
                        request,
                    ))),
                    response: Arc::new(Message(request)),
                },
                SourceContext {
                    source: ReplaySource::Startup,
                    case_id: None,
                    position: sequence,
                    capture: Some(CaptureMetadata {
                        transformations: Vec::new(),
                        exchange_id: id,
                        sequence,
                        process_epoch: epoch,
                        phase: CapturePhase::Startup,
                        observed_case: None,
                        admitted_case: None,
                        started_at: "2026-01-01T00:00:00Z".parse().unwrap(),
                        protocol_ref: reference,
                        attribution: DependencyOwner::Startup {
                            process_epoch: epoch,
                            initialization_unit: "fixture".into(),
                        },
                        matched_rule_id: None,
                        matched_rule_ids: Vec::new(),
                        effect_index: 0,
                        semantic_required: true,
                    }),
                },
                ExchangeRules::default(),
            )?;
        }
        let event = |sequence, dependency_sequence, kind| StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence,
                kind,
                offset_micros: sequence,
            },
            receipt_start: None,
        };
        let mut stream = vec![event(first, first, EventKind::Request)];
        if overlapping_request {
            stream.push(event(6, 6, EventKind::Request));
        }
        if response_before_second {
            stream.push(event(7, first, EventKind::ResponseEnd));
        }
        stream.push(event(second, second, EventKind::Request));
        runtime.push_stream(stream, false)?;
        let select = |request| {
            inventory.select(
                MatchContext {
                    protocol: PROTOCOL,
                    endpoint: &endpoint(),
                    active_case: None,
                    request: &Message(request),
                    session: None,
                    lane: None,
                    request_session: None,
                    metadata: &(),
                },
                |_| (),
                |_, _| Ok(()),
            )
        };
        assert!(
            matches!(select("a")?, Selection::Matched(selected) if selected.index == first as usize)
        );
        if response_before_second && !overlapping_request {
            assert!(
                matches!(select("b")?, Selection::Matched(selected) if selected.index == first as usize)
            );
        } else if overlapping_request {
            assert!(matches!(select("b")?, Selection::NotFound));
        } else {
            assert!(matches!(select("b")?, Selection::NotFound));
            let _ticket = runtime.admit(first)?;
            assert!(
                matches!(select("b")?, Selection::Matched(selected) if selected.index == second as usize)
            );
        }
    }
    Ok(())
}
