use super::*;
use crate::{EventKind, SequenceBinding, SequenceRuntime, SourceEvent, StreamEvent};
use traffic_model::{
    attribution::DependencyOwner,
    observation::{RequestObservation, RequestScope},
    recording::{CaptureMetadata, CapturePhase},
};

struct TaskMessage(RequestObservation);

impl ProtocolMessage for TaskMessage {
    fn request_observation(&self) -> Option<&RequestObservation> {
        Some(&self.0)
    }

    fn project(&self) -> Result<ProjectedMessage> {
        Message("shared request").project()
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        Message("shared request").locate(selector)
    }

    fn evidence(&self, selector: &Value) -> Result<Value> {
        Message("shared request").evidence(selector)
    }
}

#[test]
fn ownership_isolates_identical_dependencies_from_different_tasks() -> Result<()> {
    for scope in [
        RequestScope::Process,
        RequestScope::Case {
            case_id: Uuid::new_v4(),
        },
    ] {
        let mut inventory = ExchangeInventory::<PermissiveValues>::default();
        let observation = |task_id| RequestObservation {
            scope,
            task_id,
            operation_id: Uuid::new_v4(),
        };
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for (position, task) in [first, second].into_iter().enumerate() {
            inventory.protect_task(scope, task);
            inventory.register(
                PROTOCOL,
                RecordedExchange {
                    endpoint: endpoint(),
                    reference: ProtocolRef::exchange(PROTOCOL.as_str(), Uuid::new_v4()),
                    input: traffic_protocol::connection::RecordedInput::Request(Arc::new(
                        TaskMessage(observation(task)),
                    )),
                    lane: None,
                    response_delay: Default::default(),
                    response: Arc::new(Message("response")),
                },
                SourceContext {
                    source: ReplaySource::Startup,
                    case_id: None,
                    position: position as u64,
                    capture: None,
                },
                ExchangeRules::default(),
            )?;
        }
        inventory.seal();
        let select = |inventory: &ExchangeInventory<PermissiveValues>, observation| {
            inventory.select(
                MatchContext {
                    protocol: PROTOCOL,
                    endpoint: &endpoint(),
                    active_case: None,
                    request: &TaskMessage(observation),
                    request_projection: None,
                    session: None,
                    lane: None,
                    request_session: None,
                    metadata: &(),
                },
                |_| (),
                |_, _| Ok(()),
            )
        };
        let later_arrives_first = observation(Uuid::new_v4());
        let earlier_arrives_second = observation(Uuid::new_v4());
        assert!(matches!(
            select(&inventory, later_arrives_first)?,
            Selection::NotFound
        ));
        inventory.bind_task(
            later_arrives_first.scope,
            later_arrives_first.task_id,
            second,
        )?;
        assert!(
            matches!(select(&inventory, later_arrives_first)?, Selection::Matched(candidate) if candidate.index == 1)
        );
        assert!(
            inventory
                .bind_task(
                    later_arrives_first.scope,
                    later_arrives_first.task_id,
                    first
                )
                .is_err()
        );
        assert!(
            inventory
                .bind_task(
                    earlier_arrives_second.scope,
                    earlier_arrives_second.task_id,
                    second
                )
                .is_err()
        );
        inventory.bind_task(
            earlier_arrives_second.scope,
            earlier_arrives_second.task_id,
            first,
        )?;
        assert!(
            matches!(select(&inventory, earlier_arrives_second)?, Selection::Matched(candidate) if candidate.index == 0)
        );
    }
    Ok(())
}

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
    fn projection(prepared: &ProjectedMessage) -> Option<&ProjectedMessage> {
        Some(prepared)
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

fn register_request(
    inventory: &mut ExchangeInventory<PermissiveValues>,
    sequence: u64,
    position: u64,
    request: &'static str,
    lane: Option<&str>,
    started_at: &str,
) -> Result<()> {
    let id = Uuid::new_v4();
    let epoch = Uuid::new_v4();
    let reference = ProtocolRef::exchange(PROTOCOL.as_str(), id);
    inventory.register(
        PROTOCOL,
        RecordedExchange {
            endpoint: endpoint(),
            reference: reference.clone(),
            lane: lane.map(str::to_owned),
            response_delay: std::time::Duration::ZERO,
            input: traffic_protocol::connection::RecordedInput::Request(Arc::new(Message(request))),
            response: Arc::new(Message(request)),
        },
        SourceContext {
            source: ReplaySource::Startup,
            case_id: None,
            position,
            capture: Some(CaptureMetadata {
                transformations: Vec::new(),
                exchange_id: id,
                sequence,
                process_epoch: epoch,
                phase: CapturePhase::Startup,
                observed_case: None,
                admitted_case: None,
                started_at: started_at.parse()?,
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
    Ok(())
}

fn select_request(
    inventory: &ExchangeInventory<PermissiveValues>,
    request: &'static str,
) -> Result<Selection<usize>> {
    inventory.select(
        MatchContext {
            protocol: PROTOCOL,
            endpoint: &endpoint(),
            active_case: None,
            request: &Message(request),
            request_projection: None,
            session: None,
            lane: None,
            request_session: None,
            metadata: &(),
        },
        |_| (),
        |_, _| Ok(()),
    )
}

fn event(sequence: u64, dependency_sequence: u64, kind: EventKind) -> StreamEvent {
    StreamEvent {
        source: SourceEvent {
            sequence,
            dependency_sequence,
            kind,
            offset_micros: 0,
        },
        receipt_start: None,
    }
}

#[test]
fn streamed_notifications_preserve_the_preceding_request() -> Result<()> {
    use traffic_protocol::connection::RecordedInput;

    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let registered_at = "2026-01-01T00:00:00Z";
    register_request(&mut inventory, 5, 5, "publish", None, registered_at)?;
    for (sequence, predecessor) in [(6, 5), (7, 5), (9, 8)] {
        if sequence == 9 {
            register_request(&mut inventory, 8, 8, "publish", None, registered_at)?;
        }
        let publisher = &inventory.exchanges[predecessor];
        let mut source = publisher.source.clone();
        let id = Uuid::new_v4();
        let reference = ProtocolRef::exchange(PROTOCOL.as_str(), id);
        let capture = source.capture.as_mut().unwrap();
        capture.sequence = sequence as u64;
        capture.exchange_id = id;
        capture.protocol_ref = reference.clone();
        let after = publisher.native.reference.clone();
        inventory.register(
            PROTOCOL,
            RecordedExchange {
                reference,
                endpoint: endpoint(),
                lane: None,
                response_delay: Default::default(),
                input: RecordedInput::Emission {
                    after,
                    offset: Default::default(),
                    allows_independent_reads: false,
                },
                response: Arc::new(Message("notification")),
            },
            source,
            ExchangeRules::default(),
        )?;
        assert_eq!(
            inventory.exchanges[sequence].previous_stream_input,
            Some(predecessor as u64)
        );
    }
    Ok(())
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
        for (sequence, request) in [(first, "a"), (second, "b")] {
            register_request(
                &mut inventory,
                sequence,
                sequence,
                request,
                None,
                "2026-01-01T00:00:00Z",
            )?;
        }
        inventory.seal();
        let mut stream = vec![event(first, first, EventKind::Request)];
        if overlapping_request {
            stream.push(event(6, 6, EventKind::Request));
        }
        if response_before_second {
            stream.push(event(7, first, EventKind::ResponseEnd));
        }
        stream.push(event(second, second, EventKind::Request));
        runtime.push_stream(stream, false)?;
        let select = |request| select_request(&inventory, request);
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

#[tokio::test]
async fn a_nearby_exact_request_on_another_lane_waits_across_session_barriers() -> Result<()> {
    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let runtime = SequenceRuntime::streaming_session(None, []);
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::streaming_session(runtime.clone()));
    for (sequence, request, lane, started_at) in [
        (5, "a", "first", "2026-01-01T00:00:00Z"),
        (8, "b", "second", "2026-01-01T00:00:00.056Z"),
        (10, "same-lane", "first", "2026-01-01T00:00:00.057Z"),
        (12, "far", "third", "2026-01-01T00:00:01Z"),
        (14, "outside", "fourth", "2026-01-01T00:00:01.000001Z"),
    ] {
        register_request(
            &mut inventory,
            sequence,
            sequence,
            request,
            Some(lane),
            started_at,
        )?;
    }
    inventory.seal();
    runtime.push_stream(
        vec![
            event(5, 5, EventKind::Request),
            event(6, 0, EventKind::PrimaryResponsePart),
            event(7, 5, EventKind::ResponseEnd),
            event(8, 8, EventKind::Request),
            event(9, 8, EventKind::ResponseEnd),
            event(10, 10, EventKind::Request),
            event(11, 10, EventKind::ResponseEnd),
            event(12, 12, EventKind::Request),
            event(13, 12, EventKind::ResponseEnd),
            event(14, 14, EventKind::Request),
            event(15, 14, EventKind::ResponseEnd),
        ],
        true,
    )?;

    let head = runtime.expected().unwrap();
    for (value, later_seq) in [
        ("b", Some(8)),
        ("a", None),
        ("same-lane", None),
        ("far", Some(12)),
        ("outside", None),
        ("unknown", None),
    ] {
        assert_eq!(
            inventory.later_exact_source_sequence(
                head,
                &MatchContext {
                    protocol: PROTOCOL,
                    endpoint: &endpoint(),
                    active_case: None,
                    request: &Message(value),
                    request_projection: None,
                    session: None,
                    lane: None,
                    request_session: None,
                    metadata: &(),
                },
            )?,
            later_seq
        );
    }
    assert!(matches!(
        select_request(&inventory, "b")?,
        Selection::NotFound
    ));
    assert_eq!(runtime.expected().unwrap().sequence, 5);
    for value in ["same-lane", "far", "unknown"] {
        assert!(
            matches!(select_request(&inventory, value)?, Selection::Matched(selected)
            if selected.index == 5 && selected.comparison == 1)
        );
    }
    for (sequence, value) in [(5, "a"), (8, "b")] {
        let Selection::Matched(selected) = select_request(&inventory, value)? else {
            anyhow::bail!("request {value} did not match its Source slot");
        };
        assert_eq!(selected.index, sequence);
        assert_eq!(selected.comparison, 0);
        let ticket = inventory.claim(selected.index)?;
        if sequence == 5 {
            runtime.commit_driver(6)?;
        }
        ticket.wait_sequence_delivery().await?;
        assert_eq!(
            inventory.exchanges[sequence]
                .native
                .response
                .project()?
                .values["value"]
                .bytes,
            value
        );
        ticket.try_publish_wire()?;
        inventory.finish(sequence, &ticket, || Ok(()));
    }
    assert_eq!(runtime.expected().unwrap().sequence, 10);
    Ok(())
}

#[test]
fn a_new_mapping_waits_for_a_later_match_verified_without_new_mappings() -> Result<()> {
    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let runtime = SequenceRuntime::streaming_session(None, []);
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::streaming_session(runtime.clone()));
    let mut stream = Vec::new();
    for (i, value) in [
        "head", "first", "x", "x", "x", "x", "x", "x", "eighth", "ninth", "outside",
    ]
    .into_iter()
    .enumerate()
    {
        let seq = (2 * i + 1) as u64;
        register_request(
            &mut inventory,
            seq,
            seq,
            value,
            Some(&format!("connection-{i}")),
            "2026-01-01T00:00:00Z",
        )?;
        for (at, kind) in [(seq, EventKind::Request), (seq + 1, EventKind::ResponseEnd)] {
            let mut entry = event(at, seq, kind);
            entry.source.offset_micros = match i {
                9 => 100_000,
                10 => 100_001,
                _ => i as u64 * 1_000,
            };
            stream.push(entry);
        }
    }
    inventory.seal();
    runtime.push_stream(stream, true)?;
    for (target, known, required_mappings, later, comparisons) in [
        ("head", false, 0, None, 0),
        ("first", true, 0, None, 0),
        ("first", false, 0, Some(3), 1),
        ("first", false, 1, None, 9),
        ("eighth", false, 0, Some(17), 8),
        ("ninth", false, 0, Some(19), 9),
        ("outside", false, 0, None, 9),
    ] {
        let visits = std::cell::Cell::new(0);
        let selection = inventory.select_ranked_request(
            MatchContext {
                protocol: PROTOCOL,
                endpoint: &endpoint(),
                active_case: None,
                request: &Message(target),
                request_projection: None,
                session: None,
                lane: None,
                request_session: None,
                metadata: &(),
            },
            |_| (),
            |e, compared| {
                if e.index != 1 {
                    visits.set(visits.get() + 1);
                }
                Ok(if known {
                    0
                } else {
                    *compared + required_mappings
                })
            },
            |_, _| Ok(()),
        )?;
        let candidate = match selection {
            Selection::PreferLater { later, .. } => Some(later),
            Selection::Matched(_) => None,
            _ => panic!("expected an eligible request for {target}"),
        };
        assert_eq!(candidate, later, "{target}");
        assert_eq!(visits.get(), comparisons, "{target}");
    }
    Ok(())
}

#[test]
fn session_lookahead_uses_request_order_when_descriptors_complete_out_of_order() -> Result<()> {
    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let runtime = SequenceRuntime::streaming_session(None, []);
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::streaming_session(runtime.clone()));
    for (sequence, completion_row, value, lane) in [
        (1, 6, "head", "left"),
        (2, 5, "first", "right"),
        (3, 4, "second", "right"),
    ] {
        register_request(
            &mut inventory,
            sequence,
            completion_row,
            value,
            Some(lane),
            "2026-01-01T00:00:00Z",
        )?;
    }
    inventory.seal();
    runtime.push_stream(
        vec![
            event(1, 1, EventKind::Request),
            event(2, 2, EventKind::Request),
            event(3, 3, EventKind::Request),
            event(4, 3, EventKind::ResponseEnd),
            event(5, 2, EventKind::ResponseEnd),
            event(6, 1, EventKind::ResponseEnd),
        ],
        true,
    )?;

    for (target, preferred) in [("first", Some(2)), ("second", None)] {
        let selected = inventory.select_ranked_request(
            MatchContext {
                protocol: PROTOCOL,
                endpoint: &endpoint(),
                active_case: None,
                request: &Message(target),
                request_projection: None,
                session: None,
                lane: None,
                request_session: None,
                metadata: &(),
            },
            |_| (),
            |_, cost| Ok(*cost),
            |_, _| Ok(()),
        )?;
        let later = match selected {
            Selection::Matched(head) if head.index == 1 => None,
            Selection::PreferLater { current, later } if current.index == 1 => Some(later),
            _ => panic!("expected an eligible head for {target}"),
        };
        assert_eq!(later, preferred, "{target}");
    }

    let _left = inventory.claim(1)?;
    assert!(matches!(
        select_request(&inventory, "first")?,
        Selection::Matched(selected) if selected.index == 2 && selected.comparison == 0
    ));
    let _first = inventory.claim(2)?;
    assert!(matches!(
        select_request(&inventory, "second")?,
        Selection::Matched(selected) if selected.index == 3 && selected.comparison == 0
    ));
    Ok(())
}
