use super::*;
use traffic_policy::{Observations, PolicyProvider};

fn one(scope: ScopeKey, pair: (i128, i128)) -> TimestampObservations {
    TimestampObservations::one("dependency".into(), Some("response".into()), scope, pair)
}

#[test]
fn repeated_frames_deduplicate_and_validate_relationships() {
    let mut state = one(ScopeKey::Shared, (1, 61));
    for _ in 0..1000 {
        state.merge(&one(ScopeKey::Shared, (1, 61))).unwrap();
    }
    assert_eq!(state.groups.values().next().unwrap().len(), 1);
    assert!(state.merge(&one(ScopeKey::Shared, (1, 62))).is_err());
}

#[test]
fn all_non_shared_scopes_use_one_bounded_relationship_budget() {
    let mut state = TimestampObservations::default();
    for index in 0..MAX_OBSERVATIONS {
        state
            .merge(&one(
                ScopeKey::ArrayElement(format!("/blocks/{index}")),
                (1, 101),
            ))
            .unwrap();
    }
    assert!(
        state
            .merge(&one(ScopeKey::Entity([0; 32]), (1, 101)))
            .is_err()
    );
    state
        .merge(&one(ScopeKey::ArrayElement("/blocks/0".into()), (1, 101)))
        .unwrap();
    assert_eq!(state.groups.len(), MAX_OBSERVATIONS);
}

#[test]
fn failed_observation_merge_keeps_previous_state() {
    let descriptor = crate::TimestampPolicy.descriptor();
    let mut state = Observations::default();
    state
        .observe(&descriptor, Box::new(one(ScopeKey::Shared, (1, 61))))
        .unwrap();
    let mut other = one(ScopeKey::ArrayElement("/block/0".into()), (1, 61));
    other.merge(&one(ScopeKey::Shared, (1, 62))).unwrap();
    assert!(state.observe(&descriptor, Box::new(other)).is_err());
    // This relationship would conflict with the rejected incoming array scope.
    state
        .observe(
            &descriptor,
            Box::new(one(ScopeKey::ArrayElement("/block/0".into()), (1, 62))),
        )
        .unwrap();
}

#[test]
fn prepared_timestamp_update_is_visible_only_after_commit() {
    let descriptor = crate::TimestampPolicy.descriptor();
    let mut state = Observations::default();
    state
        .observe(&descriptor, Box::new(one(ScopeKey::Shared, (1, 61))))
        .unwrap();
    let scope = ScopeKey::ArrayElement("/block/0".into());
    let discarded = state
        .prepare(&descriptor, Box::new(one(scope.clone(), (1, 61))))
        .unwrap();
    drop(discarded);
    let kept = state
        .prepare(&descriptor, Box::new(one(scope.clone(), (1, 62))))
        .unwrap();
    state.commit(kept);
    assert!(
        state
            .observe(&descriptor, Box::new(one(scope.clone(), (1, 61))))
            .is_err()
    );
    state
        .observe(&descriptor, Box::new(one(scope, (1, 62))))
        .unwrap();
}

#[test]
fn batch_update_deduplicates_pairs_and_commits_multiple_scopes_in_place() {
    let first = ScopeKey::ArrayElement("/items/0".into());
    let second = ScopeKey::ArrayElement("/items/1".into());
    let mut state = one(first.clone(), (1, 61));
    let mut incoming = one(first.clone(), (1, 61));
    incoming.merge(&one(first.clone(), (2, 62))).unwrap();
    incoming.merge(&one(second.clone(), (1, 80))).unwrap();
    let update = state
        .prepare_update(&incoming)
        .unwrap()
        .expect("incremental update");
    assert_eq!(state.scoped_count, 1);
    update(&mut state);
    assert_eq!(state.scoped_count, 3);
    assert_eq!(state.groups.len(), 2);
    state.merge(&incoming).unwrap();
    assert_eq!(state.scoped_count, 3);
    assert!(state.prepare_update(&one(first, (2, 63))).is_err());
    assert!(state.prepare_update(&one(second, (1, 81))).is_err());
}

#[test]
fn batch_limit_counts_new_pairs_across_scopes_before_commit() {
    let mut state = TimestampObservations::default();
    for i in 0..MAX_OBSERVATIONS - 1 {
        state
            .merge(&one(ScopeKey::ArrayElement(i.to_string()), (1, 61)))
            .unwrap();
    }
    let mut incoming = one(ScopeKey::ArrayElement("0".into()), (1, 61));
    incoming
        .merge(&one(ScopeKey::Entity([0; 32]), (1, 62)))
        .unwrap();
    let allowed = state.prepare_update(&incoming).unwrap().unwrap();
    incoming
        .merge(&one(ScopeKey::Entity([1; 32]), (1, 63)))
        .unwrap();
    assert!(state.prepare_update(&incoming).is_err());
    assert_eq!(state.scoped_count, MAX_OBSERVATIONS - 1);
    allowed(&mut state);
    assert_eq!(state.scoped_count, MAX_OBSERVATIONS);
}

#[test]
fn shared_group_limit_includes_every_new_pair_but_excludes_duplicates() {
    let mut state = one(ScopeKey::Shared, (0, 60));
    // Fill the group with an already consistent history in linear time.
    let history = state.groups.values_mut().next().unwrap();
    let limit = MAX_OBSERVATIONS as i128;
    history.extend((1..limit - 1).map(|i| (i, i + 60)));
    let mut incoming = one(ScopeKey::Shared, (0, 60));
    incoming
        .merge(&one(ScopeKey::Shared, (limit, limit + 60)))
        .unwrap();
    let allowed = state.prepare_update(&incoming).unwrap().unwrap();
    incoming
        .merge(&one(ScopeKey::Shared, (limit + 1, limit + 61)))
        .unwrap();
    assert!(state.merge(&incoming).is_err());
    assert_eq!(
        state.groups.values().next().unwrap().len(),
        MAX_OBSERVATIONS - 1
    );
    allowed(&mut state);
    assert_eq!(
        state.groups.values().next().unwrap().len(),
        MAX_OBSERVATIONS
    );
}
