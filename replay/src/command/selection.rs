//! Select a value and its priority in one visit, independently of how a
//! protocol compares requests. Only the first eligible fallback is retained.
use super::{CommandExchangeScope, PreferredMatch, ReplaySource, scope_matches};

pub(crate) enum Candidate<T> {
    Preferred(T),
    Deferred(T),
}

pub(crate) fn choose<T: CommandExchangeScope, V, E>(
    exchanges: &(impl std::ops::Index<usize, Output = T> + ?Sized),
    active_case_id: Option<&str>,
    case_candidates: impl IntoIterator<Item = usize>,
    run_candidates: impl IntoIterator<Item = usize>,
    mut inspect: impl FnMut(usize, &T) -> Result<Option<Candidate<V>>, E>,
    lane_blocker: impl Fn(usize) -> Option<usize>,
) -> Result<PreferredMatch<V>, E> {
    let case = in_scope(
        exchanges,
        case_candidates,
        ReplaySource::Case,
        active_case_id,
        &mut inspect,
        &lane_blocker,
    )?;
    if matches!(case, PreferredMatch::Matched(_)) {
        return Ok(case);
    }
    let run = in_scope(
        exchanges,
        run_candidates,
        ReplaySource::Startup,
        None,
        &mut inspect,
        &lane_blocker,
    )?;
    // A runnable exchange beats a blocked one across scopes. Preserve a
    // local blocker when neither scope can advance.
    Ok(match (case, run) {
        (_, matched @ PreferredMatch::Matched(_)) => matched,
        (blocked @ PreferredMatch::LaneBlocked { .. }, _) => blocked,
        (_, other) => other,
    })
}

fn in_scope<T: CommandExchangeScope, V, E>(
    exchanges: &(impl std::ops::Index<usize, Output = T> + ?Sized),
    candidates: impl IntoIterator<Item = usize>,
    source: ReplaySource,
    case_id: Option<&str>,
    inspect: &mut impl FnMut(usize, &T) -> Result<Option<Candidate<V>>, E>,
    lane_blocker: &impl Fn(usize) -> Option<usize>,
) -> Result<PreferredMatch<V>, E> {
    let mut first_blocked = None;
    let mut first_deferred = None;
    let mut preferred_blocked = None;
    for index in candidates {
        let exchange = &exchanges[index];
        if !scope_matches(exchange, source, case_id) {
            continue;
        }
        let Some(candidate) = inspect(index, exchange)? else {
            continue;
        };
        match (candidate, lane_blocker(index)) {
            (Candidate::Preferred(value), None) => return Ok(PreferredMatch::Matched(value)),
            (Candidate::Deferred(value), None) => {
                first_deferred.get_or_insert(value);
            }
            (Candidate::Preferred(_), Some(blocker)) => {
                preferred_blocked.get_or_insert((index, blocker));
            }
            (Candidate::Deferred(_), Some(blocker)) => {
                first_blocked.get_or_insert((index, blocker));
            }
        }
    }
    // A required match blocked by its own connection takes precedence over
    // a deferred one. Equal priorities always retain Source order.
    Ok(match (preferred_blocked, first_deferred, first_blocked) {
        (Some((candidate, blocker)), _, _) => PreferredMatch::LaneBlocked { candidate, blocker },
        (_, Some(value), _) => PreferredMatch::Matched(value),
        (_, _, Some((candidate, blocker))) => PreferredMatch::LaneBlocked { candidate, blocker },
        _ => PreferredMatch::NotFound,
    })
}
