//! Bounded immutable codec-group preparation. No observation, decision or clock is cached.
use super::*;
use std::{cell::RefCell, collections::VecDeque};

const MAX_GROUPS: usize = 64;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_INPUTS: usize = 256;
struct Group {
    key: Vec<usize>,
    // Explicit execution contexts may rebind inputs. A native selection
    // instead uses the installations already pinned by the input plans.
    provider: Option<traffic_value::codec::CodecIdentity>,
    // Owning every identity prevents allocator-address reuse from producing a hit.
    _inputs: Vec<Arc<CodecPlan>>,
    plan: Arc<CodecPlan>,
    bytes: usize,
}
#[derive(Default)]
struct Cache {
    groups: VecDeque<Group>,
    bytes: usize,
}
thread_local! { static CACHE: RefCell<Cache> = RefCell::new(Cache::default()); }

pub(super) fn codec<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    rules: &[&R],
) -> Result<Arc<CodecPlan>> {
    let first = rules
        .first()
        .context("value comparison requires selected rules")?;
    let first = first.binding();
    if context.codecs.owns(first.codec_plan.prepared())
        && rules[1..]
            .iter()
            .all(|rule| rule.binding().codec == first.codec)
    {
        return Ok(Arc::clone(first.codec_plan));
    }
    let provider = context
        .codecs
        .installation_identity(first.codec.id())
        .context("selected codec is not installed")?;
    cached(
        Some(provider),
        rules.iter().map(|rule| rule.binding().codec_plan),
        || {
            let merged = merged_codec(context, rules)?;
            Ok(Arc::new(CodecPlan::compile(&merged, context.codecs)?))
        },
    )
}

/// Use only the installations pinned by these plans. The order of
/// declarations seen by a provider is stable across selection and preflight.
pub fn selected<'a>(
    plans: impl Iterator<Item = (&'a str, &'a Arc<CodecPlan>)> + Clone,
) -> Result<Option<Arc<CodecPlan>>> {
    let mut check = plans.clone();
    let Some((_, first)) = check.next() else {
        return Ok(None);
    };
    if check.all(|(_, plan)| first.prepared().same_layout(plan.prepared())) {
        return Ok(Some(first.clone()));
    }
    cached(None, plans.clone().map(|(_, plan)| plan), || {
        let mut ordered = plans.collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|(id, _)| *id);
        let merged = ordered[0]
            .1
            .merged(ordered[1..].iter().map(|(_, plan)| plan.as_ref()))?;
        Ok(Arc::new(merged))
    })
    .map(Some)
}

fn cached<'a>(
    provider: Option<traffic_value::codec::CodecIdentity>,
    plans: impl Iterator<Item = &'a Arc<CodecPlan>> + Clone,
    build: impl FnOnce() -> Result<Arc<CodecPlan>>,
) -> Result<Arc<CodecPlan>> {
    let mut key = plans
        .clone()
        .take(MAX_INPUTS + 1)
        .map(|plan| Arc::as_ptr(plan) as usize)
        .collect::<Vec<_>>();
    if key.len() > MAX_INPUTS {
        return build();
    }
    key.sort_unstable();
    key.dedup();
    if let Some(plan) = CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let position = cache
            .groups
            .iter()
            .position(|entry| entry.key == key && entry.provider == provider)?;
        let group = cache.groups.remove(position)?;
        let plan = group.plan.clone();
        cache.groups.push_back(group);
        Some(plan)
    }) {
        return Ok(plan);
    }
    let plan = build()?;
    let mut inputs = plans.collect::<Vec<_>>();
    inputs.sort_unstable_by_key(|plan| Arc::as_ptr(*plan));
    inputs.dedup_by_key(|plan| Arc::as_ptr(*plan));
    let bytes = estimated_bytes(&plan)
        + inputs.iter().map(|p| estimated_bytes(p)).sum::<usize>()
        + key.len() * (std::mem::size_of::<usize>() + std::mem::size_of::<Arc<CodecPlan>>())
        + std::mem::size_of::<Group>();
    if bytes <= MAX_BYTES {
        let inputs = inputs.into_iter().cloned().collect();
        CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            while cache.groups.len() >= MAX_GROUPS || cache.bytes + bytes > MAX_BYTES {
                let Some(evicted) = cache.groups.pop_front() else {
                    break;
                };
                cache.bytes -= evicted.bytes;
            }
            cache.bytes += bytes;
            cache.groups.push_back(Group {
                key,
                provider,
                _inputs: inputs,
                plan: plan.clone(),
                bytes,
            });
        });
    }
    Ok(plan)
}
#[cfg(any(test, feature = "test-support"))]
pub fn clear() {
    CACHE.with(|cache| *cache.borrow_mut() = Cache::default());
}

fn estimated_bytes(plan: &CodecPlan) -> usize {
    serde_json::to_vec(plan.prepared().configuration()).map_or(MAX_BYTES + 1, |configuration| {
        configuration.len().saturating_mul(128)
    })
}

#[cfg(any(test, feature = "test-support"))]
pub fn occupancy() -> (usize, usize) {
    CACHE.with(|cache| {
        let cache = cache.borrow();
        (cache.groups.len(), cache.bytes)
    })
}
