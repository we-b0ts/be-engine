//! Queue work in first-seen order. A Case batch merges repeated scopes but
//! never claims an outstanding API implementation on the same route.
use super::{BTreeMap, Group, Groups, WorkItem};
use std::collections::HashMap;

impl Groups {
    pub(in crate::handoff) fn enqueue(&mut self, group: &str, item: WorkItem, base: &str) {
        self.queue(group, item, base, false);
    }

    pub(in crate::handoff) fn reopen(&mut self, group: &str, item: WorkItem, base: &str) {
        self.queue(group, item, base, true);
    }

    fn work_for(&mut self, group: &str, base: &str) -> &mut Group {
        self.work.entry(group.to_owned()).or_insert_with(|| Group {
            base_commit: base.to_owned(),
            assignment: None,
            items: Vec::new(),
            reviewed: BTreeMap::new(),
            reviews: Vec::new(),
        })
    }

    fn queue(&mut self, group: &str, mut item: WorkItem, base: &str, reopen: bool) {
        let work = self.work_for(group, base);
        if let Some(reviewed) = work.reviewed.get_mut(&item.scope) {
            if reopen {
                for seq in &item.sequences {
                    reviewed.remove(seq);
                }
            } else if item.apis.is_empty() {
                item.sequences.retain(|seq| !reviewed.contains(seq));
            }
        }
        if item.sequences.is_empty() {
            return;
        }
        if work.items.is_empty() {
            base.clone_into(&mut work.base_commit);
        }
        if let Some(existing) = work
            .items
            .iter_mut()
            .find(|existing| existing.scope == item.scope && existing.apis == item.apis)
        {
            // A reopened sequence can carry new policy findings even when
            // it was already queued for this implementer.
            if !reopen && item.sequences.is_subset(&existing.sequences) {
                return;
            }
            existing.sequences.extend(item.sequences);
        } else {
            work.items.push(item);
        }
        work.changed_assignment();
    }

    /// Each batch may contain many methods, findings and repeated owners on
    /// one group. Build a temporary scope index once per affected group.
    pub(in crate::handoff) fn reopen_scopes<'a>(
        &mut self,
        base: &str,
        entries: impl IntoIterator<Item = (&'a str, &'a str, u64)>,
    ) {
        let mut batches = BTreeMap::<_, Vec<_>>::new();
        for (group, scope, seq) in entries {
            batches.entry(group).or_default().push((scope, seq));
        }
        for (group, entries) in batches {
            let work = self.work_for(group, base);
            if work.items.is_empty() {
                base.clone_into(&mut work.base_commit);
            }
            let mut positions = HashMap::with_capacity(entries.len());
            for (index, existing) in work.items.iter().enumerate() {
                if existing.apis.is_empty() {
                    positions.entry(existing.scope.clone()).or_insert(index);
                }
            }
            for (scope, seq) in entries {
                if let Some(reviewed) = work.reviewed.get_mut(scope) {
                    reviewed.remove(&seq);
                }
                if let Some(&index) = positions.get(scope) {
                    work.items[index].sequences.insert(seq);
                } else {
                    positions.insert(scope.to_owned(), work.items.len());
                    work.items.push(WorkItem {
                        scope: scope.to_owned(),
                        sequences: [seq].into(),
                        apis: Vec::new(),
                    });
                }
            }
            // A batch can revise policy findings without adding a new seq.
            // Notify the registered worker once after the entire batch.
            work.changed_assignment();
        }
    }
}
