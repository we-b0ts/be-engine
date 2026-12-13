//! Compare object fields by name, including committed session identity references.
use super::{Comparator, Decisions, Difference, Node, Paths, difference, escape};

impl Comparator<'_> {
    pub(super) fn object(
        &mut self,
        source_node: Node<'_>,
        target_node: Node<'_>,
        paths: &mut Paths,
        decisions: &mut Decisions,
        depth: usize,
    ) -> Result<(), Difference> {
        let source = source_node.projected.as_object().expect("source object");
        let target = target_node.projected.as_object().expect("target object");
        let shared_map = std::ptr::eq(source, target);
        let shared_node = shared_map && source_node.shares_logical_with(target_node);
        let mut renamed = std::collections::BTreeSet::new();
        for (key, value) in source {
            let source_child = source_node.object_child(value, key);
            let missing = || {
                difference(
                    &format!("{}/{}", paths.pair().0, escape(key)),
                    "field presence changed",
                )
            };
            if let Some(ids) = self.references
                && let Some(mapped) = ids.object_name(key).map_err(|_| missing())?
                && mapped != *key
            {
                // A changed name cannot take another field's position, even if
                // both payloads are equal. Preserve both paths for leaf checks.
                let Some((actual, projected)) = target.get_key_value(&mapped) else {
                    return Err(missing());
                };
                if source.contains_key(actual)
                    || target.contains_key(key)
                    || !renamed.insert(actual)
                {
                    return Err(difference(
                        paths.pair().0,
                        "conflicting object key identity",
                    ));
                }
                let (before, after) = paths.pair();
                let mut nested = Paths::new(
                    &format!("{before}/{}", escape(key)),
                    &format!("{after}/{}", escape(actual)),
                );
                self.node(
                    source_child,
                    target_node.object_child(projected, actual),
                    &mut nested,
                    decisions,
                    depth + 1,
                )?;
            } else {
                let target_child = if shared_node {
                    source_child
                } else {
                    let projected = if shared_map {
                        value
                    } else {
                        target.get(key).ok_or_else(missing)?
                    };
                    target_node.object_child(projected, key)
                };
                paths.at_key(key, |paths| {
                    self.node(source_child, target_child, paths, decisions, depth + 1)
                })?;
            }
        }
        if source.len() != target.len() {
            let key = target
                .keys()
                .find(|key| !source.contains_key(*key) && !renamed.contains(*key))
                .expect("extra object property");
            return Err(difference(
                &format!("{}/{}", paths.pair().0, escape(key)),
                "unexpected field",
            ));
        }
        Ok(())
    }
}
