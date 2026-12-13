//! The same complete Session identity may occur under different JSON keys.
//! Never treat an inferred position as a globally reusable identity.
use super::*;
use std::fmt::Write;
use traffic_contract::identity::SessionReferences;

impl PreparedDeliveryGuard for SessionReferences {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
    fn is_current(&self) -> bool {
        SessionReferences::is_current(self)
    }
}

impl BoundValue {
    fn json_document(&self) -> Option<&Value> {
        if self.codec != Codec::Json || !self.document_slot {
            return None;
        }
        let source = self.source.view().logical();
        (source.is_object() || source.is_array()).then_some(source)
    }

    fn claimed(&self, pointer: &str) -> bool {
        self.pointers
            .iter()
            .map(String::as_str)
            .chain(self.protocol_identities.iter().copied())
            .any(|path| traffic_value::path::overlaps(path, pointer))
    }
}

impl PreparedMessage {
    pub(super) fn compare_identity_suffix(&self, source: &[u8], target: &[u8]) -> Option<bool> {
        if !SessionReferences::may_have_uuid_suffix(source)
            && !SessionReferences::may_have_uuid_suffix(target)
        {
            return None;
        }
        self.policy.as_ref()?.session_references()?.suffix_match(
            std::str::from_utf8(source).ok()?,
            std::str::from_utf8(target).ok()?,
        )
    }

    pub(super) fn reference_guard(&self) -> Option<SessionReferences> {
        let ids = self.policy.as_ref()?.session_references()?;
        self.values
            .values()
            .any(|bound| {
                bound.json_document().is_some_and(|source| {
                    visit(source, &mut String::new(), &mut |path, _| {
                        bound.claimed(path).then_some(()).ok_or(())
                    })
                    .is_err()
                })
            })
            .then_some(ids)
    }

    pub(super) fn check_references(
        &self,
        bound: &BoundValue,
        target: &Value,
    ) -> Result<Option<SessionReferences>> {
        let Some(source) = bound.json_document() else {
            return Ok(None);
        };
        let Some(ids) = self
            .policy
            .as_ref()
            .and_then(|p| p.session_references())
            .filter(|ids| !ids.is_empty())
        else {
            return Ok(None);
        };
        visit(source, &mut String::new(), &mut |path, value| {
            if let Some(actual) = target.pointer(path)
                && !ids.matches(value, actual)
                && !bound.claimed(path)
            {
                anyhow::bail!(
                    "JSON reference conflicts with a committed Session identity at {path}"
                );
            }
            Ok::<_, anyhow::Error>(())
        })?;
        Ok(Some(ids))
    }

    pub(super) fn deliver_references(
        &self,
        bound: &BoundValue,
        output: &mut Cow<'_, Value>,
    ) -> Result<Vec<String>> {
        let mut changed = Vec::new();
        let Some(source) = bound.json_document() else {
            return Ok(changed);
        };
        let Some(ids) = self
            .policy
            .as_ref()
            .and_then(|p| p.session_references())
            .filter(|ids| !ids.is_empty())
        else {
            return Ok(changed);
        };
        let mut replace = |path: &str, value: &Value| -> Result<()> {
            if let Some(key) = ids.key(value)
                && let Some(mapped) = ids.target(&key)?
                && mapped != *value
                && !bound.claimed(path)
                && output.pointer(path) == Some(value)
            {
                ensure!(
                    changed.len() < 4096,
                    "identity delivery leaf bound exceeded"
                );
                *output
                    .to_mut()
                    .pointer_mut(path)
                    .context("missing JSON identity reference")? = mapped;
                changed.push(path.to_owned());
            }
            Ok(())
        };
        visit(source, &mut String::new(), &mut replace)?;
        Ok(changed)
    }
}

fn visit<E>(
    value: &Value,
    path: &mut String,
    leaf: &mut impl FnMut(&str, &Value) -> Result<(), E>,
) -> Result<(), E> {
    let len = path.len();
    match value {
        Value::Object(fields) => {
            for (name, child) in fields {
                traffic_value::path::push_segment(path, name);
                visit(child, path, leaf)?;
                path.truncate(len);
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                write!(path, "/{i}").expect("write JSON pointer");
                visit(child, path, leaf)?;
                path.truncate(len);
            }
        }
        Value::String(s) if !s.is_empty() => leaf(path, value)?,
        Value::Number(n) if n.is_i64() || n.is_u64() => leaf(path, value)?,
        _ => {}
    }
    Ok(())
}
