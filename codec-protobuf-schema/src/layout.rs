//! Construct a checked field tree before inspecting any message bytes.
use super::{ProtobufCodec, ProtobufType};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct FieldLayout {
    field: Option<BoundField>,
    children: BTreeMap<u32, FieldLayout>,
}

/// One field relative to the nearest declared parent message. The decoded
/// segments address the projection and the escaped pointer addresses its wire data.
#[derive(Debug)]
pub struct BoundField {
    pub segments: Vec<String>,
    pub pointer: String,
    pub field_type: ProtobufType,
    pub repeated: bool,
}

impl FieldLayout {
    pub fn children(&self) -> &BTreeMap<u32, Self> {
        &self.children
    }

    pub fn field(&self) -> Option<&BoundField> {
        self.field.as_ref()
    }

    // Fields start with their full aliases. Make them relative in post-order
    // so every descendant can still validate its declared parent scope.
    fn resolve_scopes(&mut self, parent: &[String]) -> Result<()> {
        let Some(field) = self.field.as_mut() else {
            for child in self.children.values_mut() {
                child.resolve_scopes(parent)?;
            }
            return Ok(());
        };
        let relative = field
            .segments
            .strip_prefix(parent)
            .context("Protobuf alias is outside its parent message")?;
        ensure!(
            !relative.is_empty() && !relative.iter().any(|segment| segment == "*"),
            "Protobuf wildcard requires an explicitly repeated message ancestor"
        );
        for segment in relative {
            traffic_value::path::push_segment(&mut field.pointer, segment);
        }
        if !self.children.is_empty() {
            ensure!(
                field.field_type == ProtobufType::Message,
                "scalar Protobuf binding cannot have child fields"
            );
            if field.repeated {
                field.segments.push("*".into());
            }
            for child in self.children.values_mut() {
                child.resolve_scopes(&field.segments)?;
            }
            if field.repeated {
                field.segments.pop();
            }
        }
        field.segments.drain(..parent.len());
        Ok(())
    }
}

impl ProtobufCodec {
    /// Bound a growing union before allocating a complete wire layout.
    pub fn check_binding_limit(&self) -> Result<()> {
        ensure!(
            self.fields.len() <= 256,
            "Protobuf accepts at most 256 typed bindings"
        );
        Ok(())
    }

    pub fn layout(&self) -> Result<FieldLayout> {
        self.check_binding_limit()?;
        let mut root = FieldLayout::default();
        for (alias, field) in &self.fields {
            ensure!(
                alias.starts_with('/') && !alias.contains('\0'),
                "Protobuf aliases require a non-root application pointer"
            );
            traffic_value::path::validate(alias, true)?;
            ensure!(
                !field.field_path.is_empty()
                    && field.field_path.len() <= 32
                    && field
                        .field_path
                        .iter()
                        .all(|number| (1..(1 << 29)).contains(number)
                            && !(19_000..=19_999).contains(number)),
                "invalid Protobuf wire path"
            );
            // A child alias is legal only inside the same declared message.
            // Looking up the nearest declared parent is sufficient by transitivity.
            let mut scope = alias.as_str();
            while let Some((ancestor, _)) = scope.rsplit_once('/') {
                if let Some(parent) = self.fields.get(ancestor) {
                    ensure!(
                        parent.field_type == ProtobufType::Message
                            && parent.field_path.len() < field.field_path.len()
                            && field.field_path.starts_with(&parent.field_path),
                        "Protobuf alias {alias:?} conflicts with parent binding {ancestor:?}"
                    );
                    break;
                }
                scope = ancestor;
            }
            let mut current = &mut root;
            for number in &field.field_path {
                current = current.children.entry(*number).or_default();
            }
            ensure!(current.field.is_none(), "duplicate Protobuf wire path");
            current.field = Some(BoundField {
                segments: segments(alias),
                pointer: String::new(),
                field_type: field.field_type,
                repeated: field.repeated,
            });
        }
        root.resolve_scopes(&[])?;
        Ok(root)
    }
}

fn segments(pointer: &str) -> Vec<String> {
    pointer
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect()
}
