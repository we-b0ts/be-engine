//! Convert typed aliases to wire field numbers and repeated occurrences.
use std::{collections::BTreeMap, fmt::Write as _};

use super::{Content, Document, Message};

impl Document {
    pub(crate) fn positions(&self) -> BTreeMap<String, String> {
        let mut positions = BTreeMap::new();
        self.message
            .collect_positions(&mut String::new(), &mut positions);
        positions
    }
}

impl Message {
    fn collect_positions(&self, path: &mut String, positions: &mut BTreeMap<String, String>) {
        for field in &self.fields {
            let parent = path.len();
            write!(path, "/{}", field.number).expect("String formatting is infallible");
            match &field.content {
                Content::Raw => (),
                Content::Scalar {
                    pointer, repeated, ..
                } => {
                    insert(path, pointer, *repeated, positions);
                }
                Content::Packed { elements, .. } => {
                    for element in elements {
                        insert(path, &element.pointer, true, positions);
                    }
                }
                Content::Message {
                    message,
                    occurrence,
                } => {
                    if let Some(index) = occurrence {
                        write!(path, "[{index}]").expect("String formatting is infallible");
                    }
                    message.collect_positions(path, positions);
                }
            }
            path.truncate(parent);
        }
    }
}

fn insert(path: &str, pointer: &str, repeated: bool, positions: &mut BTreeMap<String, String>) {
    let position = if repeated {
        let index = pointer
            .rsplit('/')
            .next()
            .expect("repeated pointer has an index");
        format!("{path}[{index}]")
    } else {
        path.to_owned()
    };
    positions.insert(pointer.to_owned(), position);
}
