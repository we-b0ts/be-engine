//! Align managed request query slots by name without changing captured bytes.
use serde_json::Value;
use traffic_protocol::message::ProjectedMessage;

fn query(structure: &Value) -> Option<&[Value]> {
    let members = structure.pointer("/uri/query")?.as_array()?.as_slice();
    // Leave signed URL groups in their original byte order for authentication.
    if super::has_presigned_query_marker(structure) {
        return None;
    }
    Some(members)
}

fn sort_positions(members: &[Value]) -> Vec<usize> {
    let mut positions = (0..members.len()).collect::<Vec<_>>();
    // Stable sorting preserves the occurrence sequence within one name.
    positions.sort_by_key(|index| members[*index]["name"].as_str());
    positions
}

pub fn managed_request_candidate_structure(structure: &Value) -> Option<Value> {
    let mut normalized = crate::headers::request_structure_without_deferred_headers(structure)?;
    if let Some(members) = query(&normalized) {
        let sorted = sort_positions(members)
            .into_iter()
            .map(|index| members[index].clone())
            .collect();
        normalized["uri"]["query"] = Value::Array(sorted);
    }
    Some(normalized)
}

pub fn align_managed_request(source: &ProjectedMessage, target: &mut ProjectedMessage) {
    if source.structure["uri"]["query"] == target.structure["uri"]["query"] {
        return;
    }
    if [source, &*target]
        .into_iter()
        .any(super::header_signature_covers_uri)
    {
        return;
    }
    let (Some(source_members), Some(target_members)) =
        (query(&source.structure), query(&target.structure))
    else {
        return;
    };
    if source_members.len() != target_members.len() {
        return;
    }
    let positions = sort_positions(source_members)
        .into_iter()
        .zip(sort_positions(target_members));
    if !positions
        .clone()
        .all(|(left, right)| source_members[left] == target_members[right])
    {
        return;
    }
    let aligned = positions
        .map(|(left, right)| {
            let value = target.values.get(&format!("/uri/query/{right}"))?;
            Some((format!("/uri/query/{left}"), value.clone()))
        })
        .collect::<Option<Vec<_>>>();
    if let Some(aligned) = aligned {
        target.values.extend(aligned);
        target.structure["uri"]["query"] = Value::Array(source_members.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::RequestMessage;
    use traffic_protocol::message::ProtocolMessage;

    fn project(uri: &str) -> ProjectedMessage {
        RequestMessage {
            observation: None,
            uri: uri.into(),
            method: "GET".into(),
            headers: Default::default(),
            body: Default::default(),
        }
        .project()
        .unwrap()
    }

    #[test]
    fn independent_query_names_can_move_within_occurrence_and_equals_rules() {
        let source = project("/p?a=1&b=2&a");
        let mut target = project("/p?b=3&a=4&a");
        assert_eq!(
            managed_request_candidate_structure(&source.structure),
            managed_request_candidate_structure(&target.structure)
        );
        align_managed_request(&source, &mut target);
        assert_eq!(target.structure, source.structure);
        assert_eq!(target.values["/uri/query/0"].bytes, "4");
        assert_eq!(target.values["/uri/query/1"].bytes, "3");
        let mut reordered_occurrence = project("/p?b=3&a&a=4");
        align_managed_request(&source, &mut reordered_occurrence);
        assert_ne!(reordered_occurrence.structure, source.structure);
    }

    #[test]
    fn signed_queries_remain_in_wire_order() {
        let source = project("/p?%58-Amz-Algorithm=AWS4-HMAC-SHA256&a=one");
        let mut target = project("/p?a=one&%58-Amz-Algorithm=AWS4-HMAC-SHA256");
        align_managed_request(&source, &mut target);
        assert_ne!(
            managed_request_candidate_structure(&source.structure),
            managed_request_candidate_structure(&target.structure)
        );
        assert_ne!(target.structure, source.structure);
    }
}
