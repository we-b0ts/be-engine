//! Locate a positive relative TTL independently of the Redis key's policy.
use crate::message::{RequestMessage, location};
use traffic_protocol::message::ProjectedMessage;

pub struct RelativeExpiration {
    location: String,
    millis_per_unit: i64,
}

impl RelativeExpiration {
    pub fn from_request(request: &RequestMessage) -> Option<Self> {
        let args = &request.args;
        let (index, millis_per_unit) = match request.command.as_str() {
            "SET" => {
                let (index, units_per_second) = super::set_expiration(args, b"EX", b"PX")?;
                (index, if units_per_second == 1 { 1000 } else { 1 })
            }
            "SETEX" if args.len() == 3 => (1, 1000),
            "PSETEX" if args.len() == 3 => (1, 1),
            "EXPIRE" if matches!(args.len(), 2 | 3) => (1, 1000),
            "PEXPIRE" if matches!(args.len(), 2 | 3) => (1, 1),
            _ => return None,
        };
        valid_ttl(args.get(index)?, millis_per_unit).then(|| Self {
            location: location(index),
            millis_per_unit,
        })
    }

    pub fn location(&self) -> &str {
        &self.location
    }

    pub fn accepts_value(&self, target: &ProjectedMessage) -> bool {
        target
            .values
            .get(&self.location)
            .is_some_and(|value| valid_ttl(&value.bytes, self.millis_per_unit))
    }
}

fn valid_ttl(bytes: &[u8], millis_per_unit: i64) -> bool {
    matches!(bytes.first(), Some(b'1'..=b'9'))
        && std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| text.parse::<i64>().ok())
            .and_then(|value| value.checked_mul(millis_per_unit))
            .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_protocol::message::ProtocolMessage;

    fn message(command: &str, args: &[&str]) -> RequestMessage {
        RequestMessage {
            command: command.into(),
            observation: None,
            args: args
                .iter()
                .map(|arg| bytes::Bytes::copy_from_slice(arg.as_bytes()))
                .collect(),
            resp_version: 2,
            database: 0,
            username: None,
        }
    }

    #[test]
    fn selects_only_positive_relative_expirations() {
        for (command, args) in [
            ("SET", &["session", "true", "NX", "EX", "593"][..]),
            ("SET", &["session", "true", "PX", "1000"][..]),
            ("SETEX", &["session", "593", "true"][..]),
            ("PSETEX", &["session", "1000", "true"][..]),
            ("EXPIRE", &["session", "593", "GT"][..]),
            ("PEXPIRE", &["session", "1000"][..]),
        ] {
            assert!(RelativeExpiration::from_request(&message(command, args)).is_some());
        }
        for (command, args) in [
            ("SET", &["session", "true", "EXAT", "1700000000"][..]),
            ("SET", &["session", "true", "EX", "593", "PX", "1000"][..]),
            ("SET", &["session", "true", "EX"][..]),
            ("EXPIRE", &["session", "0"][..]),
            ("EXPIRE", &["session", "-1"][..]),
        ] {
            assert!(RelativeExpiration::from_request(&message(command, args)).is_none());
        }
    }

    #[test]
    fn target_ttl_must_be_a_positive_representable_duration() {
        let source = message("SET", &["session", "true", "EX", "593", "NX"]);
        let expiration = RelativeExpiration::from_request(&source).unwrap();
        assert_eq!(expiration.location(), "/args/3");
        let target = |ttl| {
            message("SET", &["session", "true", "EX", ttl, "NX"])
                .project()
                .unwrap()
        };
        assert!(expiration.accepts_value(&target("599")));
        for ttl in ["", "0", "-1", "0599", "invalid", "9223372036854775807"] {
            assert!(!expiration.accepts_value(&target(ttl)));
        }
    }
}
