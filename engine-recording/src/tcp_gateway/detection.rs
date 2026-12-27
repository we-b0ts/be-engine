pub use traffic_engine_transport::detection::*;

#[cfg(test)]
pub fn detect_client_protocol(bytes: &[u8]) -> Detection {
    detect_client_protocol_with(bytes, &crate::protocols::default_providers()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_registered_client_protocols() {
        assert_eq!(
            detect_client_protocol(b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"),
            Detection::Match(DetectedProtocol::Registered(crate::protocols::REDIS))
        );
        assert_eq!(
            detect_client_protocol(b"GET /items HTTP/1.1\r\n"),
            Detection::Match(DetectedProtocol::Registered(crate::protocols::HTTP))
        );
        assert_eq!(
            detect_client_protocol(b"GET /items\r\n"),
            Detection::NoMatch
        );
    }

    #[test]
    fn absent_protocol_implementations_have_no_native_recognition() {
        for bytes in [b"get key\r\n".as_slice(), &[0x80, 0x00], &[0xf1, 0xf1]] {
            assert_eq!(detect_client_protocol(bytes), Detection::NoMatch);
        }
    }

    #[test]
    fn fragmented_registered_commands_wait_for_their_native_prefix() {
        assert_eq!(
            detect_client_protocol(b"PROPFIND /items HTTP/1."),
            Detection::NeedMore
        );
        let redis = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
        let command_prefix = b"*2\r\n$3\r\nGET\r\n".len();
        for end in 1..command_prefix {
            assert_eq!(detect_client_protocol(&redis[..end]), Detection::NeedMore);
        }
        for end in command_prefix..=redis.len() {
            assert_eq!(
                detect_client_protocol(&redis[..end]),
                Detection::Match(DetectedProtocol::Registered(crate::protocols::REDIS))
            );
        }
    }
}
