use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepted_replay_tcp_connections_disable_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(TcpStream::connect(address));

        let (server, _) = accept_replay_tcp_connection(&listener).await.unwrap();
        let _client = client.await.unwrap().unwrap();

        assert!(server.nodelay().unwrap());
    }

    #[test]
    fn replay_target_requires_the_recorded_port_when_multiple_targets_are_loaded() {
        let targets = vec![
            ReplayTarget {
                host: "cache.internal".to_string(),
                port: 9447,
                fake_ip: "198.19.0.2".parse().unwrap(),
                protocol: ReplayProtocol::Redis,
            },
            ReplayTarget {
                host: "redis.internal".to_string(),
                port: 9352,
                fake_ip: "198.19.0.2".parse().unwrap(),
                protocol: ReplayProtocol::Redis,
            },
        ];

        let matched =
            replay_target_for_original(Some("198.19.0.2:9352".parse().unwrap()), &targets).unwrap();
        assert_eq!(matched.protocol, ReplayProtocol::Redis);
        assert!(
            replay_target_for_original(Some("198.19.0.2:9351".parse().unwrap()), &targets)
                .is_none()
        );
    }
}

#[test]
fn direct_gateway_without_conntrack_requires_an_exact_recorded_listener() {
    let target = ReplayTarget {
        host: "recorded.test".into(),
        fake_ip: "127.33.0.1".parse().unwrap(),
        port: 12345,
        protocol: ReplayProtocol::Redis,
    };
    let targets = [target];
    let listener = "127.33.0.1:12345".parse().unwrap();
    assert!(recorded_tcp_endpoint(None, Some(listener), &targets).is_some());
    assert!(recorded_tcp_endpoint(None, None, &targets).is_none());
    for wrong in [
        "127.33.0.2:12345",
        "127.33.0.1:12346",
        "0.0.0.0:12345",
        "[::1]:12345",
    ] {
        let wrong = wrong.parse().unwrap();
        assert!(recorded_tcp_endpoint(None, Some(wrong), &targets).is_none());
        assert!(recorded_tcp_endpoint(Some(wrong), Some(listener), &targets).is_none());
        assert!(recorded_tcp_endpoint(Some(listener), Some(wrong), &targets).is_some());
    }
}
