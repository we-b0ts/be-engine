//! Compare an explicitly selected Redis TTL while retaining every other slot.
use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy_value::host::{NativeRequestFallback, ValueRuleHost};
use traffic_protocol::message::ProtocolMessage;
use traffic_protocol_redis::{expiration::relative::RelativeExpiration, message::RequestMessage};

pub(super) struct Fallback(RelativeExpiration);

impl Fallback {
    pub(super) fn select(
        message: &dyn ProtocolMessage,
        policy: &dyn ValueRuleHost,
    ) -> Option<Self> {
        let request = message.as_any()?.downcast_ref::<RequestMessage>()?;
        let key = request.args.first()?;
        if !policy.redis_dynamic_ttl(key) {
            return None;
        }
        RelativeExpiration::from_request(request).map(Self)
    }
}

impl NativeRequestFallback for Fallback {
    fn compare(
        &self,
        _: &traffic_protocol::message::ProjectedMessage,
        target: &traffic_protocol::message::ProjectedMessage,
        unmatched: &mut Vec<&str>,
        _: AnchorClocks,
    ) -> Comparison {
        let mut result = Comparison::default();
        if unmatched.contains(&self.0.location()) && self.0.accepts_value(target) {
            unmatched.retain(|location| *location != self.0.location());
            result.evaluated.insert("builtin.redis.dynamic_ttl".into());
        }
        result
    }
}
