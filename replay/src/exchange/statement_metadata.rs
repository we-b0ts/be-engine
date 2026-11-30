//! Look up Source column metadata without claiming execution or releasing a reply.
use super::*;

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn statement_metadata(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        template: &dyn ProtocolMessage,
        session: &RequestSession,
        head: crate::SourceEvent,
        scanned_through: &mut Option<usize>,
    ) -> Option<Arc<dyn MessageEncoder>> {
        let matches = |exchange: &PreparedExchange<R>| {
            exchange
                .native
                .request()
                .is_some_and(|source| template.matches_statement_template(source))
        };
        let expected = self
            .expected_request(protocol, endpoint, None, session)
            .filter(|exchange| matches(exchange));
        let future = || {
            if let Some(end) = self.exchanges.last_stream_index()
                && scanned_through.replace(end) == Some(end)
            {
                return None;
            }
            self.exchanges
                .iter()
                .filter_map(|exchange| {
                    let capture = exchange.source.capture.as_ref()?;
                    (capture.semantic_required
                        && capture.sequence >= head.sequence
                        && exchange.source.source.is_run_owned()
                        && exchange.protocol == protocol
                        && exchange.native.endpoint == *endpoint
                        && self
                            .lifecycle
                            .live_status(exchange.index, exchange.status)
                            .is_available()
                        && self.sessions.accepts(
                            protocol,
                            endpoint,
                            exchange.native.lane.as_deref(),
                            None,
                        )
                        && accepts_session(exchange.session_step.as_ref(), Some(session))
                        && matches(exchange))
                    .then_some((capture.sequence, exchange))
                })
                .min_by_key(|(sequence, _)| *sequence)
                .map(|(_, exchange)| exchange)
        };
        expected
            .or_else(future)
            .map(|exchange| exchange.native.response.clone())
    }
}
