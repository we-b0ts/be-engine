//! Derived JSON replies are separate from normal Source request arbitration.
use super::*;
use std::{
    net::SocketAddrV4,
    sync::atomic::{AtomicBool, Ordering},
};
use traffic_model::observation::RequestScope;
use traffic_protocol::connection::{DerivedHttpResponse, DirectHttpRequest};
use traffic_recording_store::session::ownership::{OwnershipOverrides, missing_http::Exchange};

#[derive(Default)]
pub(in crate::replay) struct Gaps(Vec<Gap>);

impl std::fmt::Debug for Gaps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.receipts()).finish()
    }
}

struct Gap {
    case: Uuid,
    entry: Exchange,
    claimed: bool,
    delivered: Arc<AtomicBool>,
}

#[derive(Debug, Serialize)]
pub(super) struct Receipt {
    case_request_seq: u64,
    after_response_seq: u64,
    before_request_seq: u64,
    claimed: bool,
    delivered: bool,
}

impl Gaps {
    pub(super) fn load(plan: Option<&mut OwnershipOverrides>) -> Result<Self> {
        let mut gaps = Self::default();
        if let Some(plan) = plan {
            for entry in std::mem::take(&mut plan.missing_http_exchanges) {
                entry.check()?;
                let case = *plan
                    .generated_cases
                    .get(&entry.case_request_seq)
                    .context("missing HTTP entry has no Case")?;
                gaps.0.push(Gap {
                    case,
                    entry,
                    claimed: false,
                    delivered: Default::default(),
                });
            }
        }
        Ok(gaps)
    }

    pub(super) fn check_targets(&self, targets: &[ReplayTarget]) -> Result<()> {
        for gap in &self.0 {
            let addr = gap.entry.request.authority;
            ensure!(
                !targets.iter().any(|t| t.port == addr.port()
                    && (t.fake_ip == *addr.ip() || t.host == addr.ip().to_string())),
                "derived HTTP endpoint conflicts with a recorded target for Case {}",
                gap.entry.case_request_seq
            );
        }
        Ok(())
    }

    pub(in crate::replay) fn target(&self, addr: SocketAddrV4) -> Option<ReplayTarget> {
        self.0
            .iter()
            .any(|g| g.entry.request.authority == addr)
            .then(|| ReplayTarget {
                host: addr.ip().to_string(),
                fake_ip: *addr.ip(),
                port: addr.port(),
                protocol: ReplayProtocol::new(traffic_protocol::ProtocolId::new("http")),
            })
    }

    pub(in crate::replay) fn claim(
        &mut self,
        addr: SocketAddrV4,
        req: DirectHttpRequest<'_>,
        last: u64,
    ) -> Result<DerivedHttpResponse> {
        let g = self
            .0
            .iter_mut()
            .find(|g| {
                let r = &g.entry;
                req.scope == RequestScope::Case { case_id: g.case }
                    && r.request.authority == addr
                    && (r.after_response_seq..r.before_request_seq).contains(&last)
            })
            .with_context(|| {
                format!("no derived HTTP gap for this Case and endpoint after seq {last}")
            })?;
        let r = &g.entry;
        let expected = &r.request;
        ensure!(
            !g.claimed,
            "derived HTTP request repeated for Case {} before {}",
            r.case_request_seq,
            r.before_request_seq
        );
        let header = |name: &str, value: &str| {
            req.headers
                .get(name)
                .is_some_and(|v| v.as_slice() == [value])
        };
        ensure!(
            req.method == expected.method
                && req.path == expected.path
                && header("host", &addr.to_string())
                && req.body == expected.body.as_bytes()
                && expected.headers.iter().all(|(k, v)| header(k, v)),
            "derived HTTP request differs in method, authority, path, headers or body for Case {} before {}",
            r.case_request_seq,
            r.before_request_seq
        );
        g.claimed = true;
        let delivered = g.delivered.clone();
        Ok(DerivedHttpResponse {
            status: r.response.status,
            json: r.response.body.clone(),
            delivered: Box::new(move || delivered.store(true, Ordering::Release)),
        })
    }

    pub(super) fn receipts(&self) -> Vec<Receipt> {
        self.0
            .iter()
            .map(|g| Receipt {
                case_request_seq: g.entry.case_request_seq,
                after_response_seq: g.entry.after_response_seq,
                before_request_seq: g.entry.before_request_seq,
                claimed: g.claimed,
                delivered: g.delivered.load(Ordering::Acquire),
            })
            .collect()
    }

    pub(super) fn verify(&self) -> Result<()> {
        for g in &self.0 {
            ensure!(
                g.delivered.load(Ordering::Acquire),
                "missing derived HTTP delivery for Case {} before {}",
                g.entry.case_request_seq,
                g.entry.before_request_seq
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_receipts_stay_in_the_report_without_overflowing_driver_progress() -> Result<()> {
        let runtime = SequenceRuntime::new(SequencePlan::compile([SourceEvent {
            sequence: 12_000,
            dependency_sequence: 0,
            offset_micros: 0,
            kind: EventKind::PrimaryRequest,
        }])?);
        let mut session = Session::new(runtime, Duration::from_secs(1));
        for index in 0..512 {
            let entry: Exchange = serde_json::from_value(serde_json::json!({
                "case_request_seq":index*10+1,"after_response_seq":index*10+5,"before_request_seq":index*10+8,
                "provenance":"derived","request":{"authority":"192.0.2.7:8080",
                "method":"POST","path":"/probe","headers":{"x-v":"1"},"body":"{}"},
                "response":{"status":200,"body":"{}"}
            }))?;
            entry.check()?;
            session.missing_http.0.push(Gap {
                entry,
                case: Uuid::new_v4(),
                claimed: true,
                delivered: Arc::new(AtomicBool::new(true)),
            });
        }
        session.missing_http.verify()?;
        let complete = serde_json::to_value(session.report())?;
        assert_eq!(
            complete["derived_http_exchanges"].as_array().unwrap().len(),
            512
        );
        assert_eq!(complete["derived_http_exchanges"][511]["delivered"], true);
        let status = session.response(None);
        let bytes = serde_json::to_vec(&status)?.len();
        eprintln!(
            "full report {} bytes, driver progress {bytes} bytes",
            serde_json::to_vec(&complete)?.len()
        );
        assert!(bytes < 1024, "driver reads are bounded, got {bytes}");
        assert_eq!(status["session_events"]["expected"]["sequence"], 12_000);
        assert!(
            status["session_events"]
                .get("derived_http_exchanges")
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn missing_http_requires_exact_endpoint_case_bounds_and_receipt() -> Result<()> {
        let addr = "192.0.2.7:8080".parse()?;
        let case = Uuid::new_v4();
        let entry: Exchange = serde_json::from_value(serde_json::json!({
            "case_request_seq":1,"after_response_seq":5,"before_request_seq":8,
            "provenance":"derived","request":{"authority":"192.0.2.7:8080",
            "method":"POST","path":"/probe","headers":{"x-v":"1"},"body":"{}"},
            "response":{"status":200,"body":"{}"}
        }))?;
        entry.check()?;
        let mut g = Gaps(vec![Gap {
            entry,
            case,
            claimed: false,
            delivered: Default::default(),
        }]);
        let target = g.target(addr).unwrap();
        assert!(g.check_targets(&[target]).is_err());
        assert!(g.target("192.0.2.7:81".parse()?).is_none());
        let headers = BTreeMap::from([
            ("host".into(), vec!["192.0.2.7:8080".into()]),
            ("x-v".into(), vec!["1".into()]),
        ]);
        let req = || DirectHttpRequest {
            scope: RequestScope::Case { case_id: case },
            method: "POST",
            path: "/probe",
            headers: &headers,
            body: b"{}",
        };
        for wrong in [
            DirectHttpRequest {
                scope: RequestScope::Process,
                ..req()
            },
            DirectHttpRequest {
                scope: RequestScope::Case {
                    case_id: Uuid::new_v4(),
                },
                ..req()
            },
            DirectHttpRequest {
                path: "/probe?foo",
                ..req()
            },
            DirectHttpRequest {
                method: "GET",
                ..req()
            },
            DirectHttpRequest {
                body: b"{ }",
                ..req()
            },
            DirectHttpRequest {
                headers: &BTreeMap::new(),
                ..req()
            },
        ] {
            assert!(g.claim(addr, wrong, 6).is_err());
        }
        assert!(g.claim(addr, req(), 4).is_err());
        assert!(g.claim(addr, req(), 8).is_err());
        assert!(g.claim("192.0.2.7:81".parse()?, req(), 6).is_err());
        let response = g.claim(addr, req(), 7)?;
        assert!(g.claim(addr, req(), 7).is_err());
        assert!(g.verify().is_err());
        (response.delivered)();
        assert!(g.receipts()[0].delivered);
        g.verify()
    }
}
