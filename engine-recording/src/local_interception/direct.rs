//! Intercept literal addresses for a single managed session without adding host routes.
use std::{collections::BTreeSet, net::SocketAddrV4};

use super::*;

#[derive(Debug, Args)]
pub(super) struct DirectArgs {
    address: SocketAddrV4,
    port: u16,
    #[command(subcommand)]
    action: RuleAction,
}

pub struct DirectGuard {
    addresses: Vec<SocketAddrV4>,
    port: u16,
}

impl DirectGuard {
    pub fn install(addresses: BTreeSet<SocketAddrV4>, port: u16) -> Result<Self> {
        let mut guard = Self {
            addresses: Vec::new(),
            port,
        };
        for address in addresses {
            guard.run(address, RuleAction::Up)?;
            guard.addresses.push(address);
        }
        Ok(guard)
    }

    fn run(&self, address: SocketAddrV4, action: RuleAction) -> Result<()> {
        if effective_uid() == 0 {
            return apply(DirectArgs {
                address,
                port: self.port,
                action,
            });
        }
        run_self_as_root(&[
            "diagnose".into(),
            "interception".into(),
            "direct".into(),
            address.to_string().into(),
            self.port.to_string().into(),
            action.as_str().into(),
        ])
    }
}

impl Drop for DirectGuard {
    fn drop(&mut self) {
        for &address in &self.addresses {
            if let Err(error) = self.run(address, RuleAction::Down) {
                stderr_line(format_args!(
                    "failed to remove direct HTTP redirect: {error:#}"
                ));
            }
        }
    }
}

fn rule(args: &DirectArgs, op: &str) -> Vec<OsString> {
    let mut rule = fake_ip::rule(op, "tcp", args.port, &args.address.ip().to_string());
    let index = rule.iter().position(|s| s == "-j").expect("redirect");
    rule.splice(
        index..index,
        [
            "--dport".into(),
            args.address.port().to_string().into(),
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            "traffic-replay-derived".into(),
        ],
    );
    rule
}

pub(super) fn apply(args: DirectArgs) -> Result<()> {
    ensure!(
        args.port > 0 && args.address.port() > 0,
        "invalid redirect port"
    );
    match args.action {
        RuleAction::Up => {
            if !status_success("iptables", rule(&args, "-C"))? {
                checked_status("iptables", rule(&args, "-A"))?;
            }
            Ok(())
        }
        RuleAction::Down => checked_status("iptables", rule(&args, "-D")),
        RuleAction::Status => checked_status("iptables", rule(&args, "-C")),
    }
}

#[test]
fn missing_http_redirect_is_scoped() {
    let args = DirectArgs {
        address: "192.0.2.1:8080".parse().unwrap(),
        port: 9900,
        action: RuleAction::Up,
    };
    let rule = rule(&args, "-A");
    for pair in [
        ["--uid-owner", "998"],
        ["-p", "tcp"],
        ["-d", "192.0.2.1"],
        ["--dport", "8080"],
        ["--to-ports", "9900"],
    ] {
        assert!(rule.windows(2).any(|v| v == pair));
    }
}
