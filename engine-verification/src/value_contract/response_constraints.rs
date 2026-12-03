//! Private transport of complete response identity constraints to the policy owner.
use crate::replay::control::MAX_CONTROL_BYTES;
use crate::value_contract::identities::IdentityPair;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::path::Path;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};
use traffic_contract::identity::{MAX_CASE_ENTITIES, MAX_CASE_POSITIONS};

pub fn validate_pair_count(pairs: &[IdentityPair]) -> Result<()> {
    let positions = pairs.iter().filter(|pair| pair.position.is_some()).count();
    ensure!(
        positions <= MAX_CASE_POSITIONS && pairs.len() - positions <= MAX_CASE_ENTITIES,
        "response identity constraint bound exceeded"
    );
    Ok(())
}

pub async fn check_response_identities(
    session_path: &Path,
    case: &str,
    pairs: &[IdentityPair],
) -> Result<()> {
    if pairs.is_empty() {
        return Ok(());
    }
    validate_pair_count(pairs)?;
    let session: Value = serde_json::from_slice(&tokio::fs::read(session_path).await?)?;
    let socket = session["control_socket"]
        .as_str()
        .context("replay control socket is unavailable")?;
    let mut payload = serde_json::to_vec(&serde_json::json!({
        "command": "response_identities", "case_id": case, "identity_pairs": pairs
    }))?;
    ensure!(
        payload.len() < MAX_CONTROL_BYTES,
        "response identity control payload bound exceeded"
    );
    payload.push(b'\n');
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(&payload).await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let response: Value = serde_json::from_str(&line)?;
    ensure!(
        response["ok"] == true,
        "{}",
        response["error"]
            .as_str()
            .unwrap_or("response identity relations differ from dependency observations")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_identity_batch_fits_private_transport_budget() {
        let pairs = (0..MAX_CASE_ENTITIES)
            .map(|index| IdentityPair {
                position: None,
                source: serde_json::to_string(&format!("{index:0512x}")).unwrap(),
                target: serde_json::to_string(&format!("{:0512x}", index + MAX_CASE_ENTITIES))
                    .unwrap(),
            })
            .collect::<Vec<_>>();
        let payload = serde_json::to_vec(&serde_json::json!({
            "command":"response_identities", "case_id":"case", "identity_pairs":pairs,
        }))
        .unwrap();
        assert!(payload.len() < MAX_CONTROL_BYTES);
    }

    #[test]
    fn large_response_transports_and_prepares_every_positional_constraint() -> Result<()> {
        use traffic_contract::identity::{IdentityDecision, IdentityScope};
        let pairs: Vec<_> = (0..38_239)
            .map(|index| IdentityPair {
                source: format!("{index:064x}"),
                target: format!("{index:064x}"),
                position: Some(format!("{:064x}", index + 1)),
            })
            .collect();
        validate_pair_count(&pairs)?;
        let payload = serde_json::to_vec(&serde_json::json!({
            "command":"session_commit", "sequence":1, "identity_pairs":pairs,
        }))?;
        assert!(payload.len() < MAX_CONTROL_BYTES);
        let decision = IdentityDecision::prepare_in_scope(IdentityScope::Session, pairs)?;
        assert!(!decision.is_empty());
        Ok(())
    }
}
