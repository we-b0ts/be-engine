//! A read-only, in-memory request shared by dispatch and verification.
//! Never serialize or debug-print the decrypted input into a report.
use std::{borrow::Cow, path::Path};

use anyhow::{Context, Result};
use serde_json::Value;

use super::{decrypt_in_place, has_encrypted_request_headers};

pub struct ReplayRequest<'a>(Cow<'a, Value>);

impl ReplayRequest<'static> {
    pub fn from_bytes(raw: &[u8], source: &Path) -> Result<Self> {
        let value = crate::json_value::parse_document(raw)
            .with_context(|| format!("invalid recorded request {}", source.display()))?;
        Self::from_owned(value, source)
    }

    pub fn from_owned(mut request: Value, source: &Path) -> Result<Self> {
        decrypt_in_place(&mut request, source)
            .with_context(|| format!("failed to decrypt recorded request {}", source.display()))?;
        Ok(Self(Cow::Owned(request)))
    }
}

impl<'a> ReplayRequest<'a> {
    pub fn from_protected(request: &'a Value, source: &Path) -> Result<Self> {
        // Even a null or orphaned private URI needs envelope validation.
        if request.get("private_uri").is_some() || has_encrypted_request_headers(request) {
            return ReplayRequest::from_owned(request.clone(), source);
        }
        Ok(Self(Cow::Borrowed(request)))
    }

    pub fn as_value(&self) -> &Value {
        self.0.as_ref()
    }

    pub fn into_value(self) -> Value {
        self.0.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn borrows_plain_documents_and_never_transforms_the_shared_source() {
        let source = json!({"method":"GET","headers":{"accept":["text/plain"]}});
        let view = ReplayRequest::from_protected(&source, Path::new("request.json")).unwrap();
        assert!(std::ptr::eq(view.as_value(), &source));
        let mut transformed = view.into_value();
        transformed["headers"]["accept"][0] = json!("application/json");
        assert_eq!(source["headers"]["accept"][0], "text/plain");
    }

    #[test]
    fn duplicate_recorded_fields_and_trailing_documents_are_rejected_in_one_parse() {
        for raw in [
            r#"{"method":"POST","m\u0065thod":"GET","uri":"/"}"#,
            r#"{"body":{"data":"a","data":"b"}}"#,
            r#"{"headers":{"authorization":["a"],"authorization":["b"]}}"#,
            r#"{"method":"GET"} {}"#,
        ] {
            assert!(ReplayRequest::from_bytes(raw.as_bytes(), Path::new("request.json")).is_err());
        }
    }

    #[test]
    fn top_level_and_upgrade_headers_share_one_immutable_source_view() -> Result<()> {
        let root = tempfile::tempdir()?;
        let local = root.path().join(".traffic-e2e/local");
        let key = local.join(crate::repository::LOCAL_ENCRYPTION_KEY_FROM_LOCAL);
        std::fs::create_dir_all(key.parent().unwrap())?;
        std::fs::write(key, crate::request_headers::generate_encryption_key()?)?;
        let path = local.join("recordings/case/request.json");
        let encrypted = crate::request_headers::encrypt_evidence(&path, "authorization", b"token")?;
        let source = json!({
            "headers": {"Authorization":[encrypted]},
            "interaction":{"actions":[{"action":{"kind":"upgrade","headers":{
                "authorization":[encrypted]
            }}}]}
        });
        let view = ReplayRequest::from_protected(&source, &path)?;
        assert_eq!(view.as_value()["headers"]["Authorization"][0], "token");
        assert_eq!(
            view.as_value()["interaction"]["actions"][0]["action"]["headers"]["authorization"][0],
            "token"
        );
        assert_eq!(source["headers"]["Authorization"][0], encrypted);
        assert_eq!(
            ReplayRequest::from_bytes(&serde_json::to_vec(&source)?, &path)?.as_value(),
            view.as_value()
        );
        Ok(())
    }

    #[test]
    fn malformed_envelopes_and_upgrade_headers_cannot_bypass_validation() {
        let path = Path::new("request.json");
        for source in [
            json!({"private_uri":null}),
            json!({"private_headers":null}),
            json!({"headers":{"authorization":["traffic-e2e:enc:broken"]}}),
            json!({"interaction":{"actions":[{"action":{"kind":"upgrade","headers":{
                "authorization":["traffic-e2e:enc:broken"]
            }}}]}}),
        ] {
            assert!(ReplayRequest::from_protected(&source, path).is_err());
            assert!(
                ReplayRequest::from_bytes(&serde_json::to_vec(&source).unwrap(), path).is_err()
            );
        }
    }
}
