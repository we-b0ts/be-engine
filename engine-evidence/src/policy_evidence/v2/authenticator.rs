//! Session-local HMAC-SHA256 over domain, NUL and compact Serde JSON.
//! Reuse the library's prepared key and scratch space, never an observed tag.
use super::*;
use ring::hmac;

const RETAINED_FRAME: usize = 64 * 1024;

pub(in crate::policy_evidence) struct Authenticator {
    key: hmac::Key,
    buffer: Vec<u8>,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticator").finish_non_exhaustive()
    }
}

impl Authenticator {
    pub(in crate::policy_evidence) fn new(key: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            buffer: Vec::new(),
        }
    }

    fn frame<T: Serialize, R>(
        &mut self,
        domain: &str,
        value: &T,
        use_frame: impl FnOnce(&hmac::Key, &[u8]) -> Result<R>,
    ) -> Result<R> {
        self.buffer.clear();
        self.buffer.extend_from_slice(domain.as_bytes());
        self.buffer.push(0);
        let result = serde_json::to_writer(&mut self.buffer, value)
            .map_err(anyhow::Error::from)
            .and_then(|()| use_frame(&self.key, &self.buffer));
        if self.buffer.capacity() > RETAINED_FRAME {
            self.buffer = Vec::new();
        }
        result
    }

    pub(in crate::policy_evidence) fn sign<T: Serialize>(
        &mut self,
        domain: &str,
        value: &T,
    ) -> Result<String> {
        #[cfg(test)]
        tests::signed(domain);
        self.frame(domain, value, |key, input| {
            Ok(STANDARD.encode(hmac::sign(key, input).as_ref()))
        })
    }

    /// Journal records already need these exact bytes for the payload digest.
    pub(in crate::policy_evidence) fn sign_encoded(&self, domain: &str, bytes: &[u8]) -> String {
        let mut context = hmac::Context::with_key(&self.key);
        context.update(domain.as_bytes());
        context.update(&[0]);
        context.update(bytes);
        STANDARD.encode(context.sign().as_ref())
    }

    pub(super) fn verify<T: Serialize>(
        &mut self,
        domain: &str,
        value: &T,
        signature: &str,
    ) -> Result<()> {
        #[cfg(test)]
        tests::authenticated(domain);
        let mut tag = [0u8; 32];
        let length = STANDARD.decode_slice(signature, &mut tag)?;
        self.frame(domain, value, |key, input| {
            hmac::verify(key, input, &tag[..length])
                .map_err(|_| anyhow::anyhow!("policy observation authentication failed"))
        })
    }
}

#[cfg(test)]
mod compatibility {
    use super::*;
    use ::hmac::{Hmac, Mac};

    #[test]
    fn prepared_and_encoded_frames_match_existing_signed_bytes() -> Result<()> {
        let key = [7; 32];
        let mut auth = Authenticator::new(&key);
        for (domain, text) in [
            ("source", String::new()),
            ("target", "一行\n\"value\"\0".repeat(2)),
            ("candidate-group", "id".repeat(RETAINED_FRAME)),
            ("hypothesis", "last".into()),
        ] {
            let value = (42_u64, text, Some("case"));
            let bytes = serde_json::to_vec(&value)?;
            let mut previous = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
            previous.update(domain.as_bytes());
            previous.update(&[0]);
            previous.update(&bytes);
            let expected = STANDARD.encode(previous.finalize().into_bytes());
            assert_eq!(auth.sign(domain, &value)?, expected);
            assert_eq!(auth.sign_encoded(domain, &bytes), expected);
            auth.verify(domain, &value, &expected)?;
            assert!(auth.verify("other", &value, &expected).is_err());
            assert!(
                auth.verify(domain, &value, &STANDARD.encode([1; 31]))
                    .is_err()
            );
            assert!(auth.buffer.capacity() <= RETAINED_FRAME);
        }
        Ok(())
    }
}
