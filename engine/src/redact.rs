//! Secret redaction.
//!
//! The injected credential must never appear in logs or incident reports in
//! clear text. The `Redactor` replaces known secret values with a stable
//! `sha256` fingerprint so occurrences can still be correlated without leaking.

use crate::util::hex;
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// Build from a set of secret values. Values shorter than 4 characters are
    /// ignored, since redacting them would mangle ordinary text.
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let secrets = secrets
            .into_iter()
            .map(Into::into)
            .filter(|s| s.len() >= 4)
            .collect();
        Self { secrets }
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Replace every known secret in `input` with its fingerprint token.
    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        for s in &self.secrets {
            if out.contains(s.as_str()) {
                out = out.replace(s.as_str(), &Self::token(s));
            }
        }
        out
    }

    /// Stable, non-reversible fingerprint of a secret.
    pub fn token(secret: &str) -> String {
        let mut h = Sha256::new();
        h.update(secret.as_bytes());
        let digest = h.finalize();
        format!("[redacted:sha256:{}]", &hex(&digest)[..8])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_secret() {
        let r = Redactor::new(["sk-supersecret-value"]);
        let line = "GET /v1/x?api_key=sk-supersecret-value HTTP/1.1";
        let out = r.redact(line);
        assert!(!out.contains("sk-supersecret-value"));
        assert!(out.contains("[redacted:sha256:"));
    }

    #[test]
    fn token_is_stable_and_truncated() {
        let a = Redactor::token("sk-supersecret-value");
        let b = Redactor::token("sk-supersecret-value");
        assert_eq!(a, b);
        // "[redacted:sha256:" + 8 hex + "]"
        assert_eq!(a.len(), "[redacted:sha256:".len() + 8 + 1);
    }

    #[test]
    fn short_values_are_ignored() {
        let r = Redactor::new(["ab"]);
        assert!(r.is_empty());
        assert_eq!(r.redact("ab cd"), "ab cd");
    }
}
