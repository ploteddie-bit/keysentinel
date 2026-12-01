//! Runtime configuration, loaded from a TOML file.
//!
//! Secrets are never stored here. The credential injected into the cell is
//! read from the `KS_INJECT_KEY` environment variable at launch; this file only
//! names the environment variable the cell should receive it under.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// TLS handling at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Forward HTTP fully; tunnel HTTPS opaquely and enforce the host
    /// allow-list on the CONNECT target (metadata only). Default.
    #[default]
    Tunnel,
    /// Terminate and re-inspect TLS with a local CA (requires the `mitm`
    /// build feature and a CA the cell trusts).
    Mitm,
}

/// What the fast layer does with a denied request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// Drop denied requests in the hot path (return 403 to the cell). Default.
    #[default]
    Block,
    /// Never drop; only observe and report. Useful for tuning the judge.
    Observe,
}

/// Which slow-layer judge to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JudgeKind {
    /// No slow layer (fast rules only).
    None,
    /// Deterministic spec-and-aggregate reasoning. Default; no network.
    #[default]
    Deterministic,
    /// An LLM reached over an Ollama / OpenAI-compatible chat endpoint
    /// (requires the `llm` build feature, on by default).
    Ollama,
}

/// What the slow layer does when it cannot reach its reasoning backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnUnavailable {
    /// Fail closed (default): the request that could not be judged is treated
    /// as hostile and the session is terminated. An unjudged request is not a
    /// request that passed.
    #[default]
    Malicious,
    /// Degrade: the request is reported as suspicious without terminating the
    /// session. Availability over strictness; the outage stays visible in the
    /// logs and in the incident report.
    Suspicious,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct JudgeConfig {
    pub kind: JudgeKind,
    /// Base URL of the LLM endpoint (Ollama style: `http://host:11434`).
    pub url: String,
    pub model: String,
    /// Minimum severity at which the slow layer fires the kill switch.
    pub escalate_on: crate::model::Decision,
    /// HTTP timeout (seconds) for a single LLM judge call. A large model's
    /// first call also pays the model-load cost (tens of seconds), so this
    /// defaults generously; a per-request hold bound is `judge_timeout_ms`.
    pub request_timeout_secs: u64,
    /// What to do when the judge backend cannot be reached. Fail closed by
    /// default: a judge outage must not disarm the slow layer.
    pub on_unavailable: OnUnavailable,
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            kind: JudgeKind::default(),
            url: "http://localhost:11434".to_string(),
            model: "llama3.1".to_string(),
            escalate_on: crate::model::Decision::Malicious,
            request_timeout_secs: 120,
            on_unavailable: OnUnavailable::default(),
        }
    }
}

/// What the recurring re-check does when the vendor knowledge base on disk no
/// longer matches the baseline captured at session start (a local rug pull).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnDrift {
    /// Log the drift at ERROR and keep enforcing the contract loaded at start.
    #[default]
    Warn,
    /// Log the drift at ERROR and fire the kill switch (fail closed).
    Kill,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Sampling {
    /// Send one in every `background_every` clearly-allowed transactions to
    /// the slow layer for coverage, on top of every triggered one. 0 disables
    /// background sampling.
    pub background_every: u64,
    /// How often the recurring re-check task runs (rug-pull defense).
    pub recheck_interval_secs: u64,
    /// What to do when the vendor knowledge base changed on disk.
    pub on_drift: OnDrift,
}

impl Default for Sampling {
    fn default() -> Self {
        Self {
            background_every: 20,
            recheck_interval_secs: 300,
            on_drift: OnDrift::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct KeyConfig {
    /// Environment variable name under which the injected key is exposed to
    /// the cell (e.g. `OPENAI_API_KEY`). The value comes from `KS_INJECT_KEY`.
    pub env: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listen: String,
    pub mode: Mode,
    pub enforcement: Enforcement,
    pub specs_dir: PathBuf,
    pub incidents_dir: PathBuf,
    /// Hold ambiguous requests for a synchronous slow-layer opinion before
    /// release, accepting added latency on those requests only.
    pub selective_deep_inspection: bool,
    /// Maximum time to hold an ambiguous request awaiting that opinion.
    pub judge_timeout_ms: u64,
    pub judge: JudgeConfig,
    pub sampling: Sampling,
    pub key: KeyConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".to_string(),
            mode: Mode::default(),
            enforcement: Enforcement::default(),
            specs_dir: PathBuf::from("specs"),
            incidents_dir: PathBuf::from("incidents"),
            selective_deep_inspection: true,
            judge_timeout_ms: 4000,
            judge: JudgeConfig::default(),
            sampling: Sampling::default(),
            key: KeyConfig::default(),
        }
    }
}

impl Config {
    /// Load and validate a configuration from a TOML file. Relative `specs_dir`
    /// and `incidents_dir` are resolved against the config file's directory.
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config file {}", path.display()))?;

        if let Some(base) = path.parent() {
            if cfg.specs_dir.is_relative() {
                cfg.specs_dir = base.join(&cfg.specs_dir);
            }
            if cfg.incidents_dir.is_relative() {
                cfg.incidents_dir = base.join(&cfg.incidents_dir);
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("`listen` is not a valid socket address: {}", self.listen))?;
        if self.judge_timeout_ms == 0 {
            anyhow::bail!("`judge_timeout_ms` must be greater than 0");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fail closed is the default: a judge outage must not disarm the slow
    /// layer silently.
    #[test]
    fn on_unavailable_defaults_to_fail_closed() {
        let cfg: Config = toml::from_str("listen = \"127.0.0.1:0\"\n").unwrap();
        assert_eq!(cfg.judge.on_unavailable, OnUnavailable::Malicious);
        let cfg: Config =
            toml::from_str("[judge]\non_unavailable = \"suspicious\"\n").unwrap();
        assert_eq!(cfg.judge.on_unavailable, OnUnavailable::Suspicious);
    }

    #[test]
    fn on_drift_defaults_to_warn_and_parses_kill() {
        let cfg: Config = toml::from_str("listen = \"127.0.0.1:0\"\n").unwrap();
        assert_eq!(cfg.sampling.on_drift, OnDrift::Warn);
        let cfg: Config = toml::from_str("[sampling]\non_drift = \"kill\"\n").unwrap();
        assert_eq!(cfg.sampling.on_drift, OnDrift::Kill);
    }
}

