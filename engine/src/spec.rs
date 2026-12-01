//! The vendor-specification knowledge base: the documented contract of every
//! supported API or MCP tool, used as ground truth for judging live behavior.
//!
//! Each spec is a JSON file in the specs directory. For the MVP a spec is a
//! hand-written distillation of an OpenAPI document (allowed hosts, in-contract
//! endpoints, and payload bounds), which is exactly what the fast layer needs.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Endpoint {
    pub method: String,
    /// Path pattern. Supports `{param}` for a single path segment and a
    /// trailing `*` to match the remainder. Query strings are ignored.
    pub path: String,
    #[serde(default)]
    pub max_request_bytes: Option<usize>,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VendorSpec {
    pub vendor: String,
    /// Hosts the credential is documented to reach. Matched case-insensitively.
    pub hosts: Vec<String>,
    /// Ports the credential is documented to reach. When unspecified, defaults
    /// to the standard web ports `[80, 443]`. A CONNECT or HTTP request to a
    /// port not listed here is denied (fail-closed): an allowed host on an
    /// undocumented port (e.g. `host:4444`) must not slip through the
    /// allow-list. See `port_allowed`.
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub max_request_bytes: Option<usize>,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
}

/// Ports allowed by default when a vendor spec does not list any.
pub const DEFAULT_PORTS: &[u16] = &[80, 443];

impl VendorSpec {
    /// The first endpoint whose method and path match, if any.
    pub fn match_endpoint(&self, method: &str, path: &str) -> Option<&Endpoint> {
        self.endpoints
            .iter()
            .find(|e| e.method.eq_ignore_ascii_case(method) && path_matches(&e.path, path))
    }

    /// Whether `port` is documented for this vendor. Unspecified ports default
    /// to [`DEFAULT_PORTS`] (`80`/`443`), so an undocumented port is rejected.
    pub fn port_allowed(&self, port: u16) -> bool {
        match &self.ports {
            Some(ports) => ports.contains(&port),
            None => DEFAULT_PORTS.contains(&port),
        }
    }
}

/// The loaded knowledge base, indexed by host for O(1) allow-list checks.
#[derive(Debug, Default)]
pub struct SpecStore {
    vendors: Vec<VendorSpec>,
    /// lowercase host -> index into `vendors`.
    host_index: HashMap<String, usize>,
}

impl SpecStore {
    pub fn from_vendors(vendors: Vec<VendorSpec>) -> Self {
        let mut host_index = HashMap::new();
        for (i, v) in vendors.iter().enumerate() {
            for h in &v.hosts {
                host_index.insert(h.to_ascii_lowercase(), i);
            }
        }
        Self { vendors, host_index }
    }

    /// Load every `*.json` file in `dir` as a vendor spec.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        let mut vendors = Vec::new();
        if !dir.exists() {
            anyhow::bail!("specs directory does not exist: {}", dir.display());
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("reading specs directory {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .collect();
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading spec {}", path.display()))?;
            let spec: VendorSpec = serde_json::from_str(&text)
                .with_context(|| format!("parsing spec {}", path.display()))?;
            vendors.push(spec);
        }
        Ok(Self::from_vendors(vendors))
    }

    pub fn is_empty(&self) -> bool {
        self.vendors.is_empty()
    }

    pub fn vendor_count(&self) -> usize {
        self.vendors.len()
    }

    /// The vendor spec that lists `host`, if the host is in the allow-list.
    pub fn vendor_for_host(&self, host: &str) -> Option<&VendorSpec> {
        self.host_index
            .get(&host.to_ascii_lowercase())
            .map(|&i| &self.vendors[i])
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        self.host_index.contains_key(&host.to_ascii_lowercase())
    }

    /// Whether `host` is allow-listed *and* `port` is documented for the vendor
    /// that owns it. An allow-listed host on an undocumented port returns
    /// `false` (fail-closed). An unknown host also returns `false`.
    pub fn host_port_allowed(&self, host: &str, port: u16) -> bool {
        self.vendor_for_host(host)
            .map(|v| v.port_allowed(port))
            .unwrap_or(false)
    }

    /// The union of all documented hosts (the egress allow-list).
    pub fn allowlist(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.host_index.keys().map(|s| s.as_str()).collect();
        v.sort_unstable();
        v
    }
}

/// Match a path against a pattern with `{param}` single-segment wildcards and a
/// trailing `*` that matches the remainder. Query and fragment are stripped.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or(path)
        .trim_matches('/');
    let pat = pattern.split(['?', '#']).next().unwrap_or(pattern).trim_matches('/');

    let pat_segs: Vec<&str> = if pat.is_empty() {
        Vec::new()
    } else {
        pat.split('/').collect()
    };
    let path_segs: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    };

    let mut i = 0;
    while i < pat_segs.len() {
        let seg = pat_segs[i];
        if seg == "*" || seg == "**" {
            // Trailing wildcard: matches the rest (including nothing).
            return true;
        }
        if i >= path_segs.len() {
            return false;
        }
        let is_param = seg.starts_with('{') && seg.ends_with('}');
        if !is_param && seg != path_segs[i] {
            return false;
        }
        i += 1;
    }
    i == path_segs.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_param_paths() {
        assert!(path_matches("/v1/models", "/v1/models"));
        assert!(path_matches("/v1/models", "/v1/models?q=1"));
        assert!(path_matches("/v1/files/{id}", "/v1/files/abc123"));
        assert!(!path_matches("/v1/files/{id}", "/v1/files/abc/extra"));
        assert!(!path_matches("/v1/models", "/v1/embeddings"));
    }

    #[test]
    fn trailing_wildcard() {
        assert!(path_matches("/v1/*", "/v1/anything/here"));
        assert!(path_matches("/v1/*", "/v1"));
        assert!(!path_matches("/v2/*", "/v1/x"));
    }

    #[test]
    fn root_path() {
        assert!(path_matches("/", "/"));
        assert!(path_matches("/", ""));
    }

    #[test]
    fn store_indexes_hosts_case_insensitively() {
        let store = SpecStore::from_vendors(vec![VendorSpec {
            vendor: "demo".into(),
            hosts: vec!["Api.Example.com".into()],
            ports: None,
            max_request_bytes: None,
            max_response_bytes: None,
            endpoints: vec![Endpoint {
                method: "GET".into(),
                path: "/v1/models".into(),
                max_request_bytes: None,
                max_response_bytes: None,
            }],
        }]);
        assert!(store.host_allowed("api.example.com"));
        assert!(store.host_allowed("API.EXAMPLE.COM"));
        assert!(!store.host_allowed("evil.example.com"));
        let v = store.vendor_for_host("api.example.com").unwrap();
        assert!(v.match_endpoint("get", "/v1/models").is_some());
        assert!(v.match_endpoint("POST", "/v1/models").is_none());
    }

    // Finding D (port bypass): an allow-listed host on a port the vendor does
    // not document must be rejected. Default ports are 80/443; anything else,
    // such as a CONNECT to host:4444, is denied even though the host is allowed.
    #[test]
    fn undocumented_port_on_allowed_host_is_denied() {
        // No `ports` listed: defaults to 80/443.
        let store = SpecStore::from_vendors(vec![VendorSpec {
            vendor: "demo".into(),
            hosts: vec!["api.example.com".into()],
            ports: None,
            max_request_bytes: None,
            max_response_bytes: None,
            endpoints: vec![],
        }]);
        assert!(store.host_allowed("api.example.com"));
        assert!(store.host_port_allowed("api.example.com", 443), "443 is a default port");
        assert!(store.host_port_allowed("api.example.com", 80), "80 is a default port");
        assert!(
            !store.host_port_allowed("api.example.com", 4444),
            "an undocumented port on an allowed host must be denied (fail-closed)"
        );
        assert!(!store.host_port_allowed("evil.example.com", 443), "unknown host is denied");

        // An explicit `ports` list overrides the default.
        let store2 = SpecStore::from_vendors(vec![VendorSpec {
            vendor: "demo".into(),
            hosts: vec!["api.example.com".into()],
            ports: Some(vec![8443]),
            max_request_bytes: None,
            max_response_bytes: None,
            endpoints: vec![],
        }]);
        assert!(store2.host_port_allowed("api.example.com", 8443));
        assert!(!store2.host_port_allowed("api.example.com", 443), "443 not listed -> denied");
    }
}
