//! KeySentinel: a behavioral trust boundary for API keys and MCP tools.
//!
//! An inline inspection proxy ("bump in the wire") sits between the code that
//! uses a credential and the network. A fast deterministic layer enforces an
//! egress allow-list derived from a knowledge base of vendor specifications, on
//! 100% of traffic, in the hot path. A slower reasoning layer (deterministic or
//! LLM) watches a mirror of the stream, compares behavior to the vendor
//! contract, and fires a kill switch plus an incident report on deviation.
//!
//! See the published article for the full theory and the boundary of what this
//! can and cannot prove.

pub mod cell;
pub mod config;
pub mod corpus;
pub mod incident;
pub mod judge;
pub mod killswitch;
pub mod model;
pub mod policy;
pub mod proxy;
pub mod recheck;
pub mod redact;
pub mod session;
pub mod spec;
pub mod util;

#[cfg(feature = "mitm")]
pub mod mitm;
