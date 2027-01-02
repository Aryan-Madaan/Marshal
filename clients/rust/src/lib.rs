//! Official Rust client for [Marshal](https://github.com/Aryan-Madaan/Marshal).
//!
//! The client holds no rules of its own. It asks `marshal-ai serve` for a
//! decision and obeys it: only an explicit `"allow"` means go, and anything
//! else — refusal, waiting for approval, or no usable answer — stops the call.
//! Most people only need [`Client::guard`].
//!
//! The calls block. MIT licensed, see `LICENSE` in the repository root.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
mod error;
mod transport;
mod types;

pub use client::{Client, Options};
pub use error::{Error, GuardError};
pub use transport::{Reply, Transport, TransportError, MAX_REPLY_BYTES};
pub use types::{
    Allowed, Model, ModelCall, ModelOutcome, ResolveModel, ToolCall, ToolOutcome, Usage,
};
