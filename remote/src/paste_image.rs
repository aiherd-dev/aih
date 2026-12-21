//! Attachment upload framing.
use serde::{Deserialize, Serialize};

pub(crate) const CHUNK: usize = 1024 * 1024;
pub(crate) const MAX_IMAGE: usize = 16 * CHUNK;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Ack {
    pub(crate) complete: bool,
    pub(crate) next_offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
}

#[cfg(feature = "gateway")]
mod gateway;
#[cfg(feature = "gateway")]
pub use gateway::*;
