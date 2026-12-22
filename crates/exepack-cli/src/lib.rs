//! Embed items into an executable's own container, one per item, with optional compression.

mod compression;
mod container;

pub use compression::Compression;
pub use container::Container;
