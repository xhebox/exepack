//! Read back what `exepack` embedded.

mod decode;
mod error;
mod load;
#[doc(hidden)]
pub mod wire;

pub use decode::Item;
pub use error::{Error, ErrorKind};
pub use load::find_loaded;
