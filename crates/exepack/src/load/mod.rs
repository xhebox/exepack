//! Locate the items embedded in the running image.

#[cfg(target_os = "linux")]
mod elf;
#[cfg(target_os = "macos")]
mod macho;
#[cfg(target_os = "windows")]
mod pe;

use crate::{Error, Item};

/// The bytes embedded under `name`, decompressed as they are read.
///
/// Fails with [`ErrorKind::NotFound`](crate::ErrorKind::NotFound) if the running image carries no such item, and with
/// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) if the item was stored by a newer exepack. Bytes that do not
/// decompress fail the first [`read`](std::io::Read::read), not this call.
pub fn find_loaded(name: &str) -> Result<Item, Error> {
	let found = cfg_select! {
		target_os = "linux" => elf::find(name),
		target_os = "macos" => macho::find(name),
		target_os = "windows" => pe::find(name),
		_ => Err(Error::invalid(
			"reading embedded items is unsupported on this platform",
		)),
	};
	let (stored_name, stored) = found.map_err(|error| error.named(name))?;
	crate::decode::decode(stored)
		.map(|item| item.named(stored_name))
		.map_err(|error| error.named(name))
}
