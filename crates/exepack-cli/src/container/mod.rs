use std::collections::HashSet;
use std::io::{Read, Write};

use anyhow::{Result, bail, ensure};

use crate::Compression;

mod elf;
mod macho;
mod pe;

/// The executable format of an image, which decides where its items are embedded.
pub enum Container {
	/// A new note segment maps the items into the process.
	Elf,
	/// The items are appended past the end of the image.
	MachO,
	/// One RCDATA resource per item.
	Pe,
}

impl Container {
	/// Identify the format of `image` from its magic bytes.
	pub fn detect(image: &[u8]) -> Result<Self> {
		if image.starts_with(b"\xca\xfe\xba\xbe") || image.starts_with(b"\xbe\xba\xfe\xca") {
			bail!("a universal Mach-O image is not packed; thin it to one architecture first");
		}
		if image.starts_with(b"\x7fELF") {
			return Ok(Self::Elf);
		}
		if image.starts_with(b"\xcf\xfa\xed\xfe") {
			return Ok(Self::MachO);
		}
		if image.starts_with(b"MZ") {
			return Ok(Self::Pe);
		}
		bail!("the image is neither ELF, Mach-O, nor PE")
	}

	/// Write `image` to `output` with `items` embedded in it, each compressed with `compression`.
	///
	/// For Mach-O images, `entitlements` replaces any existing entitlements plist when re-signing; passing `Some` for ELF or PE fails.
	pub fn append<N: AsRef<str>, R: Read>(
		&self,
		image: &[u8],
		items: impl IntoIterator<Item = (N, R)>,
		compression: Compression,
		entitlements: Option<&[u8]>,
		output: &mut impl Write,
	) -> Result<()> {
		ensure!(
			entitlements.is_none() || matches!(self, Self::MachO),
			"entitlements are only supported for Mach-O images"
		);
		let mut names = HashSet::new();
		let mut checked = Vec::new();
		for (name, input) in items {
			let text = name.as_ref();
			ensure!(!text.is_empty(), "item name cannot be empty");
			ensure!(
				names.insert(text.to_owned()),
				"item name {text:?} is embedded twice"
			);
			checked.push((name, input));
		}
		let items = checked.into_iter();
		match self {
			Self::Elf => elf::append(image, items, compression, output),
			Self::MachO => macho::append(image, items, compression, entitlements, output),
			Self::Pe => pe::append(image, items, compression, output),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use assert2::{assert, check};
	use insta::assert_snapshot;

	#[test]
	fn an_image_of_no_known_container_is_refused() {
		assert!(let Err(unknown) = Container::detect(b"not an executable"));
		assert_snapshot!(unknown, @"the image is neither ELF, Mach-O, nor PE");
	}

	#[test]
	fn an_empty_item_name_is_refused() {
		let mut out = Vec::new();
		assert!(
			let Err(empty) = Container::Elf.append(
				b"\x7fELF",
				[("", &b"item"[..])],
				Compression::None,
				None,
				&mut out,
			)
		);
		assert_snapshot!(empty, @"item name cannot be empty");
		check!(out.is_empty());
	}

	#[test]
	fn a_name_embedded_twice_is_refused() {
		let mut out = Vec::new();
		assert!(
			let Err(twice) = Container::Elf.append(
				b"\x7fELF",
				[("kernel", &b"item"[..]), ("kernel", &b"item"[..])],
				Compression::None,
				None,
				&mut out,
			)
		);
		assert_snapshot!(twice, @r#"item name "kernel" is embedded twice"#);
		check!(out.is_empty());
	}

	#[test]
	fn entitlements_on_non_macho_are_refused() {
		insta::allow_duplicates! {
			for (container, magic) in [
				(Container::Elf, &b"\x7fELF"[..]),
				(Container::Pe, &b"MZ"[..]),
			] {
				let mut out = Vec::new();
				assert!(
					let Err(err) = container.append(
						magic,
						[("kernel", &b"item"[..])],
						Compression::None,
						Some(b"<plist/>"),
						&mut out,
					)
				);
				assert_snapshot!(err, @"entitlements are only supported for Mach-O images");
				check!(out.is_empty());
			}
		}
	}
}
