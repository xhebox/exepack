//! The PE container: one RCDATA resource per item.

use std::io::{Read, Write};

use anyhow::{Context, Result, bail, ensure};
use exepack::wire::PE_RT_RCDATA;

use crate::Compression;

/// Add each item to the image as a resource of its own.
///
/// The resources the image already carries are kept, so a manifest or version block survives.
///
/// Each item is compressed into a buffer of its own, which is moved into its resource.
pub(super) fn append(
	image: &[u8],
	items: impl Iterator<Item = (impl AsRef<str>, impl Read)>,
	compression: Compression,
	output: &mut impl Write,
) -> Result<()> {
	let mut pe = editpe::Image::parse(image).context("parse PE")?;
	let mut resources = pe.resource_directory().cloned().unwrap_or_default();
	let root = resources.root_mut();
	let resource_type = editpe::ResourceEntryName::ID(u32::from(PE_RT_RCDATA));
	if root.get(resource_type.clone()).is_none() {
		root.insert(
			resource_type.clone(),
			editpe::ResourceEntry::Table(editpe::ResourceTable::default()),
		);
	}
	let Some(editpe::ResourceEntry::Table(table)) = root.get_mut(resource_type) else {
		bail!("the PE RCDATA resource is not a table");
	};
	for (name, input) in items {
		let name = name.as_ref();
		ensure!(!name.contains('\0'), "PE item name {name:?} has a NUL");
		// Windows matches resource names case-insensitively, so names differing only in case collide.
		let key = editpe::ResourceEntryName::try_from_string(name.to_uppercase())?;
		if table.get(&key).is_some() {
			bail!("PE resource name {name:?} is embedded twice");
		}
		let mut buffer = Vec::new();
		compression.encode(input, &mut buffer)?;
		let mut language = editpe::ResourceTable::default();
		let mut resource = editpe::ResourceData::default();
		resource.set_data(buffer);
		language.insert(
			editpe::ResourceEntryName::ID(0),
			editpe::ResourceEntry::Data(resource),
		);
		table.insert(key, editpe::ResourceEntry::Table(language));
	}
	pe.set_resource_directory(resources)
		.context("add the PE resources")?;
	pe.write_writer(output).context("write PE")
}

#[cfg(test)]
mod tests {
	use std::io::Read;

	use super::*;
	use crate::Container;
	use anyhow::Result;
	use assert2::{assert, check};

	fn minimal_pe() -> Vec<u8> {
		let mut pe = vec![0u8; 0x400];
		// DOS header: MZ + e_lfanew = 0x40
		pe[0..2].copy_from_slice(b"MZ");
		pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
		// PE signature
		pe[0x40..0x44].copy_from_slice(b"PE\0\0");
		// COFF header (20 bytes at 0x44..0x58)
		pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine: AMD64
		pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
		pe[0x54..0x56].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
		pe[0x56..0x58].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics
		// Optional header PE32+ (240 bytes at 0x58..0x148)
		pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic: PE32+
		pe[0x78..0x7c].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
		pe[0x7c..0x80].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
		pe[0x90..0x94].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
		pe[0x94..0x98].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
		pe[0x9c..0x9e].copy_from_slice(&3u16.to_le_bytes()); // Subsystem: CUI
		pe[0xc4..0xc8].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
		// Section header `.text` (40 bytes at 0x148..0x170)
		pe[0x148..0x14d].copy_from_slice(b".text");
		pe[0x150..0x154].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
		pe[0x154..0x158].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
		pe[0x158..0x15c].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
		pe[0x15c..0x160].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
		pe[0x16c..0x170].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // Characteristics
		pe
	}

	#[test]
	fn cross_platform_pe_append_embeds_rcdata_resources() -> Result<()> {
		let image = minimal_pe();
		assert!(matches!(Container::detect(&image)?, Container::Pe));
		let mut out = Vec::new();
		Container::Pe.append(
			&image,
			[("kernel", &b"hello pe"[..]), ("mkfs.ext4", &b"second"[..])],
			Compression::None,
			None,
			&mut out,
		)?;

		let parsed = editpe::Image::parse(&out)?;
		let dir = parsed
			.resource_directory()
			.expect("packed PE has resources");
		let Some(editpe::ResourceEntry::Table(rcdata)) = dir
			.root()
			.get(editpe::ResourceEntryName::ID(u32::from(PE_RT_RCDATA)))
		else {
			panic!("missing RT_RCDATA table");
		};
		for (res_name, expected) in [
			("KERNEL", b"hello pe".as_slice()),
			("MKFS.EXT4", b"second".as_slice()),
		] {
			let key = editpe::ResourceEntryName::try_from_string(res_name)?;
			let Some(editpe::ResourceEntry::Table(lang)) = rcdata.get(&key) else {
				panic!("missing language table for {res_name}");
			};
			let Some(editpe::ResourceEntry::Data(data)) =
				lang.get(editpe::ResourceEntryName::ID(0))
			else {
				panic!("missing data for {res_name}");
			};
			let leaked: &'static [u8] = Box::leak(data.data().to_vec().into_boxed_slice());
			let mut item = exepack::wire::decode(leaked)?;
			let mut decoded = Vec::new();
			item.read_to_end(&mut decoded)?;
			check!(decoded == expected);
		}
		Ok(())
	}

	#[test]
	fn pe_rejects_case_colliding_item_names() -> Result<()> {
		let image = minimal_pe();
		let mut out = Vec::new();
		assert!(
			let Err(err) = Container::Pe.append(
				&image,
				[("kernel", &b"a"[..]), ("KERNEL", &b"b"[..])],
				Compression::None,
				None,
				&mut out,
			)
		);
		check!(err.to_string().contains("embedded twice"));
		Ok(())
	}
}
