//! The Mach-O container: the items are appended past the end of the image.
//!
//! No load command is added. The payload is appended, the code signature is moved behind it, and `__LINKEDIT` is grown to cover both, which maps the payload into the process at run time.
//!
//! Layout of the appended bytes:
//!
//! ```text
//! [original image][pad][MARKER][record ...][pad][signature]
//! record = name length | data length | name | data
//! ```
//!
//! Both lengths come before the name, so one record can be stepped over using its ten byte header.

use std::io::{Read, Write};

use anyhow::{Context, Result, ensure};
use exepack::wire::{MACHO_ALIGN, MACHO_MARKER};
use object::macho::LinkeditDataCommand;
use object::{
	endian::LittleEndian,
	macho::{self, MachHeader64},
	read::macho::MachHeader,
};

use crate::Compression;

// The identifier an ad-hoc signature carries. `arwen-codesign` cannot read the one the image was signed with, so it is fixed rather than preserved.
const IDENTIFIER: &str = "a.out";

/// Append the items to the image.
///
/// Each item is one record of its own, named in the record rather than by a load command, because a Mach-O section name is 16 bytes at most and every added load command would move the sections behind it.
pub(super) fn append(
	image: &[u8],
	items: impl Iterator<Item = (impl AsRef<str>, impl Read)>,
	compression: Compression,
	entitlements: Option<&[u8]>,
	output: &mut impl Write,
) -> Result<()> {
	let header = MachHeader64::<LittleEndian>::parse(image, 0)?;
	ensure!(
		header.is_little_endian(),
		"the image is not a 64-bit little-endian Mach-O"
	);
	let mut signature = None;
	for command in header.load_commands(LittleEndian, image, 0)? {
		let command = command?;
		if command.cmd() == macho::LC_CODE_SIGNATURE {
			command.data::<LinkeditDataCommand<LittleEndian>>()?;
			signature = Some(usize::try_from(command.offset())?);
			break;
		}
	}
	let signature = signature
		.context("the image carries no code signature to move behind the items; sign it first")?;
	// Read before `dataoff` moves off the original signature.
	let inherited;
	let entitlements = match entitlements {
		Some(custom) => Some(custom),
		None => {
			inherited = arwen_codesign::extract_entitlements(image);
			inherited.as_deref()
		}
	};

	let mut built = image.to_vec();
	built.resize(built.len().next_multiple_of(MACHO_ALIGN), 0);
	built.extend_from_slice(MACHO_MARKER);
	write_records(&mut built, items, compression)?;
	built.resize(built.len().next_multiple_of(MACHO_ALIGN), 0);
	// Point the signature past the payload; signing grows `__LINKEDIT` up to it.
	let dataoff = u32::try_from(built.len())?;
	let (command, _) =
		object::pod::from_bytes_mut::<LinkeditDataCommand<LittleEndian>>(&mut built[signature..])
			.map_err(|_| anyhow::anyhow!("invalid Mach-O code signature command"))?;
	command.dataoff.set(LittleEndian, dataoff);

	// Sign with the caller's entitlements, or the ones the input image carried.
	let options =
		arwen_codesign::AdhocSignOptions::new(IDENTIFIER).with_entitlements(entitlements.map_or(
			arwen_codesign::Entitlements::None,
			arwen_codesign::Entitlements::Custom,
		));
	let signed = arwen_codesign::adhoc_sign(built, &options).context("sign Mach-O")?;
	output.write_all(&signed).context("write Mach-O")
}

/// Append each item as a record: name length, data length, name, data.
fn write_records(
	built: &mut Vec<u8>,
	items: impl Iterator<Item = (impl AsRef<str>, impl Read)>,
	compression: Compression,
) -> Result<()> {
	for (name, input) in items {
		let name = name.as_ref();
		let name_len = u16::try_from(name.len()).context("an item name is too long")?;
		built.extend_from_slice(&name_len.to_le_bytes());
		// The data length waits for the item to be compressed.
		let data_len = built.len();
		built.extend_from_slice(&[0; 8]);
		built.extend_from_slice(name.as_bytes());
		let data = built.len();
		compression.encode(input, built)?;
		let len = u64::try_from(built.len() - data)?;
		built[data_len..data_len + 8].copy_from_slice(&len.to_le_bytes());
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::{io::Read, mem::size_of};

	use super::*;
	use crate::Container;
	use anyhow::Result;
	use assert2::{assert, check};
	use object::{
		endian::{BigEndian, U32, U64},
		macho::SegmentCommand64,
		pod,
		read::macho::{LoadCommandVariant, Segment},
	};

	fn minimal_signed_macho() -> Result<Vec<u8>> {
		let sizeofcmds = size_of::<SegmentCommand64<LittleEndian>>() * 2
			+ size_of::<LinkeditDataCommand<LittleEndian>>();
		let mut image = vec![0u8; 0x4010];
		let header = MachHeader64 {
			magic: U32::new(BigEndian, macho::MH_CIGAM_64),
			cputype: U32::new(LittleEndian, macho::CPU_TYPE_ARM64),
			cpusubtype: U32::new(LittleEndian, macho::CpuSubtype(0)),
			filetype: U32::new(LittleEndian, macho::MH_EXECUTE),
			ncmds: U32::new(LittleEndian, 3),
			sizeofcmds: U32::new(LittleEndian, sizeofcmds as u32),
			flags: U32::new(LittleEndian, macho::MH_PIE),
			reserved: U32::new(LittleEndian, 0),
		};
		let mut text_name = [0u8; 16];
		text_name[..6].copy_from_slice(b"__TEXT");
		let text = SegmentCommand64 {
			cmd: U32::new(LittleEndian, macho::LC_SEGMENT_64),
			cmdsize: U32::new(
				LittleEndian,
				size_of::<SegmentCommand64<LittleEndian>>() as u32,
			),
			segname: text_name,
			vmaddr: U64::new(LittleEndian, 0x1_0000_0000),
			vmsize: U64::new(LittleEndian, 0x4000),
			fileoff: U64::new(LittleEndian, 0),
			filesize: U64::new(LittleEndian, 0x4000),
			maxprot: U32::new(LittleEndian, macho::VmProt(5)),
			initprot: U32::new(LittleEndian, macho::VmProt(5)),
			nsects: U32::new(LittleEndian, 0),
			flags: U32::new(LittleEndian, macho::SegmentFlags(0)),
		};
		let mut linkedit_name = [0u8; 16];
		linkedit_name[..10].copy_from_slice(b"__LINKEDIT");
		let linkedit = SegmentCommand64 {
			cmd: U32::new(LittleEndian, macho::LC_SEGMENT_64),
			cmdsize: U32::new(
				LittleEndian,
				size_of::<SegmentCommand64<LittleEndian>>() as u32,
			),
			segname: linkedit_name,
			vmaddr: U64::new(LittleEndian, 0x1_0000_4000),
			vmsize: U64::new(LittleEndian, 0x4000),
			fileoff: U64::new(LittleEndian, 0x4000),
			filesize: U64::new(LittleEndian, 0x10),
			maxprot: U32::new(LittleEndian, macho::VmProt(1)),
			initprot: U32::new(LittleEndian, macho::VmProt(1)),
			nsects: U32::new(LittleEndian, 0),
			flags: U32::new(LittleEndian, macho::SegmentFlags(0)),
		};
		let sig = LinkeditDataCommand {
			cmd: U32::new(LittleEndian, macho::LC_CODE_SIGNATURE),
			cmdsize: U32::new(
				LittleEndian,
				size_of::<LinkeditDataCommand<LittleEndian>>() as u32,
			),
			dataoff: U32::new(LittleEndian, 0x4000),
			datasize: U32::new(LittleEndian, 0x10),
		};

		let mut off = 0;
		image[off..off + size_of::<MachHeader64<LittleEndian>>()]
			.copy_from_slice(pod::bytes_of(&header));
		off += size_of::<MachHeader64<LittleEndian>>();
		image[off..off + size_of::<SegmentCommand64<LittleEndian>>()]
			.copy_from_slice(pod::bytes_of(&text));
		off += size_of::<SegmentCommand64<LittleEndian>>();
		image[off..off + size_of::<SegmentCommand64<LittleEndian>>()]
			.copy_from_slice(pod::bytes_of(&linkedit));
		off += size_of::<SegmentCommand64<LittleEndian>>();
		image[off..off + size_of::<LinkeditDataCommand<LittleEndian>>()]
			.copy_from_slice(pod::bytes_of(&sig));

		let entitlements = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
</dict></plist>"#;
		let opts = arwen_codesign::AdhocSignOptions::new("orig.id")
			.with_entitlements(arwen_codesign::Entitlements::Custom(entitlements));
		Ok(arwen_codesign::adhoc_sign(image, &opts)?)
	}

	#[test]
	fn cross_platform_macho_append_keeps_entitlements_and_moves_signature() -> Result<()> {
		let image = minimal_signed_macho()?;
		assert!(matches!(Container::detect(&image)?, Container::MachO));
		let orig_header = MachHeader64::<LittleEndian>::parse(image.as_slice(), 0)?;

		let mut out = Vec::new();
		Container::MachO.append(
			&image,
			[
				("kernel", &b"hello macho"[..]),
				("this_item_name_exceeds_sixteen_bytes", &b"long name"[..]),
			],
			Compression::None,
			None,
			&mut out,
		)?;

		let header = MachHeader64::<LittleEndian>::parse(out.as_slice(), 0)?;
		check!(header.ncmds.get(LittleEndian) == orig_header.ncmds.get(LittleEndian));
		check!(header.sizeofcmds.get(LittleEndian) == orig_header.sizeofcmds.get(LittleEndian));

		let ent = arwen_codesign::extract_entitlements(&out).expect("entitlements preserved");
		check!(String::from_utf8_lossy(&ent).contains("com.apple.security.cs.allow-jit"));

		let mut linkedit = None;
		let mut sig = None;
		for cmd in header.load_commands(LittleEndian, out.as_slice(), 0)? {
			let cmd = cmd?;
			match cmd.variant()? {
				LoadCommandVariant::Segment64(seg, _) if seg.name() == b"__LINKEDIT" => {
					linkedit = Some(seg);
				}
				LoadCommandVariant::LinkeditData(data) if cmd.cmd() == macho::LC_CODE_SIGNATURE => {
					sig = Some((
						data.dataoff.get(LittleEndian) as usize,
						data.datasize.get(LittleEndian) as usize,
					));
				}
				_ => {}
			}
		}
		let linkedit = linkedit.expect("__LINKEDIT exists");
		let (sig_off, sig_size) = sig.expect("LC_CODE_SIGNATURE exists");
		check!(sig_size > 0);
		check!(sig_off + sig_size <= out.len());
		check!(
			linkedit.fileoff.get(LittleEndian) as usize
				+ linkedit.filesize.get(LittleEndian) as usize
				>= sig_off + sig_size
		);

		let linkedit_off = linkedit.fileoff.get(LittleEndian) as usize;
		let payload = &out[linkedit_off..sig_off];
		let marker_idx = payload
			.chunks(MACHO_ALIGN)
			.position(|c| c.starts_with(MACHO_MARKER))
			.expect("MARKER present in __LINKEDIT");
		let mut records = &payload[marker_idx * MACHO_ALIGN + MACHO_MARKER.len()..];
		let mut found = Vec::new();
		while let Some((hdr, body)) = records.split_first_chunk::<10>() {
			let [n0, n1, dlen @ ..] = *hdr;
			let name_len = usize::from(u16::from_le_bytes([n0, n1]));
			if name_len == 0 {
				break;
			}
			let data_len = u64::from_le_bytes(dlen) as usize;
			let (name, body) = body.split_at(name_len);
			let (data, rest) = body.split_at(data_len);
			let leaked: &'static [u8] = Box::leak(data.to_vec().into_boxed_slice());
			let mut item = exepack::wire::decode(leaked)?;
			let mut decoded = Vec::new();
			item.read_to_end(&mut decoded)?;
			found.push((std::str::from_utf8(name)?.to_owned(), decoded));
			records = rest;
		}
		check!(
			found
				== vec![
					("kernel".to_owned(), b"hello macho".to_vec()),
					(
						"this_item_name_exceeds_sixteen_bytes".to_owned(),
						b"long name".to_vec()
					),
				]
		);
		Ok(())
	}

	#[test]
	fn cross_platform_macho_append_replaces_entitlements() -> Result<()> {
		let image = minimal_signed_macho()?;
		let custom = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.hypervisor</key><true/>
</dict></plist>"#;

		let mut out = Vec::new();
		Container::MachO.append(
			&image,
			[("kernel", &b"hello macho"[..])],
			Compression::None,
			Some(custom),
			&mut out,
		)?;

		let ent = arwen_codesign::extract_entitlements(&out).expect("entitlements embedded");
		let text = String::from_utf8_lossy(&ent);
		check!(text.contains("com.apple.security.hypervisor"));
		check!(!text.contains("com.apple.security.cs.allow-jit"));
		Ok(())
	}
}
