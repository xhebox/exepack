//! Read the items appended past the end of the running Mach-O image.

use std::borrow::Cow;
use std::mem::size_of;
use std::sync::OnceLock;

use object::endian::LittleEndian;
use object::macho::{self, MachHeader64};
use object::read::macho::{LoadCommandVariant, MachHeader, Segment};

use crate::error::{Error, OrInvalid};
use crate::wire::{MACHO_ALIGN, MACHO_MARKER};

// A record's header: a u16 name length and a u64 data length.
const RECORD_LEN: usize = 2 + 8;

/// The records the running image's payload carries behind the marker. Only the first call walks the load commands.
fn locate_records() -> Result<&'static [u8], Error> {
	// SAFETY: image 0 is the running executable, whose headers stay mapped for the life of the process.
	let pointer = unsafe { _dyld_get_image_header(0) };
	if pointer.is_null() {
		return Err(Error::invalid("the running process has no Mach-O image 0"));
	}
	// SAFETY: dyld image headers contain the magic identifying their header layout.
	let magic = unsafe { pointer.cast::<u32>().read() };
	if magic != macho::MH_MAGIC_64 {
		return Err(Error::invalid(
			"the running image is not a 64-bit little-endian Mach-O",
		));
	}
	// SAFETY: the checked magic identifies a mapped 64-bit Mach-O header, and dyld maps it page-aligned.
	let header = unsafe { &*pointer.cast::<MachHeader64<LittleEndian>>() };
	let sizeofcmds = header.sizeofcmds.get(LittleEndian) as usize;
	// SAFETY: the image maps its header and `sizeofcmds` bytes of load commands as one contiguous range.
	let bytes = unsafe {
		std::slice::from_raw_parts(
			pointer,
			size_of::<MachHeader64<LittleEndian>>() + sizeofcmds,
		)
	};
	let mut linkedit = None;
	let mut signature = None;
	let commands = header
		.load_commands(LittleEndian, bytes, 0)
		.or_invalid("the running image's load commands are malformed")?;
	for command in commands {
		let command = command.or_invalid("a load command of the running image is malformed")?;
		let variant = command
			.variant()
			.or_invalid("a load command of the running image is malformed")?;
		match variant {
			LoadCommandVariant::Segment64(segment, _) if segment.name() == b"__LINKEDIT" => {
				linkedit = Some(segment);
			}
			LoadCommandVariant::LinkeditData(data) if command.cmd() == macho::LC_CODE_SIGNATURE => {
				signature = Some(data.dataoff.get(LittleEndian));
			}
			_ => {}
		}
	}
	let linkedit = linkedit.or_invalid("the running image has no __LINKEDIT segment")?;
	// Packing always signs the image, so an unsigned one was never packed.
	let signature = signature.ok_or_else(|| {
		Error::not_found("the running image is not signed, so it carries no items")
	})? as usize;
	let end = signature
		.checked_sub(linkedit.fileoff.get(LittleEndian) as usize)
		.filter(|&end| end as u64 <= linkedit.filesize.get(LittleEndian))
		.or_invalid("the code signature lies outside the __LINKEDIT segment")?;
	// SAFETY: image 0 is the same executable whose load commands were read above.
	let slide = unsafe { _dyld_get_image_vmaddr_slide(0) };
	let address = (linkedit.vmaddr.get(LittleEndian) as usize).wrapping_add_signed(slide);
	// SAFETY: dyld maps this segment at `vmaddr + slide`, and `end` was checked against its file-backed size.
	let payload = unsafe { std::slice::from_raw_parts(address as *const u8, end) };

	let start = payload
		.chunks(MACHO_ALIGN)
		.position(|chunk| chunk.starts_with(MACHO_MARKER))
		.ok_or_else(|| Error::not_found("the running image carries no items"))?;
	Ok(&payload[start * MACHO_ALIGN + MACHO_MARKER.len()..])
}

/// The bytes stored under `name` in the running image.
pub(super) fn find(name: &str) -> Result<(Option<Cow<'static, str>>, &'static [u8]), Error> {
	static RECORDS: OnceLock<Result<&'static [u8], Error>> = OnceLock::new();
	let mut records = *RECORDS
		.get_or_init(locate_records)
		.as_ref()
		.map_err(Clone::clone)?;
	while let Some((header, body)) = records.split_first_chunk::<RECORD_LEN>() {
		let [name_0, name_1, data_len @ ..] = *header;
		let name_len = usize::from(u16::from_le_bytes([name_0, name_1]));
		// The record lies in the mapped segment, so its length fits in a usize.
		let data_len = u64::from_le_bytes(data_len) as usize;
		// An item name is never empty, so a zero length marks the alignment padding after the last record.
		if name_len == 0 {
			break;
		}
		let Some((stored_name, body)) = body.split_at_checked(name_len) else {
			break;
		};
		let Some((data, rest)) = body.split_at_checked(data_len) else {
			break;
		};
		let stored = std::str::from_utf8(stored_name).ok();
		if stored == Some(name) {
			return Ok((stored.map(Cow::Borrowed), data));
		}
		records = rest;
	}
	Err(Error::not_found("the running image carries no such item"))
}

unsafe extern "C" {
	fn _dyld_get_image_header(image_index: u32) -> *const u8;
	fn _dyld_get_image_vmaddr_slide(image_index: u32) -> isize;
}
