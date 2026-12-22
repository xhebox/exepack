//! Read the items embedded in the running ELF image's note segment.
//!
//! Each item is one note of type `NOTE_TYPE`, named after the item, whose desc is the packed item alone.

use std::borrow::Cow;
use std::sync::OnceLock;

use object::elf;
#[cfg(target_pointer_width = "64")]
use object::elf::FileHeader64;
use object::endian::NativeEndian;
use object::read::elf::{FileHeader, NoteIterator};

use crate::error::{Error, OrInvalid};

// The one mark of our own notes: the image carries notes by others too, and each of ours is named after the item it packs.
const NOTE_TYPE: elf::NoteType = elf::NoteType(crate::wire::ELF_NOTE_TYPE);

#[cfg(target_pointer_width = "64")]
type NativeHeader = FileHeader64<NativeEndian>;
#[cfg(target_pointer_width = "32")]
type NativeHeader = elf::FileHeader32<NativeEndian>;

/// The alignment and bytes of the PT_NOTE segment that holds the items.
type Notes = (<NativeHeader as FileHeader>::Word, &'static [u8]);

/// Locate the PT_NOTE segment of the main executable.
fn locate_notes() -> Result<Notes, Error> {
	let mut image: Option<libc::dl_phdr_info> = None;
	// The callback stops the walk with 1, so the return value is 1 exactly when libc reached it.
	let walked = unsafe {
		// The info of the main executable, taken by value: libc keeps it only for the call.
		unsafe extern "C" fn first_image(
			info: *mut libc::dl_phdr_info,
			_size: usize,
			data: *mut libc::c_void,
		) -> libc::c_int {
			// SAFETY: libc supplies a valid info for the duration of the call, and data points to the Option the caller owns.
			unsafe { *data.cast::<Option<libc::dl_phdr_info>>() = Some(*info) };
			1
		}
		// SAFETY: the callback receives a pointer to image for the duration of this synchronous call and stops at the main executable.
		libc::dl_iterate_phdr(
			Some(first_image),
			(&mut image as *mut Option<libc::dl_phdr_info>).cast(),
		)
	};
	let Some(image) = image else {
		// A zero means the callback never ran: libc walked no image at all.
		return Err(Error::not_found(format!(
			"the running image carries no such item, and libc described no image: dl_iterate_phdr returned {walked}"
		)));
	};

	// SAFETY: the loader keeps them mapped for the process lifetime.
	let programs =
		unsafe { std::slice::from_raw_parts(image.dlpi_phdr, usize::from(image.dlpi_phnum)) };
	let base = image.dlpi_addr as usize;
	let not_found = || Error::not_found("the running image carries no such item");
	// `append` pushes its PT_LOAD and PT_NOTE after the existing ones, so ours are the last of each.
	let (Some(load), Some(program)) = (
		programs.iter().rfind(|p| p.p_type == libc::PT_LOAD),
		programs.iter().rfind(|p| p.p_type == libc::PT_NOTE),
	) else {
		return Err(not_found());
	};

	// PT_NOTE creates no mapping, and GNU strip moves the note and its PT_LOAD without updating the PT_NOTE's p_vaddr. Resolve its file range through the PT_LOAD instead.
	let size = program.p_filesz;
	let Some(start) = program.p_offset.checked_sub(load.p_offset).filter(|start| {
		size != 0
			&& start
				.checked_add(size)
				.is_some_and(|end| end <= load.p_filesz)
	}) else {
		return Err(not_found());
	};
	// The segment is mapped, so its address and size fit in a usize.
	let address = (load.p_vaddr as usize)
		.wrapping_add(start as usize)
		.wrapping_add(base);
	// SAFETY: the note range was checked against the executable's file-backed load segments.
	let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, size as usize) };

	Ok((program.p_align, bytes))
}

/// The bytes stored under `name` in the running image.
pub(super) fn find(name: &str) -> Result<(Option<Cow<'static, str>>, &'static [u8]), Error> {
	static NOTES: OnceLock<Result<Notes, Error>> = OnceLock::new();
	let (align, bytes) = *NOTES
		.get_or_init(locate_notes)
		.as_ref()
		.map_err(Clone::clone)?;
	let notes = NoteIterator::<NativeHeader>::new(NativeEndian, align, bytes)
		.or_invalid("a PT_NOTE segment of the running image is malformed")?;
	for note in notes {
		let note = note.or_invalid("a note of the running image is malformed")?;
		// The type comes first: the notes of the running image are not all ours, and a note by another tool could bear the name we are after.
		let stored = std::str::from_utf8(note.name()).ok();
		if note.n_type(NativeEndian) == NOTE_TYPE && stored == Some(name) {
			return Ok((stored.map(Cow::Borrowed), note.desc()));
		}
	}

	Err(Error::not_found("the running image carries no such item"))
}
