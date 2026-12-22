//! Append a mapped ELF note segment without rebuilding the original image.
//!
//! The program header table cannot grow in place, so a copy of it, two entries longer, opens the new segment:
//!
//! ```text
//! file    original image | pad to a page | header table | notes | section names | section headers
//!                                        '---- new PT_LOAD -----'   (only if the image has sections)
//!                                                       '-PT_NOTE'
//! memory  last PT_LOAD and its .bss | a page | new PT_LOAD
//! ```
//!
//! Each item is one note of type `NOTE_TYPE`, named after the item, whose desc is the packed item alone.

use std::{
	io::{self, Read, Write},
	mem::size_of,
};

use anyhow::{Context, Result, ensure};
use object::{
	elf::{self, FileHeader64, NoteHeader64, ProgramHeader64, SectionHeader64},
	endian::{Endianness, U32, U64},
	pod,
	read::elf::{FileHeader, SectionHeader},
};

use crate::Compression;

// The one mark of our own notes: the image carries notes by others too, and each of ours is named after the item it packs.
const NOTE_TYPE: elf::NoteType = elf::NoteType(exepack::wire::ELF_NOTE_TYPE);
type Header = FileHeader64<Endianness>;
type Program = ProgramHeader64<Endianness>;
type Section = SectionHeader64<Endianness>;

/// Bytes that sit at `offset` in the file and at `address` in memory.
#[derive(Clone, Copy)]
struct Span {
	offset: u64,
	address: u64,
	size: u64,
	align: u64,
}

pub(super) fn append(
	image: &[u8],
	items: impl Iterator<Item = (impl AsRef<str>, impl Read)>,
	compression: Compression,
	output: &mut impl Write,
) -> Result<()> {
	let mut header = *Header::parse(image)?;
	let endian = header.endian()?;
	let mut programs = header.program_headers(endian, image)?.to_vec();

	// The largest alignment and the first address past every PT_LOAD.
	let mut page = 4096;
	let mut end = None;
	for program in programs
		.iter()
		.filter(|program| program.p_type.get(endian) == elf::PT_LOAD)
	{
		page = page.max(program.p_align.get(endian));
		let last = (program.p_vaddr.get(endian))
			.checked_add(program.p_memsz.get(endian))
			.context("ELF load address overflow")?;
		end = end.max(Some(last));
	}
	let end = end.context("the ELF has no PT_LOAD segment")?;
	ensure!(page.is_power_of_two(), "invalid ELF load alignment");

	let count = u16::try_from(programs.len() + 2)?;
	ensure!(count < elf::PN_XNUM, "too many ELF program headers");
	// The file offset follows the image, but the address skips its .bss, so the file does not grow by the size of .bss.
	// The extra page keeps the segment clear of the last one's tail: bfd, having relaid the file, pulls this segment's address down by less than a page to keep `p_offset == p_vaddr (mod p_align)` (`vma_page_aligned_bias`), and leaves `p_paddr` behind. A writable segment would not help; only moving it clear does.
	let table = Span {
		offset: (image.len() as u64).next_multiple_of(page),
		address: end
			.checked_next_multiple_of(page)
			.and_then(|address| address.checked_add(page))
			.context("ELF load address overflow")?,
		size: u64::from(count) * size_of::<Program>() as u64,
		align: page,
	};

	// Everything from the table on is new; the image before it is written out as it is, but for its header.
	let mut tail = vec![0; usize::try_from(table.size)?];
	write_notes(endian, &mut tail, items, compression)?;
	let size = tail.len() as u64 - table.size;
	// The segment's end is the last address left to check, and bounds every address before it.
	ensure!(
		table.address.checked_add(table.size + size).is_some(),
		"ELF load address overflow"
	);
	let notes = Span {
		offset: table.offset + table.size,
		address: table.address + table.size,
		size,
		align: 4,
	};

	for program in &mut programs {
		if program.p_type.get(endian) == elf::PT_PHDR {
			*program = Program {
				p_flags: program.p_flags,
				p_align: program.p_align,
				..new_program(endian, elf::PT_PHDR, table)
			};
		}
	}
	let load = Span {
		size: table.size + notes.size,
		..table
	};
	programs.push(new_program(endian, elf::PT_LOAD, load));
	programs.push(new_program(endian, elf::PT_NOTE, notes));
	tail[..table.size as usize].copy_from_slice(pod::bytes_of_slice(&programs));
	header.e_phoff.set(endian, table.offset);
	header.e_phnum.set(endian, count);

	add_sections(endian, &mut header, image, &mut tail, table, notes)?;
	let pad = table.offset - image.len() as u64;
	(|| {
		output.write_all(pod::bytes_of(&header))?;
		output.write_all(&image[size_of::<Header>()..])?;
		io::copy(&mut io::repeat(0).take(pad), output)?;
		output.write_all(&tail)
	})()
	.context("write ELF")
}

/// Append each item as a note: header, NUL-terminated name, desc, each of the last two padded to 4 bytes. `tail`
/// starts on a page, so its offsets align as the file's do.
fn write_notes(
	endian: Endianness,
	tail: &mut Vec<u8>,
	items: impl Iterator<Item = (impl AsRef<str>, impl Read)>,
	compression: Compression,
) -> Result<()> {
	for (name, input) in items {
		let name = name.as_ref();
		// The header waits for the desc size, known once the item is compressed.
		let start = tail.len();
		tail.resize(start + size_of::<NoteHeader64<Endianness>>(), 0);
		tail.extend_from_slice(name.as_bytes());
		tail.push(0);
		tail.resize(tail.len().next_multiple_of(4), 0);
		let desc = tail.len();
		compression.encode(input, tail)?;
		let note = NoteHeader64 {
			n_namesz: U32::new(
				endian,
				u32::try_from(name.len() + 1).context("an item name is too long")?,
			),
			n_descsz: U32::new(endian, u32::try_from(tail.len() - desc)?),
			n_type: U32::new(endian, NOTE_TYPE),
		};
		tail[start..start + size_of::<NoteHeader64<Endianness>>()]
			.copy_from_slice(pod::bytes_of(&note));
		tail.resize(tail.len().next_multiple_of(4), 0);
	}
	Ok(())
}

/// Cover the table and the notes with allocated sections, if the image has a section table at all: section-based
/// strip tools otherwise discard or zero the bytes. The names go into a copy of the section name table, and the
/// section table moves behind it.
fn add_sections(
	endian: Endianness,
	header: &mut Header,
	image: &[u8],
	tail: &mut Vec<u8>,
	table: Span,
	notes: Span,
) -> Result<()> {
	let mut sections = header.section_headers(endian, image)?.to_vec();
	if sections.is_empty() {
		return Ok(());
	}
	let index = header.section_strings_index(endian, image)?.0;
	let strings = sections
		.get_mut(index)
		.context("invalid ELF section string table index")?;
	let names = strings.data(endian, image)?;
	let start = tail.len();
	let table_name = u32::try_from(names.len())?;
	tail.extend_from_slice(names);
	tail.extend_from_slice(b".exepack.phdrs\0");
	let notes_name = u32::try_from(tail.len() - start)?;
	tail.extend_from_slice(b".note.exepack\0");
	strings.sh_offset.set(endian, table.offset + start as u64);
	strings.sh_size.set(endian, (tail.len() - start) as u64);
	tail.resize(tail.len().next_multiple_of(8), 0);

	sections.push(new_section(endian, table_name, elf::SHT_PROGBITS, table));
	sections.push(new_section(endian, notes_name, elf::SHT_NOTE, notes));
	let count = u16::try_from(sections.len())?;
	ensure!(count < elf::SHN_LORESERVE, "too many ELF sections");
	header.e_shoff.set(endian, table.offset + tail.len() as u64);
	header.e_shnum.set(endian, count);
	tail.extend_from_slice(pod::bytes_of_slice(&sections));
	Ok(())
}

/// A read-only segment holding `span`.
fn new_program(endian: Endianness, kind: elf::ProgramType, span: Span) -> Program {
	Program {
		p_type: U32::new(endian, kind),
		p_flags: U32::new(endian, elf::PF_R),
		p_offset: U64::new(endian, span.offset),
		p_vaddr: U64::new(endian, span.address),
		p_paddr: U64::new(endian, span.address),
		p_filesz: U64::new(endian, span.size),
		p_memsz: U64::new(endian, span.size),
		p_align: U64::new(endian, span.align),
	}
}

/// An allocated section holding `span`, named by the offset `name` into the section name table.
fn new_section(endian: Endianness, name: u32, kind: elf::SectionType, span: Span) -> Section {
	Section {
		sh_name: U32::new(endian, name),
		sh_type: U32::new(endian, kind),
		sh_flags: U64::new(endian, elf::SHF_ALLOC),
		sh_addr: U64::new(endian, span.address),
		sh_offset: U64::new(endian, span.offset),
		sh_size: U64::new(endian, span.size),
		sh_link: U32::new(endian, 0),
		sh_info: U32::new(endian, 0),
		sh_addralign: U64::new(endian, span.align),
		sh_entsize: U64::new(endian, 0),
	}
}

#[cfg(test)]
mod cross_tests {
	use std::io::Read;

	use super::*;
	use crate::Container;
	use anyhow::Result;
	use assert2::{assert, check};
	use object::{
		endian::U16,
		read::elf::{NoteIterator, ProgramHeader as _},
	};

	fn minimal_elf() -> Vec<u8> {
		const SHSTRTAB: usize = 0x100;
		const SHOFF: usize = 0x200;
		let endian = Endianness::Little;
		let strings = b"\0.text\0.shstrtab\0";
		let mut bytes = vec![0u8; 0x1000];
		let e_ident = elf::Ident {
			magic: elf::ELFMAG,
			class: elf::ELFCLASS64,
			data: elf::ELFDATA2LSB,
			version: elf::EV_CURRENT,
			os_abi: elf::OsAbi(0),
			abi_version: 0,
			padding: [0; 7],
		};
		let header = Header {
			e_ident,
			e_type: U16::new(endian, elf::ET_DYN),
			e_machine: U16::new(endian, elf::EM_X86_64),
			e_version: U32::new(endian, 1),
			e_entry: U64::new(endian, 0),
			e_phoff: U64::new(endian, size_of::<Header>() as u64),
			e_shoff: U64::new(endian, SHOFF as u64),
			e_flags: U32::new(endian, elf::FileFlags(0)),
			e_ehsize: U16::new(endian, size_of::<Header>() as u16),
			e_phentsize: U16::new(endian, size_of::<Program>() as u16),
			e_phnum: U16::new(endian, 1),
			e_shentsize: U16::new(endian, size_of::<Section>() as u16),
			e_shnum: U16::new(endian, 3),
			e_shstrndx: U16::new(endian, elf::SymbolSection(2)),
		};
		let program = new_program(
			endian,
			elf::PT_LOAD,
			Span {
				offset: 0,
				address: 0,
				size: 0x1000,
				align: 0x1000,
			},
		);
		let null = Section {
			sh_name: U32::new(endian, 0),
			sh_type: U32::new(endian, elf::SHT_NULL),
			sh_flags: U64::new(endian, elf::SectionFlags(0)),
			sh_addr: U64::new(endian, 0),
			sh_offset: U64::new(endian, 0),
			sh_size: U64::new(endian, 0),
			sh_link: U32::new(endian, 0),
			sh_info: U32::new(endian, 0),
			sh_addralign: U64::new(endian, 0),
			sh_entsize: U64::new(endian, 0),
		};
		let text = Section {
			sh_name: U32::new(endian, 1),
			sh_type: U32::new(endian, elf::SHT_PROGBITS),
			sh_flags: U64::new(endian, elf::SHF_ALLOC | elf::SHF_EXECINSTR),
			sh_addr: U64::new(endian, 0x80),
			sh_offset: U64::new(endian, 0x80),
			sh_size: U64::new(endian, 0x10),
			sh_link: U32::new(endian, 0),
			sh_info: U32::new(endian, 0),
			sh_addralign: U64::new(endian, 16),
			sh_entsize: U64::new(endian, 0),
		};
		let shstrtab = Section {
			sh_name: U32::new(endian, 7),
			sh_type: U32::new(endian, elf::SHT_STRTAB),
			sh_flags: U64::new(endian, elf::SectionFlags(0)),
			sh_addr: U64::new(endian, 0),
			sh_offset: U64::new(endian, SHSTRTAB as u64),
			sh_size: U64::new(endian, strings.len() as u64),
			sh_link: U32::new(endian, 0),
			sh_info: U32::new(endian, 0),
			sh_addralign: U64::new(endian, 1),
			sh_entsize: U64::new(endian, 0),
		};
		bytes[..size_of::<Header>()].copy_from_slice(pod::bytes_of(&header));
		bytes[size_of::<Header>()..size_of::<Header>() + size_of::<Program>()]
			.copy_from_slice(pod::bytes_of(&program));
		bytes[SHSTRTAB..SHSTRTAB + strings.len()].copy_from_slice(strings);
		let sections = [null, text, shstrtab];
		let sections = pod::bytes_of_slice(&sections);
		bytes[SHOFF..SHOFF + sections.len()].copy_from_slice(sections);
		bytes
	}

	#[test]
	fn cross_platform_elf_append_embeds_notes() -> Result<()> {
		let image = minimal_elf();
		assert!(matches!(Container::detect(&image)?, Container::Elf));
		let mut out = Vec::new();
		Container::Elf.append(
			&image,
			[("kernel", &b"hello elf"[..]), ("other", &b"second"[..])],
			Compression::None,
			None,
			&mut out,
		)?;

		let header = Header::parse(out.as_slice())?;
		let endian = header.endian()?;
		let programs = header.program_headers(endian, out.as_slice())?;
		let note_phdr = programs
			.iter()
			.rfind(|p| p.p_type.get(endian) == elf::PT_NOTE)
			.expect("packed ELF carries PT_NOTE");
		let note_bytes = note_phdr
			.data(endian, out.as_slice())
			.map_err(|()| anyhow::anyhow!("invalid PT_NOTE range"))?;
		let notes = NoteIterator::<Header>::new(endian, note_phdr.p_align.get(endian), note_bytes)?;
		let mut found = Vec::new();
		for note in notes {
			let note = note?;
			if note.n_type(endian) == NOTE_TYPE {
				let name = std::str::from_utf8(note.name())?.to_owned();
				let leaked: &'static [u8] = Box::leak(note.desc().to_vec().into_boxed_slice());
				let mut item = exepack::wire::decode(leaked)?;
				let mut decoded = Vec::new();
				item.read_to_end(&mut decoded)?;
				found.push((name, decoded));
			}
		}
		check!(
			found
				== vec![
					("kernel".to_owned(), b"hello elf".to_vec()),
					("other".to_owned(), b"second".to_vec()),
				]
		);

		// The section table grows too, so section-based tools keep the notes.
		let sections = header.section_headers(endian, out.as_slice())?;
		check!(sections.len() == 5);
		let strings = header.section_strings(endian, out.as_slice(), sections)?;
		let mut names = Vec::new();
		for section in sections {
			names.push(std::str::from_utf8(section.name(endian, strings)?)?.to_owned());
		}
		check!(names == vec!["", ".text", ".shstrtab", ".exepack.phdrs", ".note.exepack"]);
		Ok(())
	}
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
	use crate::{Compression, Container};
	use anyhow::{Result, anyhow};
	use assert2::check;
	use object::{
		elf::{FileHeader64, PT_LOAD, ProgramHeader64},
		endian::Endianness,
		pod,
		read::elf::FileHeader,
	};

	#[test]
	fn an_item_name_may_match_a_native_section() -> Result<()> {
		let main = std::fs::read(std::env::current_exe()?)?;
		Container::Elf.append(
			&main,
			[(".text", &b"the item"[..])],
			Compression::None,
			None,
			&mut Vec::new(),
		)?;
		Ok(())
	}

	fn with_bss(extra: u64) -> Result<Vec<u8>> {
		let mut bytes = std::fs::read(std::env::current_exe()?)?;
		let endian = FileHeader64::<Endianness>::parse(bytes.as_slice())?.endian()?;
		let (header, _) = pod::from_bytes::<FileHeader64<Endianness>>(&bytes)
			.map_err(|_| anyhow!("invalid carrier header"))?;
		let (phoff, phnum) = (
			usize::try_from(header.e_phoff.get(endian))?,
			usize::from(header.e_phnum.get(endian)),
		);
		let (programs, _) =
			pod::slice_from_bytes_mut::<ProgramHeader64<Endianness>>(&mut bytes[phoff..], phnum)
				.map_err(|_| anyhow!("invalid carrier program headers"))?;
		let last = programs
			.iter_mut()
			.filter(|program| program.p_type.get(endian) == PT_LOAD)
			.max_by_key(|program| program.p_vaddr.get(endian))
			.ok_or_else(|| anyhow!("the carrier has no load segment"))?;
		last.p_memsz.set(endian, last.p_memsz.get(endian) + extra);
		Ok(bytes)
	}

	#[test]
	fn a_large_bss_does_not_grow_the_file() -> Result<()> {
		const BSS: u64 = 256 << 20;
		let main = with_bss(BSS)?;
		let mut out = Vec::new();
		Container::Elf.append(
			&main,
			[("kernel", &b"the item"[..])],
			Compression::None,
			None,
			&mut out,
		)?;
		let growth = u64::try_from(out.len() - main.len())?;
		check!(growth < BSS / 16);
		Ok(())
	}
}
