//! Wire-format constants shared between the packer and the runtime reader.

pub const TAG_NONE: u8 = 0;
pub const TAG_GZIP: u8 = 1;
pub const TAG_BROTLI: u8 = 2;
pub const TAG_LZ4: u8 = 3;

pub const ELF_NOTE_TYPE: u32 = 0x67B8_1572;

pub const MACHO_MARKER: &[u8; 8] = b"EXEPACK\x04";
pub const MACHO_ALIGN: usize = 16;

pub const PE_RT_RCDATA: u16 = 10;

pub use crate::decode::decode;
