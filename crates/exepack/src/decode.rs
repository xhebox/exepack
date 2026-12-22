use std::borrow::Cow;
use std::io::{self, Read};

#[cfg(feature = "gzip")]
use flate2::bufread::GzDecoder;

use crate::error::{Error, OrInvalid};
#[cfg(feature = "brotli")]
use crate::wire::TAG_BROTLI;
#[cfg(feature = "gzip")]
use crate::wire::TAG_GZIP;
#[cfg(feature = "lz4")]
use crate::wire::TAG_LZ4;
use crate::wire::TAG_NONE;

/// An embedded item, decompressed as it is read.
pub struct Item {
	name: Option<Cow<'static, str>>,
	decoder: Decoder,
}

enum Decoder {
	None(&'static [u8]),
	#[cfg(any(feature = "gzip", feature = "brotli", feature = "lz4"))]
	Stored {
		tag: u8,
		data: &'static [u8],
	},
	// The slice is its own buffer, so gzip reads it in place.
	#[cfg(feature = "gzip")]
	Gzip(Box<GzDecoder<&'static [u8]>>),
	#[cfg(feature = "brotli")]
	Brotli(Box<brotli::Decompressor<&'static [u8]>>),
	#[cfg(feature = "lz4")]
	Lz4(lz4_flex::frame::FrameDecoder<&'static [u8]>),
}

impl Decoder {
	#[cfg(any(feature = "gzip", feature = "brotli", feature = "lz4"))]
	fn open(tag: u8, data: &'static [u8]) -> Self {
		match tag {
			#[cfg(feature = "gzip")]
			TAG_GZIP => Self::Gzip(Box::new(GzDecoder::new(data))),
			#[cfg(feature = "brotli")]
			TAG_BROTLI => Self::Brotli(Box::new(brotli::Decompressor::new(data, 4096))),
			#[cfg(feature = "lz4")]
			TAG_LZ4 => Self::Lz4(lz4_flex::frame::FrameDecoder::new(data)),
			_ => unreachable!("tag {tag} is refused when the item is opened"),
		}
	}
}

impl Item {
	/// The bytes of an item stored uncompressed, which the running image maps, or `None` if it was compressed.
	///
	/// Only the bytes not yet read are returned.
	pub fn as_bytes(&self) -> Option<&'static [u8]> {
		match self.decoder {
			Decoder::None(data) => Some(data),
			#[cfg(any(feature = "gzip", feature = "brotli", feature = "lz4"))]
			_ => None,
		}
	}

	pub(crate) fn named(mut self, name: Option<Cow<'static, str>>) -> Self {
		self.name = name;
		self
	}

	fn failed(&self, error: io::Error) -> io::Error {
		match &self.name {
			Some(name) => io::Error::new(error.kind(), Error::read_failed(name, error)),
			None => error,
		}
	}
}

impl Read for Item {
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		#[cfg(any(feature = "gzip", feature = "brotli", feature = "lz4"))]
		if let Decoder::Stored { tag, data } = self.decoder {
			self.decoder = Decoder::open(tag, data);
		}
		let read = match &mut self.decoder {
			Decoder::None(data) => data.read(buf),
			#[cfg(feature = "gzip")]
			Decoder::Gzip(decoder) => decoder.read(buf),
			#[cfg(feature = "brotli")]
			Decoder::Brotli(decoder) => decoder.read(buf),
			#[cfg(feature = "lz4")]
			Decoder::Lz4(decoder) => decoder.read(buf),
			#[cfg(any(feature = "gzip", feature = "brotli", feature = "lz4"))]
			Decoder::Stored { .. } => unreachable!("the stored bytes were opened just above"),
		};
		read.map_err(|error| self.failed(error))
	}
}

pub fn decode(stored: &'static [u8]) -> Result<Item, Error> {
	let (&tag, data) = stored
		.split_first()
		.or_invalid("the item carries no compression tag")?;
	Ok(Item {
		name: None,
		decoder: match tag {
			TAG_NONE => Decoder::None(data),
			#[cfg(feature = "gzip")]
			TAG_GZIP => Decoder::Stored { tag, data },
			#[cfg(feature = "brotli")]
			TAG_BROTLI => Decoder::Stored { tag, data },
			#[cfg(feature = "lz4")]
			TAG_LZ4 => Decoder::Stored { tag, data },
			_ => {
				return Err(Error::invalid(format!(
					"the item is compressed under tag {tag}, which this build does not know; a newer exepack stored it"
				)));
			}
		},
	})
}

#[cfg(test)]
mod tests {
	use std::io::Read;

	use assert2::{assert, check};

	use super::decode;
	use crate::error::ErrorKind;
	use crate::wire::TAG_NONE;

	#[test]
	fn uncompressed_item_lends_its_bytes() {
		let mut item = decode(&[TAG_NONE, b'h', b'i']).unwrap();
		check!(item.as_bytes() == Some(&b"hi"[..]));
		let mut bytes = Vec::new();
		item.read_to_end(&mut bytes).unwrap();
		check!(bytes == b"hi");
	}

	#[test]
	fn empty_payload_and_unknown_tag_are_invalid() {
		let Err(empty) = decode(&[]) else {
			panic!("an empty payload is not an item");
		};
		assert!(empty.kind() == ErrorKind::Invalid);
		let Err(unknown) = decode(&[99]) else {
			panic!("an unknown tag is not an item");
		};
		assert!(unknown.kind() == ErrorKind::Invalid);
	}

	#[cfg(feature = "lz4")]
	#[test]
	fn an_item_is_opened_when_it_is_first_read() {
		use crate::wire::TAG_LZ4;
		let mut item = decode(vec![TAG_LZ4, 0, 0, 0].leak()).unwrap();
		check!(item.as_bytes().is_none());
		let error = item
			.read_to_end(&mut Vec::new())
			.expect_err("the frame header is no lz4");
		check!(error.to_string() == "failed to fill whole buffer");
	}

	#[cfg(feature = "lz4")]
	#[test]
	fn a_failed_read_names_the_item() {
		use crate::wire::TAG_LZ4;
		use std::io;
		let mut item = decode(vec![TAG_LZ4, 0, 0, 0].leak())
			.unwrap()
			.named(Some("kernel".into()));
		let error = item
			.read_to_end(&mut Vec::new())
			.expect_err("the frame header is no lz4");
		check!(error.to_string() == "item \"kernel\": failed to fill whole buffer");
		check!(error.kind() == io::ErrorKind::UnexpectedEof);
	}

	#[cfg(feature = "gzip")]
	#[test]
	fn a_decoder_that_fails_mid_stream_still_names_the_item() {
		use std::io::Write;

		use crate::wire::TAG_GZIP;
		use flate2::Compression;
		use flate2::write::GzEncoder;

		let payload = b"the item, as it was written".repeat(16);
		let mut stored = Vec::new();
		stored.push(TAG_GZIP);
		let mut encoder = GzEncoder::new(&mut stored, Compression::default());
		encoder.write_all(&payload).unwrap();
		encoder.finish().unwrap();
		let truncated = stored[..stored.len() - 4].to_vec();
		let mut item = decode(truncated.leak())
			.unwrap()
			.named(Some("kernel".into()));
		let error = item
			.read_to_end(&mut Vec::new())
			.expect_err("the stream was cut short");
		check!(error.to_string().starts_with("item \"kernel\": "));
	}
}
