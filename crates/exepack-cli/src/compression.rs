use std::io::{self, Read};
use std::str::FromStr;

#[cfg(any(feature = "gzip", feature = "brotli"))]
use anyhow::ensure;
use anyhow::{Context, Result, bail};
#[cfg(feature = "brotli")]
use exepack::wire::TAG_BROTLI;
#[cfg(feature = "gzip")]
use exepack::wire::TAG_GZIP;
#[cfg(feature = "lz4")]
use exepack::wire::TAG_LZ4;
use exepack::wire::TAG_NONE;
#[cfg(feature = "gzip")]
use flate2::Compression as Level;
#[cfg(feature = "gzip")]
use flate2::write::GzEncoder;

/// How each item is compressed, with the level for those that take one.
#[derive(Clone, Copy)]
pub enum Compression {
	None,
	/// Levels 0-9.
	#[cfg(feature = "gzip")]
	Gzip(u32),
	/// Levels 0-11.
	#[cfg(feature = "brotli")]
	Brotli(u32),
	#[cfg(feature = "lz4")]
	Lz4,
}

impl Compression {
	/// The tag stored ahead of each item; `decode` matches on the same values.
	fn tag(self) -> u8 {
		match self {
			Self::None => TAG_NONE,
			#[cfg(feature = "gzip")]
			Self::Gzip(_) => TAG_GZIP,
			#[cfg(feature = "brotli")]
			Self::Brotli(_) => TAG_BROTLI,
			#[cfg(feature = "lz4")]
			Self::Lz4 => TAG_LZ4,
		}
	}

	/// Reject a level outside the compression's range.
	fn checked(self) -> Result<Self> {
		match self {
			#[cfg(feature = "gzip")]
			Self::Gzip(level) => ensure!(level <= 9, "gzip takes a level in 0-9, not {level}"),
			#[cfg(feature = "brotli")]
			Self::Brotli(level) => {
				ensure!(level <= 11, "brotli takes a level in 0-11, not {level}")
			}
			_ => {}
		}
		Ok(self)
	}

	/// Compress `input` onto the end of `out`, tag first.
	pub(crate) fn encode(self, mut input: impl Read, out: &mut Vec<u8>) -> Result<()> {
		out.push(self.tag());
		match self {
			#[cfg(feature = "gzip")]
			Self::Gzip(level) => {
				let mut encoder = GzEncoder::new(&mut *out, Level::new(level));
				io::copy(&mut input, &mut encoder)?;
				encoder.finish()?;
			}
			#[cfg(feature = "brotli")]
			Self::Brotli(level) => {
				// The largest window brotli allows.
				let mut encoder = brotli::CompressorWriter::new(&mut *out, 4096, level, 24);
				io::copy(&mut input, &mut encoder)?;
				// Ends the stream; writing into a Vec cannot fail.
				encoder.into_inner();
			}
			#[cfg(feature = "lz4")]
			Self::Lz4 => {
				let mut encoder = lz4_flex::frame::FrameEncoder::new(&mut *out);
				io::copy(&mut input, &mut encoder)?;
				encoder.finish()?;
			}
			Self::None => {
				input.read_to_end(out)?;
			}
		}
		Ok(())
	}
}

/// `none`, `lz4`, or `gzip` and `brotli` with an optional `:LEVEL`, by default 6 and 11.
impl FromStr for Compression {
	type Err = anyhow::Error;

	fn from_str(spec: &str) -> Result<Self> {
		let (name, level) = match spec.split_once(':') {
			Some((name, level)) => (
				name,
				Some(
					level
						.parse::<u32>()
						.with_context(|| format!("{level:?} is not a level"))?,
				),
			),
			None => (spec, None),
		};
		let compression = match (name, level) {
			("none", None) => Self::None,
			#[cfg(feature = "gzip")]
			("gzip", level) => Self::Gzip(level.unwrap_or(6)),
			#[cfg(feature = "brotli")]
			("brotli", level) => Self::Brotli(level.unwrap_or(11)),
			#[cfg(feature = "lz4")]
			("lz4", None) => Self::Lz4,
			("none", Some(_)) => bail!("{name} takes no level"),
			#[cfg(feature = "lz4")]
			("lz4", Some(_)) => bail!("{name} takes no level"),
			_ => {
				let names = [
					"none",
					#[cfg(feature = "gzip")]
					"gzip",
					#[cfg(feature = "brotli")]
					"brotli",
					#[cfg(feature = "lz4")]
					"lz4",
				];
				bail!("{name:?} is none of {}", names.join(", "))
			}
		};
		compression.checked()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use assert2::{assert, check};
	use insta::assert_snapshot;
	use rstest::rstest;

	#[test]
	fn a_level_the_compression_lacks_is_refused() {
		#[cfg(feature = "gzip")]
		{
			assert!(let Err(gzip) = "gzip:10".parse::<Compression>());
			assert_snapshot!(gzip, @"gzip takes a level in 0-9, not 10");
		}
		#[cfg(feature = "brotli")]
		{
			assert!(let Err(brotli) = "brotli:12".parse::<Compression>());
			assert_snapshot!(brotli, @"brotli takes a level in 0-11, not 12");
		}
		assert!(let Err(none) = "none:1".parse::<Compression>());
		assert_snapshot!(none, @"none takes no level");
	}

	#[test]
	fn an_unknown_compression_lists_only_the_enabled_ones() {
		assert!(let Err(unknown) = "zip".parse::<Compression>());
		let message = unknown.to_string();
		assert!(message.starts_with("\"zip\" is none of none"));
		#[cfg(feature = "gzip")]
		assert!(message.contains("gzip"));
		#[cfg(not(feature = "gzip"))]
		assert!(!message.contains("gzip"));
		#[cfg(feature = "brotli")]
		assert!(message.contains("brotli"));
		#[cfg(not(feature = "brotli"))]
		assert!(!message.contains("brotli"));
		#[cfg(feature = "lz4")]
		assert!(message.contains("lz4"));
		#[cfg(not(feature = "lz4"))]
		assert!(!message.contains("lz4"));
	}

	#[rstest]
	#[case("none")]
	#[cfg_attr(feature = "gzip", case("gzip"), case("gzip:1"))]
	#[cfg_attr(feature = "brotli", case("brotli"), case("brotli:5"))]
	#[cfg_attr(feature = "lz4", case("lz4"))]
	fn each_compression_roundtrips_its_bytes(#[case] spec: &str) -> Result<()> {
		let payload = b"the item, as it was written".repeat(16);
		let compression: Compression = spec.parse()?;
		let mut stored = Vec::new();
		compression.encode(&payload[..], &mut stored)?;
		let mut item = exepack::wire::decode(stored.leak())?;
		if spec == "none" {
			check!(item.as_bytes() == Some(&payload[..]));
		} else {
			check!(item.as_bytes().is_none());
		}
		let mut bytes = Vec::new();
		item.read_to_end(&mut bytes)?;
		check!(bytes == payload);
		Ok(())
	}

	#[cfg(all(feature = "lz4", feature = "gzip", feature = "brotli"))]
	fn stored_size(spec: &str, payload: &[u8]) -> Result<usize> {
		let mut stored = Vec::new();
		spec.parse::<Compression>()?.encode(payload, &mut stored)?;
		Ok(stored.len())
	}

	#[cfg(all(feature = "lz4", feature = "gzip", feature = "brotli"))]
	#[test]
	fn a_fixed_payload_stores_the_same_bytes() -> Result<()> {
		let mut text = String::new();
		let mut state: u64 = 0x2545_f491_4f6c_dd1d;
		for line in 0..4096 {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			text += &format!(
				"{{\"id\":{line},\"hash\":\"{state:016x}\",\"name\":\"asset-{line}\",\"kind\":\"script\"}}\n"
			);
		}
		let mut noise = vec![0; 64 * 1024];
		let mut state: u64 = 0x2545_f491_4f6c_dd1d;
		for byte in &mut noise {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			*byte = state as u8;
		}
		let mut table = String::new();
		for spec in [
			"none",
			"lz4",
			"gzip:1",
			"gzip:6",
			"gzip:9",
			"brotli:5",
			"brotli:11",
		] {
			table += &format!(
				"{spec:9} text {:>7}  noise {:>6}\n",
				stored_size(spec, text.as_bytes())?,
				stored_size(spec, &noise)?,
			);
		}
		assert_snapshot!(table, @r"
none      text  300885  noise  65537
lz4       text  115065  noise  65552
gzip:1    text  102289  noise  69122
gzip:6    text   67344  noise  65575
gzip:9    text   71804  noise  65575
brotli:5  text   55265  noise  65541
brotli:11 text   45111  noise  65541
");
		Ok(())
	}
}
