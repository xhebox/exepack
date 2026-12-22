use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use exepack_cli::{Compression, Container};

#[derive(Parser)]
#[command(version, about = "Embed items into a single executable")]
struct Cli {
	/// The executable the items are embedded in.
	#[arg(long)]
	main: PathBuf,
	/// The image to write: `main` carrying the items.
	#[arg(long)]
	output: PathBuf,
	/// Compression applied to each item: none, lz4, gzip[:0-9] (default 6) or brotli[:0-11] (default 11).
	#[cfg_attr(feature = "lz4", arg(long, default_value = "lz4"))]
	#[cfg_attr(not(feature = "lz4"), arg(long, default_value = "none"))]
	compress: Compression,
	/// Entitlements plist to embed when signing a Mach-O image (overrides any existing entitlements).
	#[arg(long, value_name = "PLIST")]
	entitlements: Option<PathBuf>,
	/// An item to embed, as `NAME=PATH`; repeat once per item.
	#[arg(long = "item", value_name = "NAME=PATH", required = true)]
	items: Vec<String>,
}

fn main() -> Result<()> {
	let args = Cli::parse();

	let entitlements = args
		.entitlements
		.as_deref()
		.map(|path| {
			std::fs::read(path)
				.with_context(|| format!("read entitlements from {}", path.display()))
		})
		.transpose()?;

	let mut items: Vec<(&str, std::fs::File)> = Vec::with_capacity(args.items.len());
	for spec in &args.items {
		let (name, path) = spec
			.split_once('=')
			.with_context(|| format!("--item {spec:?} is not NAME=PATH"))?;
		let file =
			std::fs::File::open(path).with_context(|| format!("open item {name} from {path}"))?;
		items.push((name, file));
	}

	let mut image = std::fs::File::open(&args.main)
		.with_context(|| format!("open the main executable {}", args.main.display()))?;
	let metadata = image
		.metadata()
		.with_context(|| format!("read the metadata of {}", args.main.display()))?;
	// The output copy carries the permissions of the executable it was read from, setuid and setgid included.
	#[cfg(unix)]
	let mode = {
		use std::os::unix::fs::PermissionsExt;
		metadata.permissions().mode() & 0o7777
	};

	let mut bytes =
		Vec::with_capacity(usize::try_from(metadata.len()).map_or(0, |len| len.saturating_add(1)));
	image
		.read_to_end(&mut bytes)
		.context("read the main executable")?;
	let container = Container::detect(&bytes)?;
	ensure!(
		entitlements.is_none() || matches!(container, Container::MachO),
		"entitlements are only supported for Mach-O images"
	);
	let mut out = std::fs::File::create(&args.output)
		.with_context(|| format!("create {}", args.output.display()))?;
	container
		.append(
			&bytes,
			items,
			args.compress,
			entitlements.as_deref(),
			&mut out,
		)
		.with_context(|| format!("embed items in {}", args.main.display()))?;

	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(&args.output, std::fs::Permissions::from_mode(mode))
			.with_context(|| format!("mark {} executable", args.output.display()))?;
	}
	Ok(())
}
