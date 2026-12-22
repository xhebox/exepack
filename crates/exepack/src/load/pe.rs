//! Read the RCDATA resources embedded in the running PE image.

use std::borrow::Cow;

use crate::error::{Error, OrInvalid};

/// The bytes stored as the `name` resource of the running module.
pub(super) fn find(name: &str) -> Result<(Option<Cow<'static, str>>, &'static [u8]), Error> {
	use windows_sys::Win32::System::LibraryLoader::{
		FindResourceW, GetModuleHandleW, LoadResource, LockResource, SizeofResource,
	};
	let mut wide = Vec::with_capacity(name.len() + 1);
	let mut buf = [0; 2];
	for ch in name.chars().flat_map(char::to_uppercase) {
		wide.extend_from_slice(ch.encode_utf16(&mut buf));
	}
	wide.push(0);
	// SAFETY: Windows owns the executable module and its mapped resources for the lifetime of the process.
	unsafe {
		let module = GetModuleHandleW(std::ptr::null());
		if module.is_null() {
			return Err(std::io::Error::last_os_error())
				.or_invalid("the executable module cannot be found");
		}
		// `RT_RCDATA` is Win32 resource type 10.
		let resource = FindResourceW(
			module,
			wide.as_ptr(),
			crate::wire::PE_RT_RCDATA as usize as *const u16,
		);
		if resource.is_null() {
			return Err(Error::not_found("the running image carries no such item"));
		}
		let size = SizeofResource(module, resource) as usize;
		let data = LoadResource(module, resource);
		if data.is_null() {
			return Err(std::io::Error::last_os_error())
				.or_invalid("the item resource cannot be loaded");
		}
		let ptr = LockResource(data);
		if ptr.is_null() {
			return Err(std::io::Error::last_os_error())
				.or_invalid("the item resource cannot be mapped");
		}
		let data = std::slice::from_raw_parts(ptr.cast::<u8>(), size);
		Ok((Some(Cow::Owned(name.to_owned())), data))
	}
}
