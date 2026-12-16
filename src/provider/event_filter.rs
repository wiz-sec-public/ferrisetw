use std::alloc::Layout;
use std::error::Error;
use std::sync::Arc;

use windows::Win32::Foundation::BOOLEAN;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_EVENT_ID, EVENT_FILTER_TYPE_EVENT_ID,
    EVENT_FILTER_TYPE_EXECUTABLE_NAME, EVENT_FILTER_TYPE_PID, MAX_EVENT_FILTER_DATA_SIZE,
    MAX_EVENT_FILTER_EVENT_ID_COUNT, MAX_EVENT_FILTER_PID_COUNT,
};

use crate::provider::payload_filter::AggregatedPayloadFilter;

/// Specifies how this provider will filter its events
///
/// Some filters are not effective prior to Windows 8.1 ([source](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor#remarks))
#[derive(Debug)]
pub enum EventFilter {
    /// Filter by PID (`EVENT_FILTER_TYPE_PID`).
    /// This is only effective on kernel mode logger session.
    /// TODO: even for `KernelTrace`, this does not seem to work.
    ///       Maybe there's a distinction between "a trace run in kernel-mode" and a "System trace"?
    ///       See <https://github.com/n4r1b/ferrisetw/issues/51>
    ByPids(Vec<u32>),
    /// Filter by ETW Event ID.
    ByEventIds(Vec<u16>),
    /// Filter by executable file names (`EVENT_FILTER_TYPE_EXECUTABLE_NAME`).
    ///
    /// Entries are joined with `;` and encoded as a NUL-terminated UTF-16 string
    /// up to `MAX_EVENT_FILTER_DATA_SIZE` (1024) bytes.
    ByExecutableNames(Vec<String>),
    /// Filter by compiled TDH event payload filter (`EVENT_FILTER_TYPE_PAYLOAD`).
    Payload(Arc<AggregatedPayloadFilter>),
    // TODO: see https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
    //       and https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2#remarks
    //       other filter types are possible
    //       I'm not always sure what they mean though
}

impl EventFilter {
    /// Builds an EventFilterDescriptor (which can in turn generate an EVENT_FILTER_DESCRIPTOR)
    pub fn to_event_filter_descriptor(&self) -> Result<EventFilterDescriptor, Box<dyn Error>> {
        match self {
            EventFilter::ByPids(pids) => EventFilterDescriptor::try_new_by_process_ids(pids),
            EventFilter::ByEventIds(ids) => EventFilterDescriptor::try_new_by_event_ids(ids),
            EventFilter::ByExecutableNames(names) => {
                EventFilterDescriptor::try_new_by_executable_names(names)
            }
            EventFilter::Payload(filter) => Ok(EventFilterDescriptor::Payload(Arc::clone(filter))),
        }
    }
}

/// Rust-allocated buffer backing a non-TDH `EVENT_FILTER_DESCRIPTOR`.
#[derive(Debug)]
pub struct AllocFilterDescriptor {
    data: *mut u8,
    layout: Layout,
    ty: u32,
}

impl AllocFilterDescriptor {
    /// Allocates a new instance, where the included data is `data_size` bytes, and is suitably aligned for type `T`
    fn try_new<T>(data_size: usize, ty: u32) -> Result<Self, Box<dyn Error>> {
        if data_size == 0 {
            return Err("Filter must not be empty".into());
        }
        if data_size > MAX_EVENT_FILTER_DATA_SIZE as usize {
            // See https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
            return Err("Exceeded filter size limits".into());
        }

        let layout = Layout::from_size_align(data_size, std::mem::align_of::<T>())?;
        let data = unsafe {
            // Safety: layout size is non-zero
            std::alloc::alloc(layout)
        };
        if data.is_null() {
            return Err("Invalid allocation".into());
        }
        Ok(Self { data, layout, ty })
    }
}

impl Drop for AllocFilterDescriptor {
    fn drop(&mut self) {
        unsafe {
            // Safety:
            // * ptr is a block of memory currently allocated via alloc::alloc
            // * layout is the one that was used to allocate that block of memory
            std::alloc::dealloc(self.data, self.layout);
        }
    }
}

/// Similar to windows' `EVENT_FILTER_DESCRIPTOR`, but with owned data
///
/// See [`Self::as_event_filter_descriptor`] to get a Windows-rs-compatible type
#[derive(Debug)]
pub enum EventFilterDescriptor {
    Alloc(AllocFilterDescriptor),
    Payload(Arc<AggregatedPayloadFilter>),
}

impl EventFilterDescriptor {
    /// Build a new instance that will filter by event ID.
    ///
    /// Returns an `Err` in case the allocation failed, or if either zero or too many filter items were given
    pub fn try_new_by_event_ids(eids: &[u16]) -> Result<Self, Box<dyn Error>> {
        if eids.is_empty() {
            return Err("Event ID filter must not be empty".into());
        }
        if eids.len() > MAX_EVENT_FILTER_EVENT_ID_COUNT as usize {
            // See https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
            return Err("Too many event IDs are filtered".into());
        }

        let data_size = std::mem::size_of::<EVENT_FILTER_EVENT_ID>()
            + ((eids.len() - 1) * std::mem::size_of::<u16>());
        let alloc = AllocFilterDescriptor::try_new::<EVENT_FILTER_EVENT_ID>(
            data_size,
            EVENT_FILTER_TYPE_EVENT_ID,
        )?;

        // Populate header fields and the flexible trailing Events array via raw pointers
        // without creating references to uninitialized memory.
        let p = alloc.data.cast::<EVENT_FILTER_EVENT_ID>();
        unsafe {
            std::ptr::addr_of_mut!((*p).FilterIn).write(BOOLEAN(1));
            std::ptr::addr_of_mut!((*p).Reserved).write(0);
            std::ptr::addr_of_mut!((*p).Count).write(eids.len() as u16);
            let events_ptr = std::ptr::addr_of_mut!((*p).Events).cast::<u16>();
            std::ptr::copy_nonoverlapping(eids.as_ptr(), events_ptr, eids.len());
        }

        Ok(Self::Alloc(alloc))
    }

    /// Build a new instance that will filter by 32-bit PIDs (`ULONG`).
    ///
    /// Returns an `Err` in case the allocation failed, or if either zero or too many filter items were given
    pub fn try_new_by_process_ids(pids: &[u32]) -> Result<Self, Box<dyn Error>> {
        if pids.len() > MAX_EVENT_FILTER_PID_COUNT as usize {
            // See https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
            return Err("Too many PIDs are filtered".into());
        }

        let data_size = std::mem::size_of_val(pids); // PIDs are ULONG (32-bit)
        let alloc = AllocFilterDescriptor::try_new::<u32>(data_size, EVENT_FILTER_TYPE_PID)?;

        unsafe {
            // Safety: `alloc.data` was allocated for `pids.len()` `u32` elements with `u32` alignment.
            std::ptr::copy_nonoverlapping(pids.as_ptr(), alloc.data.cast::<u32>(), pids.len());
        }

        Ok(Self::Alloc(alloc))
    }

    /// Build a new instance that will filter by executable file names.
    ///
    /// Joins names with `;` and stores them as a NUL-terminated UTF-16LE buffer.
    /// Returns an `Err` if the list is empty, any entry is empty or contains `;` or `\0`,
    /// or the encoded buffer exceeds `MAX_EVENT_FILTER_DATA_SIZE` (1024 bytes).
    pub fn try_new_by_executable_names(names: &[String]) -> Result<Self, Box<dyn Error>> {
        if names.is_empty() {
            return Err("Executable name filter must not be empty".into());
        }

        // Encode incrementally into a bounded buffer, reserving 1 code unit for the trailing NUL.
        let max_code_units = MAX_EVENT_FILTER_DATA_SIZE as usize / std::mem::size_of::<u16>();
        let mut utf16 = Vec::new();
        for (idx, name) in names.iter().enumerate() {
            if name.is_empty() {
                return Err("Executable name entry must not be empty".into());
            }
            if idx > 0 {
                if utf16.len() + 1 >= max_code_units {
                    return Err("Exceeded filter size limits".into());
                }
                utf16.push(b';' as u16);
            }
            for unit in name.encode_utf16() {
                if unit == b';' as u16 || unit == 0 {
                    return Err("Executable name entry contains invalid character".into());
                }
                if utf16.len() + 1 >= max_code_units {
                    return Err("Exceeded filter size limits".into());
                }
                utf16.push(unit);
            }
        }
        utf16.push(0);

        let data_size = utf16.len() * std::mem::size_of::<u16>();
        let alloc =
            AllocFilterDescriptor::try_new::<u16>(data_size, EVENT_FILTER_TYPE_EXECUTABLE_NAME)?;
        unsafe {
            // Safety: `alloc.data` was allocated for `utf16.len()` `u16` elements with `u16` alignment.
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), alloc.data.cast::<u16>(), utf16.len());
        }

        Ok(Self::Alloc(alloc))
    }

    /// Returns the EVENT_FILTER_DESCRIPTOR from this [`EventFilterDescriptor`]
    ///
    /// # Safety
    ///
    /// This will often be fed to an unsafe Windows function (e.g. [EnableTraceEx2](https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2)).
    /// Note that this contains pointers to the current `EventFilterDescriptor`, that must remain valid until the called function is done.
    pub fn as_event_filter_descriptor(&self) -> EVENT_FILTER_DESCRIPTOR {
        match self {
            Self::Alloc(alloc) => EVENT_FILTER_DESCRIPTOR {
                Ptr: alloc.data as u64,
                Size: alloc.layout.size() as u32,
                Type: alloc.ty,
            },
            Self::Payload(filter) => filter.as_event_filter_descriptor(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_by_pids_encodes_u32_values() {
        let pids = vec![4u32, 1234, 0x0001_2345];
        let desc = EventFilter::ByPids(pids.clone())
            .to_event_filter_descriptor()
            .expect("valid PID filter");
        let raw = desc.as_event_filter_descriptor();
        assert_eq!(raw.Type, EVENT_FILTER_TYPE_PID);
        assert_eq!(raw.Size, (pids.len() * std::mem::size_of::<u32>()) as u32);
        let decoded = unsafe { std::slice::from_raw_parts(raw.Ptr as *const u32, pids.len()) };
        assert_eq!(decoded, pids.as_slice());
    }

    #[test]
    fn test_by_executable_names_valid_encoding() {
        let filter = EventFilter::ByExecutableNames(vec!["foo.exe".into(), "bar.exe".into()]);
        let desc = filter
            .to_event_filter_descriptor()
            .expect("valid executable name filter");
        let raw = desc.as_event_filter_descriptor();
        assert_eq!(raw.Type, EVENT_FILTER_TYPE_EXECUTABLE_NAME);

        let expected: Vec<u16> = "foo.exe;bar.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        assert_eq!(raw.Size, (expected.len() * 2) as u32);
        let decoded = unsafe { std::slice::from_raw_parts(raw.Ptr as *const u16, expected.len()) };
        assert_eq!(decoded, expected.as_slice());

        assert!(EventFilter::ByExecutableNames(vec!["a;b.exe".into()])
            .to_event_filter_descriptor()
            .is_err());
        assert!(EventFilter::ByExecutableNames(vec!["a".repeat(600)])
            .to_event_filter_descriptor()
            .is_err());
    }
}
