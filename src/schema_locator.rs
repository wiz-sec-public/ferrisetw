//! A way to cache and retrieve Schemas

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use windows::core::GUID;
use windows::Win32::Foundation::ERROR_NOT_FOUND;

use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh;
use crate::native::tdh::TraceEventInfo;
use crate::schema::Schema;

/// Default maximum number of schema entries cached by [`SchemaLocator`].
const DEFAULT_MAX_CACHED_SCHEMAS: usize = 1024;

/// Schema module errors
#[derive(Debug)]
pub enum SchemaError {
    /// Represents an internal [TdhNativeError]
    ///
    /// [TdhNativeError]: tdh::TdhNativeError
    TdhNativeError(tdh::TdhNativeError),
    /// A previous TDH lookup returned `ERROR_NOT_FOUND` and was served from cache.
    ///
    /// Cached misses do not expire on a timer and are only cleared via FIFO eviction.
    CachedMissing,
}

impl From<tdh::TdhNativeError> for SchemaError {
    fn from(err: tdh::TdhNativeError) -> Self {
        SchemaError::TdhNativeError(err)
    }
}

pub(crate) type SchemaResult<T> = Result<T, SchemaError>;

/// A way to group events that share the same [`Schema`]
///
/// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor):
/// > For manifest-based ETW, the combination Provider.DecodeGuid + Event.Id + Event.Version should uniquely identify an event,
/// > i.e. all events with the same DecodeGuid, Id, and Version should have the same set of fields with no changes in field names, field types, or field ordering.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct SchemaKey {
    provider: GUID,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): A 16-bit number used to identify manifest-based events
    id: u16,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): An 8-bit number used to specify the version of a manifest-based event.
    // The version indicates a revision to the definition of an event with a particular Id.
    // All events with a given Id should have similar semantics, but a change in version
    // can be used to indicate a minor modification of the event details, e.g. a change to
    // the type of a field or the addition of a new field.
    version: u8,

    // TODO: not sure why these ones are required in a SchemaKey. If they are, document why.
    //       note that krabsetw also uses these fields (without an explanation)
    //       however, krabsetw's `schema::operator==` do not use them to compare schemas for equality.
    //       see https://github.com/microsoft/krabsetw/issues/195
    opcode: u8,
    level: u8,
    //
    // From MS documentation `evntprov.h`
    // For manifest-free events (i.e. TraceLogging), Event.Id and Event.Version are not useful
    // and should be ignored. Use Event name, level, keyword, and opcode for event filtering and
    // identification.
    //
    event_name: String,
}

impl SchemaKey {
    pub fn new(event: &EventRecord) -> Self {
        SchemaKey {
            provider: event.provider_id(),
            id: event.event_id(),
            opcode: event.opcode(),
            version: event.version(),
            level: event.level(),
            event_name: event.event_name(),
        }
    }
}

enum CacheEntry {
    Found(Arc<Schema>),
    Missing,
}

fn is_schema_not_found(err: &tdh::TdhNativeError) -> bool {
    matches!(
        err,
        tdh::TdhNativeError::IoError(io) if io.raw_os_error() == Some(ERROR_NOT_FOUND.0 as i32)
    )
}

/// Fixed-capacity FIFO cache preventing unbounded schema cache growth on dynamic event names.
struct BoundedSchemaCache<V> {
    entries: HashMap<SchemaKey, V>,
    insertion_order: VecDeque<SchemaKey>,
    max_entries: usize,
}

impl<V> BoundedSchemaCache<V> {
    fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&self, key: &SchemaKey) -> Option<&V> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: SchemaKey, value: V) {
        if self.max_entries == 0 {
            return;
        }

        // Update existing entries in place without duplicating FIFO queue slots.
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }

        // Evict the oldest entry when full before recording the new key.
        if self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.entries.remove(&oldest);
            }
        }

        self.insertion_order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Represents a bounded cache of Schemas already located
///
/// This cache is implemented as a bounded [HashMap] where the key is a combination of the following elements
/// of an [Event Record](https://docs.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_record)
/// * EventHeader.ProviderId
/// * EventHeader.EventDescriptor.Id
/// * EventHeader.EventDescriptor.Opcode
/// * EventHeader.EventDescriptor.Version
/// * EventHeader.EventDescriptor.Level
///
/// Credits: [KrabsETW::schema_locator](https://github.com/microsoft/krabsetw/blob/master/krabs/krabs/schema_locator.hpp).
/// See also the code of `SchemaKey` for more info
pub struct SchemaLocator {
    schemas: Mutex<BoundedSchemaCache<CacheEntry>>,
}

impl Default for SchemaLocator {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_CACHED_SCHEMAS)
    }
}

impl std::fmt::Debug for SchemaLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaLocator")
            .field("len", &self.schemas.try_lock().map(|guard| guard.len()))
            .finish()
    }
}

impl SchemaLocator {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn with_capacity(max_entries: usize) -> Self {
        SchemaLocator {
            schemas: Mutex::new(BoundedSchemaCache::with_capacity(max_entries)),
        }
    }

    /// Retrieve the Schema of an ETW Event
    ///
    /// # Arguments
    /// * `event` - The [EventRecord] that's passed to the callback
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    /// };
    /// ```
    pub fn event_schema(&self, event: &EventRecord) -> SchemaResult<Arc<Schema>> {
        let key = SchemaKey::new(event);

        let mut schemas = self.schemas.lock().unwrap();
        match schemas.get(&key) {
            Some(CacheEntry::Found(s)) => Ok(Arc::clone(s)),
            Some(CacheEntry::Missing) => Err(SchemaError::CachedMissing),
            None => match TraceEventInfo::build_from_event(event) {
                Ok(tei) => {
                    let new_schema = Arc::from(Schema::new(tei));
                    schemas.insert(key, CacheEntry::Found(Arc::clone(&new_schema)));
                    Ok(new_schema)
                }
                Err(err) => {
                    // Cache only ERROR_NOT_FOUND ("no schema registered") so transient TDH
                    // errors (e.g. ERROR_WMI_SERVER_UNAVAILABLE, OOM, missing resource DLL)
                    // are retried on subsequent events.
                    if is_schema_not_found(&err) {
                        schemas.insert(key, CacheEntry::Missing);
                    }
                    Err(SchemaError::TdhNativeError(err))
                }
            },
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    fn make_event_record(event_id: u16) -> EventRecord {
        let mut raw = EVENT_RECORD::default();
        raw.EventHeader.ProviderId = GUID::from("00000000-0000-0000-0000-000000000002");
        raw.EventHeader.EventDescriptor.Id = event_id;
        raw.EventHeader.EventDescriptor.Version = 1;
        EventRecord(raw)
    }

    #[test]
    fn test_bounded_cache_evicts_oldest_entry() {
        let mut cache = BoundedSchemaCache::with_capacity(2);
        let k1 = SchemaKey::new(&make_event_record(1));
        let k2 = SchemaKey::new(&make_event_record(2));
        let k3 = SchemaKey::new(&make_event_record(3));

        cache.insert(k1.clone(), 1u8);
        cache.insert(k2.clone(), 2u8);
        assert_eq!(cache.len(), 2);

        // Inserting a third key evicts k1 (the oldest).
        cache.insert(k3.clone(), 3u8);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_none());
        assert_eq!(cache.get(&k2), Some(&2));
        assert_eq!(cache.get(&k3), Some(&3));
    }

    #[test]
    fn test_schema_locator_caches_only_not_found() {
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_WMI_SERVER_UNAVAILABLE};

        assert!(is_schema_not_found(&tdh::TdhNativeError::IoError(
            std::io::Error::from_raw_os_error(ERROR_NOT_FOUND.0 as i32)
        )));
        assert!(!is_schema_not_found(&tdh::TdhNativeError::AllocationError));
        assert!(!is_schema_not_found(&tdh::TdhNativeError::IoError(
            std::io::Error::from_raw_os_error(ERROR_WMI_SERVER_UNAVAILABLE.0 as i32)
        )));
        assert!(!is_schema_not_found(&tdh::TdhNativeError::IoError(
            std::io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND.0 as i32)
        )));

        let locator = SchemaLocator::with_capacity(2);
        let e1 = make_event_record(101);
        let e2 = make_event_record(102);
        let e3 = make_event_record(103);

        // First lookup calls TDH and fails with ERROR_NOT_FOUND; second hits the negative cache.
        assert!(matches!(
            locator.event_schema(&e1),
            Err(SchemaError::TdhNativeError(_))
        ));
        assert!(matches!(
            locator.event_schema(&e1),
            Err(SchemaError::CachedMissing)
        ));

        // Evicting e1 via two newer missing keys sends e1 back to TDH.
        assert!(matches!(
            locator.event_schema(&e2),
            Err(SchemaError::TdhNativeError(_))
        ));
        assert!(matches!(
            locator.event_schema(&e3),
            Err(SchemaError::TdhNativeError(_))
        ));
        assert!(matches!(
            locator.event_schema(&e1),
            Err(SchemaError::TdhNativeError(_))
        ));
    }
}
