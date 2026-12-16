//! Safe wrappers for Windows TDH manifest payload filters (`EVENT_FILTER_TYPE_PAYLOAD`).

use std::collections::HashSet;
use std::ffi::c_void;
use std::fmt;

use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{BOOLEAN, ERROR_INVALID_DATA, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::{self, EVENT_DESCRIPTOR};

use crate::traits::EncodeUtf16;

/// Upper bound on native single-clause TDH handles built before calling `TdhAggregatePayloadFilters`.
///
/// Each serialized entry inside the aggregated blob requires header + predicate metadata, so
/// more than 256 handles cannot fit inside `MAX_EVENT_FILTER_PAYLOAD_SIZE` (4096 bytes).
const MAX_PAYLOAD_FILTERS_BEFORE_AGGREGATE: usize = 256;

/// Maximum UTF-16 code units allowed in a single predicate field name or value string.
const MAX_PREDICATE_UTF16_UNITS: usize =
    Etw::MAX_EVENT_FILTER_PAYLOAD_SIZE as usize / std::mem::size_of::<u16>();

/// Comparison operator for a TDH event payload filter predicate (`PAYLOAD_OPERATOR`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadOp {
    Eq = Etw::PAYLOADFIELD_EQ.0 as u16,
    Ne = Etw::PAYLOADFIELD_NE.0 as u16,
    Le = Etw::PAYLOADFIELD_LE.0 as u16,
    Gt = Etw::PAYLOADFIELD_GT.0 as u16,
    Lt = Etw::PAYLOADFIELD_LT.0 as u16,
    Ge = Etw::PAYLOADFIELD_GE.0 as u16,
    Between = Etw::PAYLOADFIELD_BETWEEN.0 as u16,
    NotBetween = Etw::PAYLOADFIELD_NOTBETWEEN.0 as u16,
    Modulo = Etw::PAYLOADFIELD_MODULO.0 as u16,
    Contains = Etw::PAYLOADFIELD_CONTAINS.0 as u16,
    DoesntContain = Etw::PAYLOADFIELD_DOESNTCONTAIN.0 as u16,
    Is = Etw::PAYLOADFIELD_IS.0 as u16,
    IsNot = Etw::PAYLOADFIELD_ISNOT.0 as u16,
}

/// A single field comparison inside a [`PayloadClause`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadPredicate {
    /// Manifest field name to match against.
    pub field_name: String,
    /// Comparison operator (`PAYLOADFIELD_*`).
    pub op: PayloadOp,
    /// String representation of the target value (or comma-separated pair for `Between`/`NotBetween`).
    pub value: String,
}

/// One TDH payload filter clause for an event ID.
///
/// Predicates within a clause are combined using OR when `match_any` is `true`
/// (`EventMatchANY = TRUE`) and AND when `match_any` is `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadClause {
    /// When `true`, any predicate match passes the clause; when `false`, all predicates must match.
    pub match_any: bool,
    /// Between 1 and `MAX_PAYLOAD_PREDICATES` (8) predicates.
    pub predicates: Vec<PayloadPredicate>,
}

/// Errors returned while validating or compiling manifest payload filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadFilterError {
    /// The same event ID appeared in more than one [`EventPayloadClauses`] entry.
    DuplicateEventId { event_id: u16 },
    /// An event ID was supplied with an empty list of clauses.
    EmptyClauses { event_id: u16 },
    /// A payload clause contained zero predicates.
    EmptyPredicates { event_id: u16 },
    /// A payload clause exceeded `MAX_PAYLOAD_PREDICATES` (8).
    TooManyPredicates {
        event_id: u16,
        count: usize,
        max: usize,
    },
    /// Too many per-version clause filters would be constructed before aggregation.
    TooManyFilters { count: usize, max: usize },
    /// A predicate field name or value failed validation.
    InvalidPredicate { event_id: u16, reason: &'static str },
    /// `TdhAggregatePayloadFilters` failed with the given Win32/TDH status code.
    AggregateFailed(u32),
    /// The aggregated payload filter exceeded `MAX_EVENT_FILTER_PAYLOAD_SIZE` (4096 bytes).
    PayloadTooLarge { size: u32, max: u32 },
}

impl fmt::Display for PayloadFilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadFilterError::DuplicateEventId { event_id } => {
                write!(
                    f,
                    "event {event_id} appears more than once in payload clauses"
                )
            }
            PayloadFilterError::EmptyClauses { event_id } => {
                write!(f, "event {event_id} has no payload clauses")
            }
            PayloadFilterError::EmptyPredicates { event_id } => {
                write!(
                    f,
                    "event {event_id} has a payload clause with no predicates"
                )
            }
            PayloadFilterError::TooManyPredicates {
                event_id,
                count,
                max,
            } => write!(
                f,
                "event {event_id} payload clause has {count} predicates (max {max})"
            ),
            PayloadFilterError::TooManyFilters { count, max } => {
                write!(
                    f,
                    "payload filter compilation requires {count} filters (max {max})"
                )
            }
            PayloadFilterError::InvalidPredicate { event_id, reason } => {
                write!(
                    f,
                    "event {event_id} has invalid payload predicate: {reason}"
                )
            }
            PayloadFilterError::AggregateFailed(code) => {
                let err = std::io::Error::from_raw_os_error(*code as i32);
                write!(f, "TdhAggregatePayloadFilters failed ({code}): {err}")
            }
            PayloadFilterError::PayloadTooLarge { size, max } => {
                write!(
                    f,
                    "aggregated payload filter size {size} exceeds limit {max}"
                )
            }
        }
    }
}

impl std::error::Error for PayloadFilterError {}

/// Owned RAII wrapper around an aggregated TDH `EVENT_FILTER_DESCRIPTOR`.
///
/// Frees the underlying TDH-allocated payload filter blob via
/// `TdhCleanupPayloadEventFilterDescriptor` when dropped.
pub struct AggregatedPayloadFilter {
    descriptor: Etw::EVENT_FILTER_DESCRIPTOR,
}

impl fmt::Debug for AggregatedPayloadFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AggregatedPayloadFilter")
            .field("size", &self.descriptor.Size)
            .field("type", &self.descriptor.Type)
            .finish()
    }
}

impl AggregatedPayloadFilter {
    /// Size of the aggregated payload filter blob in bytes.
    pub fn size(&self) -> u32 {
        self.descriptor.Size
    }

    /// Returns a copy of the underlying `EVENT_FILTER_DESCRIPTOR`.
    ///
    /// Its `Ptr` remains valid while `self` is alive.
    pub(crate) fn as_event_filter_descriptor(&self) -> Etw::EVENT_FILTER_DESCRIPTOR {
        self.descriptor
    }
}

impl Drop for AggregatedPayloadFilter {
    fn drop(&mut self) {
        if self.descriptor.Ptr != 0 {
            unsafe {
                // Safety: `self.descriptor` was populated by `TdhAggregatePayloadFilters` and has
                // not been cleaned up yet.
                let _ = Etw::TdhCleanupPayloadEventFilterDescriptor(&mut self.descriptor);
            }
        }
    }
}

/// Manifest event ID paired with its compiled payload filter clauses (OR'd across clauses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPayloadClauses {
    pub event_id: u16,
    pub clauses: Vec<PayloadClause>,
}

/// Manifest `(event_id, version)` pair accepted by TDH payload filter compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventVersion {
    pub event_id: u16,
    pub version: u8,
}

/// Manifest event version skipped because one or more payload clauses failed to compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedEventVersion {
    pub event_id: u16,
    pub version: u8,
    pub win32_status: u32,
}

/// Outcome of compiling manifest payload filters across registered event versions.
#[derive(Debug)]
pub struct CompiledPayloadFilters {
    /// Aggregated payload filter descriptor, or `None` if no descriptor versions were accepted.
    pub filter: Option<AggregatedPayloadFilter>,
    /// Event versions for which every clause compiled successfully.
    pub accepted_event_versions: HashSet<EventVersion>,
    /// Event versions skipped due to a TDH clause build failure.
    pub skipped_versions: Vec<SkippedEventVersion>,
}

/// RAII guard for a single TDH payload filter handle created by `TdhCreatePayloadFilter`.
struct SinglePayloadFilter {
    ptr: *mut c_void,
}

impl Drop for SinglePayloadFilter {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                // Safety: `self.ptr` was allocated by `TdhCreatePayloadFilter`.
                let _ = Etw::TdhDeletePayloadFilter(&mut self.ptr);
            }
        }
    }
}

/// Owned NUL-terminated UTF-16 buffers backing one `PAYLOAD_FILTER_PREDICATE`.
struct OwnedPredicateBuffers {
    field_name: Vec<u16>,
    value: Vec<u16>,
}

fn validate_predicate(event_id: u16, pred: &PayloadPredicate) -> Result<(), PayloadFilterError> {
    if pred.field_name.is_empty() {
        return Err(PayloadFilterError::InvalidPredicate {
            event_id,
            reason: "field_name must not be empty",
        });
    }
    if pred.field_name.contains('\0') {
        return Err(PayloadFilterError::InvalidPredicate {
            event_id,
            reason: "field_name must not contain NUL",
        });
    }
    if pred.value.contains('\0') {
        return Err(PayloadFilterError::InvalidPredicate {
            event_id,
            reason: "value must not contain NUL",
        });
    }
    if pred.field_name.encode_utf16().count() >= MAX_PREDICATE_UTF16_UNITS
        || pred.value.encode_utf16().count() >= MAX_PREDICATE_UTF16_UNITS
    {
        return Err(PayloadFilterError::InvalidPredicate {
            event_id,
            reason: "predicate string exceeds payload filter size limit",
        });
    }
    Ok(())
}

fn validate_clause(event_id: u16, clause: &PayloadClause) -> Result<(), PayloadFilterError> {
    let max_predicates = Etw::MAX_PAYLOAD_PREDICATES as usize;
    if clause.predicates.is_empty() {
        return Err(PayloadFilterError::EmptyPredicates { event_id });
    }
    if clause.predicates.len() > max_predicates {
        return Err(PayloadFilterError::TooManyPredicates {
            event_id,
            count: clause.predicates.len(),
            max: max_predicates,
        });
    }
    for pred in &clause.predicates {
        validate_predicate(event_id, pred)?;
    }
    Ok(())
}

fn validate_event_clauses(event_clauses: &[EventPayloadClauses]) -> Result<(), PayloadFilterError> {
    if event_clauses.len() > MAX_PAYLOAD_FILTERS_BEFORE_AGGREGATE {
        return Err(PayloadFilterError::TooManyFilters {
            count: event_clauses.len(),
            max: MAX_PAYLOAD_FILTERS_BEFORE_AGGREGATE,
        });
    }

    let mut seen_event_ids = HashSet::with_capacity(event_clauses.len());
    for entry in event_clauses {
        let event_id = entry.event_id;
        if !seen_event_ids.insert(event_id) {
            return Err(PayloadFilterError::DuplicateEventId { event_id });
        }
        if entry.clauses.is_empty() {
            return Err(PayloadFilterError::EmptyClauses { event_id });
        }
        for clause in &entry.clauses {
            validate_clause(event_id, clause)?;
        }
    }
    Ok(())
}

fn create_single_payload_filter(
    provider_guid: GUID,
    descriptor: &EVENT_DESCRIPTOR,
    clause: &PayloadClause,
) -> Result<SinglePayloadFilter, u32> {
    // Keep wide buffers alive and unmoved for the duration of `TdhCreatePayloadFilter`.
    let mut owned_wide: Vec<OwnedPredicateBuffers> = clause
        .predicates
        .iter()
        .map(|pred| OwnedPredicateBuffers {
            field_name: pred.field_name.as_str().into_utf16(),
            value: pred.value.as_str().into_utf16(),
        })
        .collect();

    let raw_predicates: Vec<Etw::PAYLOAD_FILTER_PREDICATE> = owned_wide
        .iter_mut()
        .zip(clause.predicates.iter())
        .map(|(wide, pred)| Etw::PAYLOAD_FILTER_PREDICATE {
            FieldName: PWSTR(wide.field_name.as_mut_ptr()),
            CompareOp: pred.op as u16,
            Value: PWSTR(wide.value.as_mut_ptr()),
        })
        .collect();

    let mut raw_filter: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        Etw::TdhCreatePayloadFilter(
            &provider_guid,
            descriptor,
            BOOLEAN(u8::from(clause.match_any)),
            &raw_predicates,
            &mut raw_filter,
        )
    };
    if status != ERROR_SUCCESS.0 {
        return Err(status);
    }
    if raw_filter.is_null() {
        return Err(ERROR_INVALID_DATA.0);
    }

    Ok(SinglePayloadFilter { ptr: raw_filter })
}

/// Compile and aggregate TDH payload filter clauses across registered manifest event descriptors.
///
/// For each [`EventPayloadClauses`] entry, every distinct `(event_id, version)` declared in
/// `descriptors` whose `Id == entry.event_id` is compiled once (duplicate `(Id, Version)` rows
/// emitted by hybrid Crimson + legacy `ReportEvent` providers are skipped so
/// `TdhAggregatePayloadFilters` does not waste space in the 4096-byte payload blob, and
/// `accepted_event_versions` and `skipped_versions` are guaranteed disjoint).
///
/// If all clauses succeed for a descriptor version, its filter handles are kept and its
/// [`EventVersion`] is added to `accepted_event_versions`. If any clause fails on a version (for
/// example, an older manifest version lacking a referenced field), that version's partial handles
/// are discarded and a [`SkippedEventVersion`] is recorded in `skipped_versions`. Because Windows
/// ETW delivers events whose `(event_id, version)` has no compiled payload filter unfiltered,
/// callers must check `accepted_event_versions` in user mode before processing events.
///
/// Accepted handles are combined via `TdhAggregatePayloadFilters` with `EventMatchALLFlags` set
/// to `FALSE` (OR across clauses for the same event version).
pub fn compile_manifest_payload_filters(
    provider_guid: GUID,
    descriptors: &[EVENT_DESCRIPTOR],
    event_clauses: &[EventPayloadClauses],
) -> Result<CompiledPayloadFilters, PayloadFilterError> {
    validate_event_clauses(event_clauses)?;

    struct PlannedVersion<'a> {
        entry: &'a EventPayloadClauses,
        descriptor: &'a EVENT_DESCRIPTOR,
        event_version: EventVersion,
    }

    // Deduplicate matching (event_id, version) rows and cap total TdhCreatePayloadFilter
    // attempts before allocating any native handles (including versions that may fail).
    let mut seen_event_versions: HashSet<EventVersion> = HashSet::new();
    let mut planned: Vec<PlannedVersion<'_>> = Vec::new();
    let mut total_attempts: usize = 0;
    for entry in event_clauses {
        for descriptor in descriptors.iter().filter(|d| d.Id == entry.event_id) {
            let event_version = EventVersion {
                event_id: entry.event_id,
                version: descriptor.Version,
            };
            // Deduplicate `(Id, Version)` rows (e.g. hybrid Crimson + legacy ReportEvent providers)
            // because TDH payload filters are keyed strictly by `(GUID, Id, Version)`.
            if !seen_event_versions.insert(event_version) {
                continue;
            }
            total_attempts = total_attempts.saturating_add(entry.clauses.len());
            if total_attempts > MAX_PAYLOAD_FILTERS_BEFORE_AGGREGATE {
                return Err(PayloadFilterError::TooManyFilters {
                    count: total_attempts,
                    max: MAX_PAYLOAD_FILTERS_BEFORE_AGGREGATE,
                });
            }
            planned.push(PlannedVersion {
                entry,
                descriptor,
                event_version,
            });
        }
    }

    // Compile all clauses for each distinct manifest version; discard partial handles on error.
    let mut all_handles: Vec<SinglePayloadFilter> = Vec::with_capacity(total_attempts);
    let mut accepted_event_versions: HashSet<EventVersion> = HashSet::new();
    let mut skipped_versions: Vec<SkippedEventVersion> = Vec::new();
    for item in planned {
        match item
            .entry
            .clauses
            .iter()
            .map(|clause| create_single_payload_filter(provider_guid, item.descriptor, clause))
            .collect::<Result<Vec<_>, u32>>()
        {
            Ok(version_handles) => {
                all_handles.extend(version_handles);
                accepted_event_versions.insert(item.event_version);
            }
            Err(win32_status) => {
                skipped_versions.push(SkippedEventVersion {
                    event_id: item.event_version.event_id,
                    version: item.event_version.version,
                    win32_status,
                });
            }
        }
    }

    if all_handles.is_empty() {
        return Ok(CompiledPayloadFilters {
            filter: None,
            accepted_event_versions,
            skipped_versions,
        });
    }

    // Aggregate all accepted single filters with explicit FALSE flags (OR across clauses).
    let raw_ptrs: Vec<*const c_void> = all_handles.iter().map(|h| h.ptr as *const c_void).collect();
    let event_match_all_flags = vec![BOOLEAN(0); raw_ptrs.len()];
    let mut descriptor = Etw::EVENT_FILTER_DESCRIPTOR::default();

    let status = unsafe {
        Etw::TdhAggregatePayloadFilters(
            raw_ptrs.len() as u32,
            raw_ptrs.as_ptr(),
            Some(event_match_all_flags.as_ptr()),
            &mut descriptor,
        )
    };
    // Release individual TDH filter handles immediately whether aggregation succeeded or failed.
    drop(all_handles);

    if status != ERROR_SUCCESS.0 {
        return Err(PayloadFilterError::AggregateFailed(status));
    }

    // Wrap before size validation so Drop cleans up the TDH allocation on any error return.
    let aggregated = AggregatedPayloadFilter { descriptor };
    let payload_filter_size = aggregated.size();
    if payload_filter_size > Etw::MAX_EVENT_FILTER_PAYLOAD_SIZE {
        return Err(PayloadFilterError::PayloadTooLarge {
            size: payload_filter_size,
            max: Etw::MAX_EVENT_FILTER_PAYLOAD_SIZE,
        });
    }
    if aggregated.descriptor.Ptr == 0 || payload_filter_size == 0 {
        return Err(PayloadFilterError::AggregateFailed(ERROR_INVALID_DATA.0));
    }

    Ok(CompiledPayloadFilters {
        filter: Some(aggregated),
        accepted_event_versions,
        skipped_versions,
    })
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::native::tdh::enumerate_manifest_provider_events;

    fn sample_clause(field: &str, value: &str) -> PayloadClause {
        PayloadClause {
            match_any: false,
            predicates: vec![PayloadPredicate {
                field_name: field.to_owned(),
                op: PayloadOp::Contains,
                value: value.to_owned(),
            }],
        }
    }

    #[test]
    fn test_clause_and_predicate_validation() {
        let guid = GUID::zeroed();

        // Duplicate event IDs must be rejected instead of silently dropping the second entry.
        let dup_err = compile_manifest_payload_filters(
            guid,
            &[],
            &[
                EventPayloadClauses {
                    event_id: 11,
                    clauses: vec![sample_clause("User", "a")],
                },
                EventPayloadClauses {
                    event_id: 11,
                    clauses: vec![sample_clause("User", "b")],
                },
            ],
        )
        .unwrap_err();
        assert_eq!(
            dup_err,
            PayloadFilterError::DuplicateEventId { event_id: 11 }
        );

        // Empty clauses, >8 predicates, embedded NUL, and oversized values fail before FFI.
        assert_eq!(
            compile_manifest_payload_filters(
                guid,
                &[],
                &[EventPayloadClauses {
                    event_id: 1,
                    clauses: Vec::new(),
                }],
            )
            .unwrap_err(),
            PayloadFilterError::EmptyClauses { event_id: 1 }
        );

        let nine_predicates = (0..9)
            .map(|i| PayloadPredicate {
                field_name: format!("Field{i}"),
                op: PayloadOp::Eq,
                value: "1".to_owned(),
            })
            .collect();
        assert!(matches!(
            compile_manifest_payload_filters(
                guid,
                &[],
                &[EventPayloadClauses {
                    event_id: 2,
                    clauses: vec![PayloadClause {
                        match_any: true,
                        predicates: nine_predicates,
                    }],
                }],
            ),
            Err(PayloadFilterError::TooManyPredicates {
                event_id: 2,
                count: 9,
                ..
            })
        ));

        assert!(matches!(
            compile_manifest_payload_filters(
                guid,
                &[],
                &[EventPayloadClauses {
                    event_id: 3,
                    clauses: vec![sample_clause("Name", "bad\0val")],
                }],
            ),
            Err(PayloadFilterError::InvalidPredicate { event_id: 3, .. })
        ));

        assert!(matches!(
            compile_manifest_payload_filters(
                guid,
                &[],
                &[EventPayloadClauses {
                    event_id: 4,
                    clauses: vec![sample_clause("Name", &"x".repeat(3000))],
                }],
            ),
            Err(PayloadFilterError::InvalidPredicate { event_id: 4, .. })
        ));
    }

    #[test]
    fn test_enumerate_and_compile_wmi_activity_manifest() {
        // Microsoft-Windows-WMI-Activity is an inbox manifest provider present on Windows.
        let wmi_guid = GUID::from("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa");
        let descriptors = enumerate_manifest_provider_events(wmi_guid)
            .expect("inbox Microsoft-Windows-WMI-Activity manifest should enumerate");
        assert!(!descriptors.is_empty());

        // Missing field skips all versions of event 11 without returning an aggregated filter.
        assert!(
            descriptors.iter().any(|d| d.Id == 11),
            "expected WMI-Activity event 11 in manifest"
        );
        let skipped = compile_manifest_payload_filters(
            wmi_guid,
            &descriptors,
            &[EventPayloadClauses {
                event_id: 11,
                clauses: vec![sample_clause("NonExistentFieldForTest", "abc")],
            }],
        )
        .expect("missing field should record skipped_versions, not error");
        assert!(skipped.filter.is_none());
        assert!(skipped.accepted_event_versions.is_empty());
        assert!(!skipped.skipped_versions.is_empty());

        // Known WMI-Activity event compiles cleanly and deduplicates duplicate (Id, Version) rows.
        let (event_id, field_name) = if descriptors.iter().any(|d| d.Id == 5857) {
            (5857u16, "ProviderName")
        } else {
            (11u16, "NamespaceName")
        };

        let mut duplicated_descriptors = descriptors.clone();
        let first_match = *descriptors
            .iter()
            .find(|d| d.Id == event_id)
            .expect("candidate event descriptor");
        duplicated_descriptors.push(first_match);

        let clauses = [EventPayloadClauses {
            event_id,
            clauses: vec![
                sample_clause(field_name, "CIM"),
                PayloadClause {
                    match_any: true,
                    predicates: vec![PayloadPredicate {
                        field_name: field_name.to_owned(),
                        op: PayloadOp::Contains,
                        value: "WMI".to_owned(),
                    }],
                },
            ],
        }];

        let compiled = compile_manifest_payload_filters(wmi_guid, &descriptors, &clauses)
            .expect("valid WMI-Activity payload filter compilation");
        let compiled_dup =
            compile_manifest_payload_filters(wmi_guid, &duplicated_descriptors, &clauses)
                .expect("duplicate descriptor compilation should deduplicate");

        let agg = compiled
            .filter
            .expect("expected aggregated payload filter for WMI-Activity");
        let agg_dup = compiled_dup
            .filter
            .expect("expected aggregated payload filter for duplicated descriptors");
        assert_eq!(agg_dup.size(), agg.size());
        assert_eq!(
            compiled_dup.accepted_event_versions,
            compiled.accepted_event_versions
        );
        assert!(!compiled.accepted_event_versions.is_empty());
        assert!(agg.size() > 0 && agg.size() <= Etw::MAX_EVENT_FILTER_PAYLOAD_SIZE);

        // Verify EventFilter::Payload shares ownership via Arc without double-freeing.
        let shared = std::sync::Arc::new(agg);
        let ef = crate::provider::EventFilter::Payload(std::sync::Arc::clone(&shared));
        let efd = ef
            .to_event_filter_descriptor()
            .expect("payload filter descriptor");
        let raw = efd.as_event_filter_descriptor();
        assert_eq!(raw.Type, Etw::EVENT_FILTER_TYPE_PAYLOAD);
        assert_eq!(raw.Size, shared.size());
        assert_ne!(raw.Ptr, 0);
        drop(efd);
        drop(ef);
        drop(shared);
    }
}
