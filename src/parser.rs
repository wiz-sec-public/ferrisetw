//! ETW Types Parser
//!
//! This module act as a helper to parse the Buffer from an ETW Event

use crate::native::etw_types::event_record::EventRecord;
use crate::native::sddl;
use crate::native::tdh;
use crate::native::tdh_types::{
    Property, PropertyCount, PropertyInfo, PropertyLength, TdhInType, TdhOutType,
};
use crate::native::time::{FileTime, SystemTime};
use crate::property::PropertySlice;
use crate::schema::Schema;
use std::collections::HashMap;
use std::convert::TryInto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Mutex;
use windows::core::GUID;

/// Parser module errors
#[derive(Debug)]
pub enum ParserError {
    /// No property has this name
    NotFound,
    /// An invalid type
    InvalidType,
    /// Error parsing
    ParseError,
    /// Length mismatch when parsing a type
    LengthMismatch,
    PropertyError(String),
    /// An error while transforming an Utf-8 buffer into String
    Utf8Error(std::str::Utf8Error),
    /// An error trying to get an slice as an array
    SliceError(std::array::TryFromSliceError),
    /// Represents an internal [SddlNativeError](crate::native::SddlNativeError)
    SddlNativeError(crate::native::SddlNativeError),
    /// Represents an internal [TdhNativeError](crate::native::TdhNativeError)
    TdhNativeError(crate::native::TdhNativeError),
}

impl From<crate::native::TdhNativeError> for ParserError {
    fn from(err: crate::native::TdhNativeError) -> Self {
        ParserError::TdhNativeError(err)
    }
}

impl From<crate::native::SddlNativeError> for ParserError {
    fn from(err: crate::native::SddlNativeError) -> Self {
        ParserError::SddlNativeError(err)
    }
}

impl From<std::str::Utf8Error> for ParserError {
    fn from(err: std::str::Utf8Error) -> Self {
        ParserError::Utf8Error(err)
    }
}

impl From<std::array::TryFromSliceError> for ParserError {
    fn from(err: std::array::TryFromSliceError) -> Self {
        ParserError::SliceError(err)
    }
}

impl std::fmt::Display for ParserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::InvalidType => write!(f, "invalid type"),
            Self::ParseError => write!(f, "parse error"),
            Self::LengthMismatch => write!(f, "length mismatch"),
            Self::PropertyError(s) => write!(f, "property error {}", s),
            Self::Utf8Error(e) => write!(f, "utf-8 error {}", e),
            Self::SliceError(e) => write!(f, "slice error {}", e),
            Self::SddlNativeError(e) => write!(f, "sddl native error {}", e),
            Self::TdhNativeError(e) => write!(f, "tdh native error {}", e),
        }
    }
}

type ParserResult<T> = Result<T, ParserError>;

#[derive(Default)]
/// Cache of the properties we've extracted already
///
/// This is useful because computing their offset can be costly
struct CachedSlices<'schema, 'record> {
    slices: HashMap<String, PropertySlice<'schema, 'record>>,
    /// Index of the next unparsed property in `Parser::properties`
    next_property_idx: usize,
    /// The user buffer index we've cached up to
    last_cached_offset: usize,
}

/// Represents a Parser
///
/// This structure provides a way to parse an ETW event (= extract its properties).
/// Because properties may have variable length (e.g. strings), a `Parser` is only suited to a single [`EventRecord`]
///
/// # Example
/// ```
/// # use ferrisetw::EventRecord;
/// # use ferrisetw::schema_locator::SchemaLocator;
/// # use ferrisetw::parser::Parser;
/// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
///     let schema = schema_locator.event_schema(record).unwrap();
///     let parser = Parser::create(record, &schema);
///
///     // There are several ways to define the type requested for `try_parse`
///     // It is possible to use type inference...
///     let property1: Option<String> = parser.try_parse("PropertyName").ok();
///
///     // ...or to use the turbofish operator
///     match parser.try_parse::<u32>("OtherPropertyName") {
///         Ok(_) => println!("OtherPropertyName is a valid u32"),
///         Err(_) => println!("OtherPropertyName is invalid"),
///     }
/// };
/// ```
#[allow(dead_code)]
pub struct Parser<'schema, 'record> {
    properties: &'schema [Property],
    record: &'record EventRecord,
    cache: Mutex<CachedSlices<'schema, 'record>>,
}

impl<'schema, 'record> Parser<'schema, 'record> {
    /// Use the `create` function to create an instance of a Parser
    ///
    /// # Arguments
    /// * `schema` - The [Schema] from the ETW Event we want to parse
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// # use ferrisetw::parser::Parser;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let parser = Parser::create(record, &schema);
    /// };
    /// ```
    pub fn create(event_record: &'record EventRecord, schema: &'schema Schema) -> Self {
        Parser {
            record: event_record,
            properties: schema.properties(),
            cache: Mutex::new(CachedSlices::default()),
        }
    }

    #[allow(clippy::len_zero)]
    fn find_property_size(
        &self,
        property: &Property,
        remaining_user_buffer: &[u8],
    ) -> ParserResult<usize> {
        match property.info {
            PropertyInfo::Value {
                in_type, length, ..
            } => {
                // There are several cases
                //  * regular case, where property.len() directly makes sense
                //  * but EVENT_PROPERTY_INFO.length is an union, and (in its lengthPropertyIndex form) can refeer to another field
                //    e.g.: the WinInet provider manifest has fields such as `<data name="Verb" inType="win:AnsiString" length="_VerbLength"/>`
                //    In this case, we defer to TDH to know the right length.

                // For pointer input type we can immediately infer the size based on the header flags.
                if in_type == TdhInType::InTypePointer {
                    return Ok(self.record.pointer_size());
                }

                // Per TDH SDK rules, counted strings are always sized by their 2-byte
                // byte-length prefix and ignore EVENT_PROPERTY_INFO.length.
                if matches!(
                    in_type,
                    TdhInType::InTypeCountedString | TdhInType::InTypeCountedAnsiString
                ) {
                    let payload = counted_string_payload(remaining_user_buffer)?;
                    return Ok(2 + payload.len());
                }

                let prop_len = match length {
                    PropertyLength::Length(l) => l,
                    PropertyLength::Index(_) => {
                        // TODO optimize to cache the lookup, the problem is here this is called under an
                        // exclusive mutex, so attempting to extract and cache a related property will
                        // deadlock.
                        return Ok(tdh::property_size(self.record, &property.name)? as usize);
                    }
                };

                if prop_len > 0 {
                    // Per tdh.h, non-zero EVENT_PROPERTY_INFO.length on TDH_INTYPE_UNICODESTRING
                    // counts WCHARs rather than bytes.
                    let byte_len = if in_type == TdhInType::InTypeUnicodeString {
                        (prop_len as usize) * std::mem::size_of::<u16>()
                    } else {
                        prop_len as usize
                    };
                    return Ok(byte_len);
                }

                // Length is not set. We'll have to ask TDH for the right length.
                // However, before doing so, there are some cases where we could determine ourselves.
                // The following _very_ common property types can be short-circuited to prevent the expensive call.
                // (that's taken from krabsetw)

                match in_type {
                    TdhInType::InTypeAnsiString => {
                        let mut l = 0;
                        for char in remaining_user_buffer {
                            if char == &0 {
                                l += 1; // include the final null byte
                                break;
                            }
                            l += 1;
                        }
                        return Ok(l);
                    }
                    TdhInType::InTypeUnicodeString => {
                        let mut l = 0;
                        for bytes in remaining_user_buffer.chunks_exact(2) {
                            if bytes[0] == 0 && bytes[1] == 0 {
                                l += 2;
                                break;
                            }
                            l += 2;
                        }
                        return Ok(l);
                    }
                    TdhInType::InTypeGuid => {
                        return Ok(std::mem::size_of::<GUID>());
                    }
                    _ => (),
                }

                Ok(tdh::property_size(self.record, &property.name)? as usize)
            }
            PropertyInfo::Array {
                in_type,
                length,
                count,
                ..
            } => {
                // For pointer input type we can immediately infer the size based on the header flags.
                let prop_len = if in_type == TdhInType::InTypePointer {
                    self.record.pointer_size()
                } else {
                    match length {
                        PropertyLength::Length(l) => {
                            if in_type == TdhInType::InTypeUnicodeString {
                                (l as usize) * std::mem::size_of::<u16>()
                            } else {
                                l as usize
                            }
                        }
                        PropertyLength::Index(_) => {
                            // TODO optimize to cache the lookup, the problem is here this is called under an
                            // exclusive mutex, so attempting to extract and cache a related property will
                            // deadlock.
                            return Ok(tdh::property_size(self.record, &property.name)? as usize);
                        }
                    }
                };

                let prop_count = match count {
                    PropertyCount::Count(c) => c as usize,
                    PropertyCount::Index(_) => {
                        // TODO optimize to cache the lookup, the problem is here this is called under an
                        // exclusive mutex, so attempting to extract and cache a related property will
                        // deadlock.
                        return Ok(tdh::property_size(self.record, &property.name)? as usize);
                    }
                };

                if prop_len > 0 {
                    return Ok(prop_len * prop_count);
                }

                Ok(tdh::property_size(self.record, &property.name)? as usize)
            }
            PropertyInfo::Unsupported => {
                Ok(tdh::property_size(self.record, &property.name)? as usize)
            }
        }
    }

    fn find_property(&self, name: &str) -> ParserResult<PropertySlice<'schema, 'record>> {
        let mut cache = self.cache.lock().unwrap();

        // We may have extracted this property already
        if let Some(p) = cache.slices.get(name) {
            return Ok(*p);
        }

        let properties_not_parsed_yet = match self.properties.get(cache.next_property_idx..) {
            Some(s) => s,
            // If we've parsed every property already, that means no property matches this name
            None => return Err(ParserError::NotFound),
        };

        for property in properties_not_parsed_yet {
            let remaining_user_buffer =
                match self.record.user_buffer().get(cache.last_cached_offset..) {
                    None => {
                        return Err(ParserError::PropertyError(
                            "Invalid buffer bounds".to_owned(),
                        ))
                    }
                    Some(s) => s,
                };

            let prop_size = self.find_property_size(property, remaining_user_buffer)?;
            let property_buffer = match remaining_user_buffer.get(..prop_size) {
                None => {
                    return Err(ParserError::PropertyError(
                        "Property length out of buffer bounds".to_owned(),
                    ))
                }
                Some(s) => s,
            };

            let prop_slice = PropertySlice {
                property,
                buffer: property_buffer,
            };
            cache
                .slices
                .entry(String::clone(&property.name))
                .or_insert(prop_slice);
            cache.next_property_idx += 1;
            cache.last_cached_offset += prop_size;

            if property.name == name {
                return Ok(prop_slice);
            }
        }

        Err(ParserError::NotFound)
    }

    /// Return a property from the event, or an error in case the parsing failed.
    ///
    /// You must explicitly define `T`, the type you want to parse the property into.<br/>
    /// In case this type is not compatible with the ETW type, [`ParserError::InvalidType`] is returned.
    pub fn try_parse<T>(&self, name: &str) -> ParserResult<T>
    where
        Parser<'schema, 'record>: private::TryParse<T>,
    {
        use crate::parser::private::TryParse;
        self.try_parse_impl(name)
    }

    /// Check if a property exists in the event.
    pub fn exists(&self, name: &str) -> bool {
        self.find_property(name).is_ok()
    }
}

mod private {
    use super::*;

    /// Trait to try and parse a type
    ///
    /// This trait has to be implemented in order to be able to parse a type we want to retrieve from
    /// within an Event.
    ///
    /// An implementation for most of the Primitive Types is created by using a Macro, any other needed type
    /// requires this trait to be implemented
    pub trait TryParse<T> {
        /// Implement the `try_parse` function to provide a way to Parse `T` from an ETW event or
        /// return an Error in case the type `T` can't be parsed
        ///
        /// # Arguments
        /// * `name` - Name of the property to be found in the Schema
        fn try_parse_impl(&self, name: &str) -> Result<T, ParserError>;
    }
}

macro_rules! impl_try_parse_primitive {
    ($T:ident) => {
        impl private::TryParse<$T> for Parser<'_, '_> {
            fn try_parse_impl(&self, name: &str) -> ParserResult<$T> {
                let prop_slice = self.find_property(name)?;

                match prop_slice.property.info {
                    PropertyInfo::Value { .. } => {
                        // TODO: Check In and Out type and do a better type checking
                        if std::mem::size_of::<$T>() != prop_slice.buffer.len() {
                            return Err(ParserError::LengthMismatch);
                        }
                        Ok($T::from_ne_bytes(prop_slice.buffer.try_into()?))
                    }
                    _ => Err(ParserError::InvalidType),
                }
            }
        }
    };
}

macro_rules! impl_try_parse_primitive_array {
    ($T:ident) => {
        impl<'schema, 'record> private::TryParse<&'record [$T]> for Parser<'schema, 'record> {
            fn try_parse_impl(&self, name: &str) -> ParserResult<&'record [$T]> {
                let prop_slice = self.find_property(name)?;

                match prop_slice.property.info {
                    PropertyInfo::Array { .. } => {
                        // TODO: Check In and Out type and do a better type checking

                        // This property type has not been tested yet as I don't have a
                        // provider that uses it. It's possible that the buffer is not
                        // aligned correctly, which would cause this to fail.
                        let size = std::mem::size_of::<$T>();
                        let align = std::mem::align_of::<$T>();

                        if prop_slice.buffer.len() % size != 0 {
                            return Err(ParserError::LengthMismatch);
                        }

                        let count = prop_slice.buffer.len() / size;

                        if prop_slice.buffer.as_ptr() as usize % align != 0 {
                            return Err(ParserError::PropertyError(
                                "buffer alignment mismatch".into(),
                            ));
                        }

                        if size.checked_mul(count).is_none() || (size * count) > isize::MAX as usize
                        {
                            return Err(ParserError::PropertyError("size overflow".into()));
                        }

                        let slice = unsafe {
                            std::slice::from_raw_parts(
                                prop_slice.buffer.as_ptr() as *const $T,
                                count,
                            )
                        };

                        Ok(slice)
                    }
                    _ => Err(ParserError::InvalidType),
                }
            }
        }
    };
}

impl_try_parse_primitive!(u8);
impl_try_parse_primitive!(i8);
impl_try_parse_primitive!(u16);
impl_try_parse_primitive!(i16);
impl_try_parse_primitive!(u32);
impl_try_parse_primitive!(i32);
impl_try_parse_primitive!(u64);
impl_try_parse_primitive!(i64);
impl_try_parse_primitive!(f32);
impl_try_parse_primitive!(f64);

impl_try_parse_primitive_array!(u16);
impl_try_parse_primitive_array!(i16);
impl_try_parse_primitive_array!(u32);
impl_try_parse_primitive_array!(i32);
impl_try_parse_primitive_array!(u64);
impl_try_parse_primitive_array!(i64);

fn counted_string_payload(buffer: &[u8]) -> ParserResult<&[u8]> {
    let Some(len_bytes) = buffer.get(..2) else {
        return Err(ParserError::PropertyError(
            "counted string does not have length".into(),
        ));
    };
    let byte_len = u16::from_le_bytes(len_bytes.try_into()?) as usize;
    let Some(payload) = buffer.get(2..2 + byte_len) else {
        return Err(ParserError::PropertyError(
            "invalid counted string length".into(),
        ));
    };
    Ok(payload)
}

fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk));
    let decoded: String = std::char::decode_utf16(units)
        .map(|res| res.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    // Strip trailing NUL terminator(s), including NUL padding in fixed-length WCHAR buffers.
    decoded.trim_end_matches('\0').to_owned()
}

fn format_guid_lowercase(guid: GUID) -> String {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = guid.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1, guid.data2, guid.data3, d0, d1, d2, d3, d4, d5, d6, d7
    )
}

/// The `String` impl of the `TryParse` trait should be used to retrieve the following [TdhInTypes]:
///
/// * InTypeUnicodeString
/// * InTypeAnsiString
/// * InTypeCountedString
/// * InTypeCountedAnsiString
/// * InTypeSid
/// * InTypeGuid
///
/// On success a `String` with the with the data from the `name` property will be returned
///
/// # Arguments
/// * `name` - Name of the property to be found in the Schema
///
/// # Example
/// ```
/// # use ferrisetw::EventRecord;
/// # use ferrisetw::schema_locator::SchemaLocator;
/// # use ferrisetw::parser::Parser;
/// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
///     let schema = schema_locator.event_schema(record).unwrap();
///     let parser = Parser::create(record, &schema);
///     let image_name: String = parser.try_parse("ImageName").unwrap();
/// };
/// ```
///
/// [TdhInTypes]: TdhInType
impl private::TryParse<String> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<String> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => match in_type {
                TdhInType::InTypeUnicodeString => {
                    if prop_slice.buffer.len() % 2 != 0 {
                        return Err(ParserError::PropertyError(
                            "odd length in bytes for a wide string".into(),
                        ));
                    }

                    Ok(decode_utf16le_lossy(prop_slice.buffer))
                }
                TdhInType::InTypeAnsiString => {
                    let decoded = String::from_utf8_lossy(prop_slice.buffer);
                    Ok(decoded.trim_end_matches('\0').to_owned())
                }
                TdhInType::InTypeSid => {
                    if !sddl::is_valid_sid_bytes(prop_slice.buffer) {
                        return Err(ParserError::LengthMismatch);
                    }
                    let string =
                        sddl::convert_sid_to_string(prop_slice.buffer.as_ptr() as *const _)?;
                    Ok(string)
                }
                TdhInType::InTypeCountedString => {
                    let payload = counted_string_payload(prop_slice.buffer)?;
                    if payload.len() % 2 != 0 {
                        return Err(ParserError::PropertyError(
                            "odd length in bytes for a counted wide string".into(),
                        ));
                    }
                    Ok(decode_utf16le_lossy(payload))
                }
                TdhInType::InTypeCountedAnsiString => {
                    let payload = counted_string_payload(prop_slice.buffer)?;
                    Ok(String::from_utf8_lossy(payload).into_owned())
                }
                TdhInType::InTypeGuid => {
                    let guid = parse_guid(prop_slice.buffer)?;
                    Ok(format_guid_lowercase(guid))
                }
                _ => Err(ParserError::InvalidType),
            },
            _ => Err(ParserError::InvalidType),
        }
    }
}

fn parse_guid(buffer: &[u8]) -> ParserResult<GUID> {
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] =
        buffer.try_into().map_err(|_| ParserError::LengthMismatch)?;
    Ok(GUID {
        data1: u32::from_le_bytes([b0, b1, b2, b3]),
        data2: u16::from_le_bytes([b4, b5]),
        data3: u16::from_le_bytes([b6, b7]),
        data4: [b8, b9, b10, b11, b12, b13, b14, b15],
    })
}

impl private::TryParse<GUID> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> Result<GUID, ParserError> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeGuid {
                    return Err(ParserError::InvalidType);
                }

                parse_guid(prop_slice.buffer)
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<IpAddr> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<IpAddr> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { out_type, .. } => {
                if out_type != TdhOutType::OutTypeIpv4 && out_type != TdhOutType::OutTypeIpv6 {
                    return Err(ParserError::InvalidType);
                }

                // Hardcoded values for now
                let res = match prop_slice.buffer.len() {
                    16 => {
                        let tmp: [u8; 16] = prop_slice.buffer.try_into()?;
                        IpAddr::V6(Ipv6Addr::from(tmp))
                    }
                    4 => {
                        let tmp: [u8; 4] = prop_slice.buffer.try_into()?;
                        IpAddr::V4(Ipv4Addr::from(tmp))
                    }
                    _ => return Err(ParserError::LengthMismatch),
                };

                Ok(res)
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

// WinSock address family constants from ws2def.h.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCKADDR_IN_LEN: usize = 16;
const SOCKADDR_IN6_LEN: usize = 28;

fn parse_socket_addr(buffer: &[u8]) -> ParserResult<SocketAddr> {
    let family_bytes: [u8; 2] = buffer
        .get(..2)
        .ok_or(ParserError::LengthMismatch)?
        .try_into()?;
    let family = u16::from_le_bytes(family_bytes);

    match family {
        AF_INET => {
            let [_, _, p0, p1, a0, a1, a2, a3, ..]: [u8; SOCKADDR_IN_LEN] = buffer
                .get(..SOCKADDR_IN_LEN)
                .ok_or(ParserError::LengthMismatch)?
                .try_into()?;
            let port = u16::from_be_bytes([p0, p1]);
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from([a0, a1, a2, a3]),
                port,
            )))
        }
        AF_INET6 => {
            let [_, _, p0, p1, f0, f1, f2, f3, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, s0, s1, s2, s3]: [u8; SOCKADDR_IN6_LEN] = buffer
                .get(..SOCKADDR_IN6_LEN)
                .ok_or(ParserError::LengthMismatch)?
                .try_into()?;
            let port = u16::from_be_bytes([p0, p1]);
            let flowinfo = u32::from_be_bytes([f0, f1, f2, f3]);
            let addr = Ipv6Addr::from([
                a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,
            ]);
            let scope_id = u32::from_le_bytes([s0, s1, s2, s3]);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                addr, port, flowinfo, scope_id,
            )))
        }
        _ => Err(ParserError::ParseError),
    }
}

impl private::TryParse<SocketAddr> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<SocketAddr> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value {
                in_type: TdhInType::InTypeBinary,
                out_type: TdhOutType::OutTypeSocketAddress,
                ..
            } => parse_socket_addr(prop_slice.buffer),
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<bool> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<bool> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeBoolean {
                    return Err(ParserError::InvalidType);
                }

                match prop_slice.buffer.len() {
                    1 => Ok(prop_slice.buffer[0] != 0),
                    4 => Ok(u32::from_ne_bytes(prop_slice.buffer.try_into()?) != 0),
                    8 => Ok(u64::from_ne_bytes(prop_slice.buffer.try_into()?) != 0),
                    _ => Err(ParserError::LengthMismatch),
                }
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<FileTime> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<FileTime> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeFileTime {
                    return Err(ParserError::InvalidType);
                }

                Ok(FileTime::from_slice(prop_slice.buffer.try_into()?))
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<SystemTime> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<SystemTime> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeSystemTime {
                    return Err(ParserError::InvalidType);
                }

                Ok(SystemTime::from_slice(prop_slice.buffer.try_into()?))
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Pointer(usize);

impl std::ops::Deref for Pointer {
    type Target = usize;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Pointer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::fmt::LowerHex for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::LowerHex::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl std::fmt::UpperHex for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::UpperHex::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl std::fmt::Display for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::Display::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl private::TryParse<Pointer> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<Pointer> {
        let prop_slice = self.find_property(name)?;

        let mut res = Pointer::default();
        if prop_slice.buffer.len() == std::mem::size_of::<u32>() {
            res.0 = private::TryParse::<u32>::try_parse_impl(self, name)? as usize;
        } else {
            res.0 = private::TryParse::<u64>::try_parse_impl(self, name)? as usize;
        }

        Ok(res)
    }
}

impl private::TryParse<Vec<u8>> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> Result<Vec<u8>, ParserError> {
        let prop_slice = self.find_property(name)?;
        Ok(prop_slice.buffer.to_vec())
    }
}

// TODO: Study if we can use primitive types for HexInt64, HexInt32 and Pointer

#[cfg(test)]
mod test {
    use super::*;
    use crate::native::tdh_types::PropertyFlags;
    use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    fn make_record(user_data: &[u8]) -> EventRecord {
        EventRecord(EVENT_RECORD {
            UserData: user_data.as_ptr() as *mut std::ffi::c_void,
            UserDataLength: user_data.len() as u16,
            ..Default::default()
        })
    }

    fn make_parser<'a>(record: &'a EventRecord, properties: &'a [Property]) -> Parser<'a, 'a> {
        Parser {
            properties,
            record,
            cache: Mutex::new(CachedSlices::default()),
        }
    }

    #[test]
    fn test_scalar_before_unsupported_struct_still_parses() {
        let mut data = Vec::new();
        data.extend_from_slice(&42u32.to_ne_bytes());
        data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        data.extend_from_slice(&99u32.to_ne_bytes());

        let props = vec![
            Property {
                name: "Before".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeUInt32,
                    length: PropertyLength::Length(4),
                },
            },
            Property {
                name: "StructField".to_owned(),
                flags: PropertyFlags::PROPERTY_STRUCT,
                info: PropertyInfo::Unsupported,
            },
            Property {
                name: "After".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeUInt32,
                    length: PropertyLength::Length(4),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        assert_eq!(parser.try_parse::<u32>("Before").unwrap(), 42);
        // On a synthetic unmanifested EVENT_RECORD, TdhGetPropertySize fails for the
        // unsupported struct property instead of silently advancing past it.
        assert!(matches!(
            parser.try_parse::<Vec<u8>>("StructField"),
            Err(ParserError::TdhNativeError(_))
        ));
        assert!(matches!(
            parser.try_parse::<u32>("After"),
            Err(ParserError::TdhNativeError(_))
        ));
    }

    #[test]
    fn test_guid_endianness_round_trip() {
        // Wire bytes for 12345678-9abc-def0-1234-56789abcdef0 (Data1..3 little-endian).
        let raw: [u8; 16] = [
            0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
            0xde, 0xf0,
        ];
        let expected = GUID::from("12345678-9abc-def0-1234-56789abcdef0");
        let props = vec![Property {
            name: "ActivityGuid".to_owned(),
            flags: PropertyFlags::default(),
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeGuid,
                out_type: TdhOutType::OutTypeGuid,
                length: PropertyLength::Length(16),
            },
        }];

        let record = make_record(&raw);
        let parser = make_parser(&record, &props);

        let parsed_guid: GUID = parser.try_parse("ActivityGuid").unwrap();
        assert_eq!(parsed_guid, expected);
        assert_eq!(parsed_guid.data3, 0xdef0);

        let parsed_str: String = parser.try_parse("ActivityGuid").unwrap();
        assert_eq!(parsed_str, "12345678-9abc-def0-1234-56789abcdef0");

        let short_props = vec![Property {
            name: "BadGuid".to_owned(),
            flags: PropertyFlags::default(),
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeGuid,
                out_type: TdhOutType::OutTypeGuid,
                length: PropertyLength::Length(8),
            },
        }];
        let short_record = make_record(&raw[..8]);
        let short_parser = make_parser(&short_record, &short_props);
        assert!(matches!(
            short_parser.try_parse::<GUID>("BadGuid"),
            Err(ParserError::LengthMismatch)
        ));
        assert!(matches!(
            short_parser.try_parse::<String>("BadGuid"),
            Err(ParserError::LengthMismatch)
        ));
    }

    fn encode_counted_utf16(text: &str, with_trailing_nul: bool) -> Vec<u8> {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        if with_trailing_nul {
            wide.push(0);
        }
        let byte_len = (wide.len() * 2) as u16;
        let mut buf = Vec::with_capacity(2 + byte_len as usize);
        buf.extend_from_slice(&byte_len.to_le_bytes());
        for unit in wide {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf
    }

    #[test]
    fn test_counted_utf16_string_and_trailing_nul() {
        let mut data = Vec::new();
        data.extend_from_slice(&encode_counted_utf16("Hello", false));
        data.extend_from_slice(&encode_counted_utf16("World", true));
        data.extend_from_slice(&encode_counted_utf16("", false));
        data.extend_from_slice(&7u32.to_ne_bytes());

        let props = vec![
            Property {
                name: "First".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeCountedString,
                    out_type: TdhOutType::OutTypeString,
                    // Non-zero metadata length must be ignored in favor of the 2-byte prefix.
                    length: PropertyLength::Length(99),
                },
            },
            Property {
                name: "Second".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeCountedString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(0),
                },
            },
            Property {
                name: "Empty".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeCountedString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(0),
                },
            },
            Property {
                name: "Tail".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeUInt32,
                    length: PropertyLength::Length(4),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        assert_eq!(parser.try_parse::<String>("First").unwrap(), "Hello");
        assert_eq!(parser.try_parse::<String>("Second").unwrap(), "World");
        assert_eq!(parser.try_parse::<String>("Empty").unwrap(), "");
        assert_eq!(parser.try_parse::<u32>("Tail").unwrap(), 7);
    }

    #[test]
    fn test_counted_utf16_string_rejects_malformed_buffers() {
        let prop_var = vec![Property {
            name: "Text".to_owned(),
            flags: PropertyFlags::default(),
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeCountedString,
                out_type: TdhOutType::OutTypeString,
                length: PropertyLength::Length(0),
            },
        }];

        // Odd byte length (3 bytes)
        let odd_buf = [3u8, 0, b'a', 0, b'b'];
        let odd_record = make_record(&odd_buf);
        let odd_parser = make_parser(&odd_record, &prop_var);
        assert!(matches!(
            odd_parser.try_parse::<String>("Text"),
            Err(ParserError::PropertyError(_))
        ));

        // Length prefix exceeds buffer bounds
        let oob_buf = [20u8, 0, b'a', 0];
        let oob_record = make_record(&oob_buf);
        let oob_parser = make_parser(&oob_record, &prop_var);
        assert!(matches!(
            oob_parser.try_parse::<String>("Text"),
            Err(ParserError::PropertyError(_))
        ));

        // Buffer shorter than 2-byte length prefix
        let short_buf = [0u8; 1];
        let short_record = make_record(&short_buf);
        let short_parser = make_parser(&short_record, &prop_var);
        assert!(matches!(
            short_parser.try_parse::<String>("Text"),
            Err(ParserError::PropertyError(_))
        ));
    }

    #[test]
    fn test_fixed_length_unicode_string_uses_wchar_count_and_strips_padding() {
        let mut data = Vec::new();
        // 4 WCHARs ("ABCD") with no NUL terminator = 8 bytes
        for unit in "ABCD".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        // 4 WCHARs ("Hi\0\0") NUL-padded = 8 bytes
        for unit in [b'H' as u16, b'i' as u16, 0u16, 0u16] {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        // Trailing u32 verifies byte offsets stayed aligned after both fixed-length wide strings
        data.extend_from_slice(&0x1234_5678u32.to_ne_bytes());

        let props = vec![
            Property {
                name: "FullHash".to_owned(),
                flags: PropertyFlags::PROPERTY_PARAM_FIXED_LENGTH,
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUnicodeString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(4),
                },
            },
            Property {
                name: "Padded".to_owned(),
                flags: PropertyFlags::PROPERTY_PARAM_FIXED_LENGTH,
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUnicodeString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(4),
                },
            },
            Property {
                name: "Tail".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeUInt32,
                    length: PropertyLength::Length(4),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        assert_eq!(parser.try_parse::<String>("FullHash").unwrap(), "ABCD");
        assert_eq!(parser.try_parse::<String>("Padded").unwrap(), "Hi");
        assert_eq!(parser.try_parse::<u32>("Tail").unwrap(), 0x1234_5678);
    }

    #[test]
    fn test_ansi_strings_decode_non_utf8_lossily() {
        let mut data = Vec::new();
        // NUL-terminated ANSI with Latin-1 byte 0xE9
        data.extend_from_slice(&[b'c', b'a', b'f', 0xE9, 0x00]);
        // Counted ANSI (2-byte LE length = 4) with non-UTF-8 byte 0xFF
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&[b'a', 0xFF, b'b', b'c']);

        let props = vec![
            Property {
                name: "Ansi".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeAnsiString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(0),
                },
            },
            Property {
                name: "CountedAnsi".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeCountedAnsiString,
                    out_type: TdhOutType::OutTypeString,
                    length: PropertyLength::Length(0),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        assert_eq!(parser.try_parse::<String>("Ansi").unwrap(), "caf\u{FFFD}");
        assert_eq!(
            parser.try_parse::<String>("CountedAnsi").unwrap(),
            "a\u{FFFD}bc"
        );
    }

    #[test]
    fn test_socket_addr_ipv4_ipv6_and_error_cases() {
        // SOCKADDR_IN: AF_INET (2), port 445 (0x01BD BE), 10.20.30.40, 8 zero bytes
        let mut v4_buf = [0u8; 16];
        v4_buf[..2].copy_from_slice(&AF_INET.to_le_bytes());
        v4_buf[2..4].copy_from_slice(&445u16.to_be_bytes());
        v4_buf[4..8].copy_from_slice(&[10, 20, 30, 40]);

        // SOCKADDR_IN6: AF_INET6 (23), port 3389 BE, flowinfo 0, fe80::1, scope_id 7 LE
        let mut v6_buf = [0u8; 28];
        v6_buf[..2].copy_from_slice(&AF_INET6.to_le_bytes());
        v6_buf[2..4].copy_from_slice(&3389u16.to_be_bytes());
        v6_buf[8..24].copy_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
        v6_buf[24..28].copy_from_slice(&7u32.to_le_bytes());

        let mut data = Vec::new();
        data.extend_from_slice(&v4_buf);
        data.extend_from_slice(&v6_buf);

        let props = vec![
            Property {
                name: "AddrV4".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeBinary,
                    out_type: TdhOutType::OutTypeSocketAddress,
                    length: PropertyLength::Length(16),
                },
            },
            Property {
                name: "AddrV6".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeBinary,
                    out_type: TdhOutType::OutTypeSocketAddress,
                    length: PropertyLength::Length(28),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        let parsed_v4: SocketAddr = parser.try_parse("AddrV4").unwrap();
        assert_eq!(parsed_v4.to_string(), "10.20.30.40:445");
        let parsed_v6: SocketAddr = parser.try_parse("AddrV6").unwrap();
        assert_eq!(parsed_v6.to_string(), "[fe80::1%7]:3389");

        // Truncated SOCKADDR_IN and unsupported AF_UNSPEC fail cleanly
        assert!(matches!(
            parse_socket_addr(&v4_buf[..8]),
            Err(ParserError::LengthMismatch)
        ));
        assert!(matches!(
            parse_socket_addr(&[0u8; 16]),
            Err(ParserError::ParseError)
        ));
    }

    #[test]
    fn test_duplicate_preceding_property_names_do_not_skew_offsets() {
        // Two duplicate "Reserved" u32 fields followed by distinct TargetA (u32) and TargetB (u64)
        let mut data = Vec::new();
        data.extend_from_slice(&11u32.to_le_bytes());
        data.extend_from_slice(&22u32.to_le_bytes());
        data.extend_from_slice(&33u32.to_le_bytes());
        data.extend_from_slice(&44u64.to_le_bytes());

        let u32_prop = |name: &str| Property {
            name: name.to_owned(),
            flags: PropertyFlags::default(),
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeUInt32,
                out_type: TdhOutType::OutTypeUInt32,
                length: PropertyLength::Length(4),
            },
        };
        let props = vec![
            u32_prop("Reserved"),
            u32_prop("Reserved"),
            u32_prop("TargetA"),
            Property {
                name: "TargetB".to_owned(),
                flags: PropertyFlags::default(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt64,
                    out_type: TdhOutType::OutTypeUInt64,
                    length: PropertyLength::Length(8),
                },
            },
        ];

        let record = make_record(&data);
        let parser = make_parser(&record, &props);

        // First call caches both "Reserved" entries and stops at TargetA; second call must
        // resume at index 3 (TargetB), not index 2 (TargetA) from slices.len() undercounting.
        assert_eq!(parser.try_parse::<u32>("TargetA").unwrap(), 33);
        assert_eq!(parser.try_parse::<u64>("TargetB").unwrap(), 44);
        assert_eq!(parser.try_parse::<u32>("Reserved").unwrap(), 11);
    }
}
