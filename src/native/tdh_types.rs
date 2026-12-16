//! Basic TDH types
//!
//! The `tdh_type` module provides an abstraction over the basic TDH types, this module act as a
//! helper for the parser to determine which IN and OUT type are expected from a property within an
//! event
//!
//! This is a bit extra but is basically a redefinition of the In an Out TDH types following the
//! rust naming convention, it can also come in handy when implementing the `TryParse` trait for a type
//! to determine how to handle a [Property] based on this values
//!
//! [Property]: crate::native::tdh_types::Property
use num_traits::FromPrimitive;

use windows::Win32::System::Diagnostics::Etw;

/// Notes if the property count is a concrete length or an index into another property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyCount {
    Count(u16),
    Index(u16),
}

impl Default for PropertyCount {
    fn default() -> Self {
        PropertyCount::Count(0)
    }
}

/// Notes if the property length is a concrete length or an index to another property
/// which contains the length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyLength {
    Length(u16),
    Index(u16),
}

impl Default for PropertyLength {
    fn default() -> Self {
        PropertyLength::Length(0)
    }
}

#[derive(Debug, Clone)]
pub enum PropertyInfo {
    Value {
        /// TDH In type of the property
        in_type: TdhInType,
        /// TDH Out type of the property
        out_type: TdhOutType,
        /// The length of the property
        length: PropertyLength,
    },
    Array {
        /// TDH In type of the property
        in_type: TdhInType,
        /// TDH Out type of the property
        out_type: TdhOutType,
        /// The length of the property
        length: PropertyLength,
        /// Number of elements.
        count: PropertyCount,
    },
    /// Property type not supported by the parser (for example structures or custom schemas).
    Unsupported,
}

impl Default for PropertyInfo {
    fn default() -> Self {
        PropertyInfo::Value {
            in_type: Default::default(),
            out_type: Default::default(),
            length: Default::default(),
        }
    }
}

/// Attributes of a property
#[derive(Debug, Clone, Default)]
pub struct Property {
    /// Name of the Property
    pub name: String,
    /// Represent the [PropertyFlags]
    pub flags: PropertyFlags,
    /// Information about the property.
    pub info: PropertyInfo,
}

impl Property {
    pub(crate) fn new(name: String, property: &Etw::EVENT_PROPERTY_INFO) -> Self {
        let flags = PropertyFlags::from(property.Flags);

        if flags
            .intersects(PropertyFlags::PROPERTY_STRUCT | PropertyFlags::PROPERTY_HAS_CUSTOM_SCHEMA)
        {
            return Property {
                name,
                flags,
                info: PropertyInfo::Unsupported,
            };
        }

        // The property is a non-struct type. It makes sense to access these fields of the unions
        let ot = unsafe { property.Anonymous1.nonStructType.OutType };
        let it = unsafe { property.Anonymous1.nonStructType.InType };

        let length = if flags.contains(PropertyFlags::PROPERTY_PARAM_LENGTH) {
            // The property length is stored in another property, this is the index of that property
            PropertyLength::Index(unsafe { property.Anonymous3.lengthPropertyIndex })
        } else {
            // The property has no param for its length, it makes sense to access this field of the union
            PropertyLength::Length(unsafe { property.Anonymous3.length })
        };

        let count = if flags.contains(PropertyFlags::PROPERTY_PARAM_COUNT) {
            // countPropertyIndex is a 0-based index into the event's properties, so 0 and 1 are valid.
            Some(PropertyCount::Index(unsafe {
                property.Anonymous2.countPropertyIndex
            }))
        } else {
            let fixed_count = unsafe { property.Anonymous2.count };
            if fixed_count > 1 || flags.contains(PropertyFlags::PROPERTY_PARAM_FIXED_COUNT) {
                Some(PropertyCount::Count(fixed_count))
            } else {
                None
            }
        };

        let out_type = FromPrimitive::from_u16(ot).unwrap_or(TdhOutType::OutTypeNull);
        // Normalize Windows 10 1809+ manifest counted-string types (22/23) onto the
        // equivalent counted-string variants so parser and callers handle both wire forms.
        let in_type = match Etw::_TDH_IN_TYPE(it as i32) {
            Etw::TDH_INTYPE_MANIFEST_COUNTEDSTRING => TdhInType::InTypeCountedString,
            Etw::TDH_INTYPE_MANIFEST_COUNTEDANSISTRING => TdhInType::InTypeCountedAnsiString,
            _ => FromPrimitive::from_u16(it).unwrap_or(TdhInType::InTypeNull),
        };

        match count {
            Some(c) => Property {
                name,
                flags,
                info: PropertyInfo::Array {
                    in_type,
                    out_type,
                    length,
                    count: c,
                },
            },
            None => Property {
                name,
                flags,
                info: PropertyInfo::Value {
                    in_type,
                    out_type,
                    length,
                },
            },
        }
    }
}

/// Represent a TDH_IN_TYPE
#[repr(u16)]
#[derive(Debug, Clone, Copy, FromPrimitive, ToPrimitive, PartialEq, Eq, Default)]
pub enum TdhInType {
    // Deprecated values are not defined
    #[default]
    InTypeNull,
    InTypeUnicodeString,
    InTypeAnsiString,
    InTypeInt8,    // Field size is 1 byte
    InTypeUInt8,   // Field size is 1 byte
    InTypeInt16,   // Field size is 2 bytes
    InTypeUInt16,  // Field size is 2 bytes
    InTypeInt32,   // Field size is 4 bytes
    InTypeUInt32,  // Field size is 4 bytes
    InTypeInt64,   // Field size is 8 bytes
    InTypeUInt64,  // Field size is 8 bytes
    InTypeFloat,   // Field size is 4 bytes
    InTypeDouble,  // Field size is 8 bytes
    InTypeBoolean, // Field size is 4 bytes
    InTypeBinary,  // Depends on the OutType
    InTypeGuid,
    InTypePointer,
    InTypeFileTime,   // Field size is 8 bytes
    InTypeSystemTime, // Field size is 16 bytes
    InTypeSid,        // Field size determined by the first few bytes of the field
    InTypeHexInt32,
    InTypeHexInt64,
    InTypeCountedString = 300,
    InTypeCountedAnsiString,
}

/// Represent a TDH_OUT_TYPE
#[repr(u16)]
#[derive(Debug, Clone, Copy, FromPrimitive, ToPrimitive, PartialEq, Eq, Default)]
pub enum TdhOutType {
    #[default]
    OutTypeNull,
    OutTypeString,
    OutTypeDateTime,
    OutTypeInt8,    // Field size is 1 byte
    OutTypeUInt8,   // Field size is 1 byte
    OutTypeInt16,   // Field size is 2 bytes
    OutTypeUInt16,  // Field size is 2 bytes
    OutTypeInt32,   // Field size is 4 bytes
    OutTypeUInt32,  // Field size is 4 bytes
    OutTypeInt64,   // Field size is 8 bytes
    OutTypeUInt64,  // Field size is 8 bytes
    OutTypeFloat,   // Field size is 4 bytes
    OutTypeDouble,  // Field size is 8 bytes
    OutTypeBoolean, // Field size is 4 bytes
    OutTypeGuid,
    OutTypeHexBinary,
    OutTypeHexInt8,
    OutTypeHexInt16,
    OutTypeHexInt32,
    OutTypeHexInt64,
    OutTypePid,
    OutTypeTid,
    OutTypePort,
    OutTypeIpv4,
    OutTypeIpv6,
    OutTypeSocketAddress,
    OutTypeWin32Error = 30,
    OutTypeNtStatus = 31,
    OutTypeHResult = 32,
    OutTypeJson = 34,
    OutTypeUtf8 = 35,
    OutTypePkcs7 = 36,
    OutTypeCodePointer = 37,
    OutTypeDatetimeUtc = 38,
}

bitflags! {
    /// Represents the Property flags
    ///
    /// See: [Property Flags enum](https://docs.microsoft.com/en-us/windows/win32/api/tdh/ne-tdh-property_flags)
    #[derive(Default)]
    pub struct PropertyFlags: u32 {
        const PROPERTY_STRUCT = 0x1;
        const PROPERTY_PARAM_LENGTH = 0x2;
        const PROPERTY_PARAM_COUNT = 0x4;
        const PROPERTY_WBEMXML_FRAGMENT = 0x8;
        const PROPERTY_PARAM_FIXED_LENGTH = 0x10;
        const PROPERTY_PARAM_FIXED_COUNT = 0x20;
        const PROPERTY_HAS_TAGS = 0x40;
        const PROPERTY_HAS_CUSTOM_SCHEMA = 0x80;
    }
}

impl From<Etw::PROPERTY_FLAGS> for PropertyFlags {
    fn from(val: Etw::PROPERTY_FLAGS) -> Self {
        let flags: i32 = val.0;
        // Should be a safe cast
        PropertyFlags::from_bits_truncate(flags as u32)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn make_uint32_prop() -> Etw::EVENT_PROPERTY_INFO {
        let mut info = Etw::EVENT_PROPERTY_INFO::default();
        info.Anonymous1.nonStructType.InType = TdhInType::InTypeUInt32 as u16;
        info.Anonymous1.nonStructType.OutType = TdhOutType::OutTypeUInt32 as u16;
        info.Anonymous3.length = 4;
        info
    }

    #[test]
    fn test_array_count_classification() {
        for idx in [0u16, 1u16, 3u16] {
            let mut raw = make_uint32_prop();
            raw.Flags = Etw::PROPERTY_FLAGS(PropertyFlags::PROPERTY_PARAM_COUNT.bits() as i32);
            raw.Anonymous2.countPropertyIndex = idx;

            let prop = Property::new("Items".to_owned(), &raw);
            assert!(matches!(
                prop.info,
                PropertyInfo::Array {
                    count: PropertyCount::Index(c),
                    ..
                } if c == idx
            ));
        }

        // Fixed single-element array with PROPERTY_PARAM_FIXED_COUNT must stay an Array.
        let mut single_array = make_uint32_prop();
        single_array.Flags =
            Etw::PROPERTY_FLAGS(PropertyFlags::PROPERTY_PARAM_FIXED_COUNT.bits() as i32);
        single_array.Anonymous2.count = 1;
        assert!(matches!(
            Property::new("OneElemArray".to_owned(), &single_array).info,
            PropertyInfo::Array {
                count: PropertyCount::Count(1),
                ..
            }
        ));

        // Scalar with count == 1 and no fixed-count flag remains a Value.
        let mut scalar = make_uint32_prop();
        scalar.Anonymous2.count = 1;
        assert!(matches!(
            Property::new("Scalar".to_owned(), &scalar).info,
            PropertyInfo::Value { .. }
        ));

        // Windows 10 1809+ manifest counted-string types normalize onto counted variants.
        for (raw_in, expected) in [
            (
                Etw::TDH_INTYPE_MANIFEST_COUNTEDSTRING.0 as u16,
                TdhInType::InTypeCountedString,
            ),
            (
                Etw::TDH_INTYPE_MANIFEST_COUNTEDANSISTRING.0 as u16,
                TdhInType::InTypeCountedAnsiString,
            ),
        ] {
            let mut raw = Etw::EVENT_PROPERTY_INFO::default();
            raw.Anonymous1.nonStructType.InType = raw_in;
            assert!(matches!(
                Property::new("Counted".to_owned(), &raw).info,
                PropertyInfo::Value { in_type, .. } if in_type == expected
            ));
        }
    }
}
