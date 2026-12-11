//! Serde helpers that reproduce the lenient decoding rules of the original
//! JSON schema: `null` means "use the default", numbers may arrive as strings
//! (Android restriction bundles have no float type), and enum-like strings fall
//! back to their safe default instead of rejecting the whole document.

use serde::{Deserialize, Deserializer, de::DeserializeOwned};

/// `null` (or a missing field, via `#[serde(default)]`) becomes `T::default()`.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + DeserializeOwned,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    F(f64),
    S(String),
}

fn parse_num<E: serde::de::Error>(v: NumOrStr) -> Result<f64, E> {
    match v {
        NumOrStr::F(f) => Ok(f),
        NumOrStr::S(s) => s.trim().parse::<f64>().map_err(E::custom),
    }
}

/// A float that may be encoded as a JSON number or a numeric string.
pub fn lenient_f64<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    parse_num(NumOrStr::deserialize(d)?)
}

/// An integer that may be encoded as a JSON number or a numeric string.
pub fn lenient_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let v = NumOrStr::deserialize(d)?;
    if let NumOrStr::S(s) = &v {
        return s.trim().parse::<i64>().map_err(serde::de::Error::custom);
    }
    let f = parse_num::<D::Error>(v)?;
    if f.fract() != 0.0 {
        return Err(serde::de::Error::custom("expected an integer"));
    }
    Ok(f as i64)
}

/// Trim ASCII whitespace the way the original schema did for free-text fields.
/// JSON bytes without a leading UTF-8 byte order mark (Windows editors and
/// PowerShell 5.1 write one; serde_json rejects it).
pub fn strip_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)
}

pub fn trim(s: &str) -> String {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\n' || c == '\r').to_string()
}

/// Trim every entry and drop the empty ones.
pub fn clean_list(v: &[String]) -> Vec<String> {
    v.iter().map(|s| trim(s)).filter(|s| !s.is_empty()).collect()
}

/// Declares a string-valued enum that (de)serializes as lowercase strings and
/// falls back to its default variant for unknown or empty input.
#[macro_export]
macro_rules! lenient_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $var:ident = $s:literal),+ $(,)? } default $def:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$vm])* $var),+ }
        impl Default for $name { fn default() -> Self { $name::$def } }
        impl $name {
            pub fn as_str(&self) -> &'static str { match self { $($name::$var => $s),+ } }
            pub fn parse_lenient(s: &str) -> Self {
                match s.trim().to_ascii_lowercase().as_str() { $($s => $name::$var,)+ _ => $name::$def }
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) }
        }
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(self.as_str()) }
        }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let v = Option::<String>::deserialize(d)?;
                Ok(v.map(|s| $name::parse_lenient(&s)).unwrap_or_default())
            }
        }
    };
}
