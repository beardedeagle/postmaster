//! Validation shared by the public configuration and bundle readers.

use std::fmt;
use std::marker::PhantomData;
use std::path::Path;

use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

/// Hand each JSON member to its validator before a map can discard duplicates.
pub(crate) fn deserialize_string_map<'de, D, M, V, F>(
    deserializer: D,
    insert: F,
) -> Result<M, D::Error>
where
    D: Deserializer<'de>,
    M: Default,
    V: Deserialize<'de>,
    F: FnMut(&mut M, String, V) -> Result<(), String>,
{
    struct MapVisitor<M, V, F>(F, PhantomData<fn() -> (M, V)>);

    impl<'de, M, V, F> Visitor<'de> for MapVisitor<M, V, F>
    where
        M: Default,
        V: Deserialize<'de>,
        F: FnMut(&mut M, String, V) -> Result<(), String>,
    {
        type Value = M;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map with string keys")
        }

        fn visit_map<A: MapAccess<'de>>(mut self, mut access: A) -> Result<M, A::Error> {
            let mut map = M::default();
            while let Some((name, value)) = access.next_entry()? {
                (self.0)(&mut map, name, value).map_err(de::Error::custom)?;
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(MapVisitor(insert, PhantomData))
}

/// Check the final component without normalizing away a trailing slash or dot.
pub(crate) fn validate_socket_filename(path: &Path) -> Result<(), &'static str> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err("socket path must not be empty");
    }
    if matches!(
        bytes.rsplit(|&b| b == b'/').next(),
        Some(b"" | b"." | b"..")
    ) {
        return Err("socket path must end with a socket file name");
    }
    Ok(())
}
