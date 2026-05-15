use serde::Serialize;

use crate::error::Result;

pub fn to_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(|err| {
        crate::error::NetSpectreError::InvalidConfig(format!("JSON serialization failed: {err}"))
    })
}
