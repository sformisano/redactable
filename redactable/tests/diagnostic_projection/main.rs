//! Tests for the JSON, text and Debug representations of the same value.
#![cfg(feature = "redaction")]

mod fixtures;

mod aggregate;
mod channels;
mod concealment;
mod containers;
mod debug;
mod empty_shapes;
mod failures;
#[cfg(feature = "log")]
mod logging;
mod manual_child;
mod map_keys;
mod policies;
mod value_traits;
mod wire;
