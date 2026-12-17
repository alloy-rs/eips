//! [EIP-7928] block-level access list types.
//!
//! [EIP-7928]: <https://eips.ethereum.org/EIPS/eip-7928>
#![cfg_attr(not(feature = "std"), no_std)]

#[allow(unused_imports)]
#[macro_use]
extern crate alloc;

/// Module containing constants used throughout the block access list.
pub mod constants;
pub use constants::*;

/// Module for the [`BlockAccessIndex`] newtype.
pub mod block_access_index;
pub use block_access_index::*;

/// Module for handling storage changes within a block.
pub mod storage_change;
pub use storage_change::*;

/// Module for managing storage slots and their changes.
pub mod slot_changes;
pub use slot_changes::*;

/// Module for handling balance changes within a block.
pub mod balance_change;
pub use balance_change::*;

/// Module for handling nonce changes within a block.
pub mod nonce_change;
pub use nonce_change::*;

/// Module for handling code changes within a block.
pub mod code_change;
pub use code_change::*;

/// Module for managing account changes within a block.
pub mod account_changes;
pub use account_changes::*;

/// Module for the post-block account state recorded by an account's changes.
pub mod account_info;
pub use account_info::*;

/// Module for managing block access lists.
pub mod block_access_list;
pub use block_access_list::*;

/// Module for validating decoded block access lists.
pub mod validation;
pub use validation::*;

/// Module for comparing block access lists.
pub mod diff;
pub use diff::*;

/// Serde for quantity types.
#[cfg(feature = "serde")]
mod quantity {
    use alloy_primitives::U64;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serializes a primitive number as a "quantity" hex string.
    pub(crate) fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        U64::from(*value).serialize(serializer)
    }

    /// Deserializes a primitive number from a "quantity" hex string.
    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        U64::deserialize(deserializer).map(|value| value.to())
    }
}

/// Serializes a `U256` storage key or value as a 32-byte zero-padded `bytes32` value per the
/// `execution-apis` schema. Deserialization intentionally stays on the default `U256` impl, which
/// accepts both padded values and compact quantity encodings such as `0x0`.
#[cfg(feature = "serde")]
pub(crate) fn serialize_bytes32<S: serde::Serializer>(
    value: &alloy_primitives::U256,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&alloy_primitives::B256::from(*value), serializer)
}
