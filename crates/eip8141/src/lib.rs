//! [EIP-8141] frame types and proof claims.
//!
//! These types follow the EIP-8141 revision selected for [Hegotá devnet-0].
//!
//! PROOF frames carry an encoded key, message, and witness in their data. A zero message
//! denotes the canonical transaction signing hash. [`ProofClaim`] borrows the witness;
//! parsing a claim does not authenticate it. Validate the frame fields and leading proof
//! prefix before executing a verifier, and trust a claim only after that call succeeds.
//!
//! Frame discriminants are decoded independently of fork activation. Consumers must select
//! the active protocol before executing them. Legacy signature utilities remain available
//! for older fixture formats; proof-frame transactions have no outer signature list.
//!
//! [EIP-8141]: https://eips.ethereum.org/EIPS/eip-8141
//! [Hegotá devnet-0]: https://notes.ethereum.org/@ethpandaops/hegota-devnet-0
#![cfg_attr(not(feature = "std"), no_std)]

#[allow(unused_imports)]
#[macro_use]
extern crate alloc;

#[macro_use]
mod macros;

mod address;
pub use address::FrameAddress;

mod calldata;
pub use calldata::calldata_tokens;

mod error;
pub use error::Eip8141Error;

#[cfg(feature = "serde")]
mod serde_utils;

pub mod constants;
pub use constants::*;

mod frame;
pub use frame::*;

mod receipt;
pub use receipt::*;

mod signature;
pub use signature::*;

mod proof;
pub use proof::*;
