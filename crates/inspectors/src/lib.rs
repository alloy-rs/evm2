//! evm2 [Inspector](evm2::Inspector) implementations, such as call tracers.
//!
//! ## Feature Flags
//!
//! - `js-tracer`: Enables a JavaScript tracer implementation. This pulls in extra dependencies
//!   (such as `boa` and `serde_json`).
//! - `account-ext`: Includes chain-specific account extensions in Geth prestate traces.
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![deny(unused_must_use, rust_2018_idioms)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

// Only enables `SignedAuthorization::recover_authority`.
use alloy_eips as _;

#[cfg(feature = "std")]
use anstyle as _;
#[cfg(feature = "js-tracer")]
use boa_engine as _;
#[cfg(feature = "js-tracer")]
use boa_gc as _;
#[cfg(feature = "serde")]
use serde as _;

/// An inspector implementation for an EIP2930 Accesslist.
pub mod access_list;

/// Implementation of an opcode counter for the EVM.
pub mod opcode;

/// An inspector for recording Otterscan internal operations.
pub mod otterscan;

/// An inspector for recording traces
pub mod tracing;

/// An inspector for recording internal transfers.
pub mod transfer;

/// An inspector for tracking storage access.
pub mod storage;

pub use colorchoice::ColorChoice;
