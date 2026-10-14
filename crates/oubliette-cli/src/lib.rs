//! The implementation behind the `oubliette` binary.
//!
//! Exposed as a library so that integration tests can drive provisioning and unlocking
//! against a real loop device rather than only through argument parsing. See
//! `docs/ARCHITECTURE.md` for the design and `docs/THREAT-MODEL.md` for the limits of
//! what any of it protects against.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod boot;
pub mod catalog;
pub mod device;
pub mod disks;
pub mod passphrase;
pub mod payload;
pub mod provision;
pub mod scratch;
pub mod unlock;
