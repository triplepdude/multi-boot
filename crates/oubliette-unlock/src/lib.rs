//! Shared pieces of the initramfs helper.
//!
//! Exposed as a library for one reason: `boot.conf` has exactly one definition. The
//! helper parses it, `oubliette provision` writes it, and the shell hooks source it.
//! Three readers of a hand-rolled format is two too many for the format to be
//! described in more than one place.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod device;
pub mod exfat;
