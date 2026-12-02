//! On-disk configuration: settings.json, policies/*.json and managed.json.
//! The filesystem is the interface between the engine and the management
//! API, so both read and write only through this module.

mod fsutil;
mod managed;
mod policystore;
mod store;

pub use fsutil::atomic_write;
pub use managed::*;
pub use policystore::*;
pub use store::*;
