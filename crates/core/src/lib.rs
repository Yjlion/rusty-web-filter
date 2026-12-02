//! webfilter core: a parental-control filtering proxy engine.
//!
//! The binary crate (`webfilter`) is a thin CLI over this library, so other
//! front-ends (e.g. a future Android binding) can embed the same engine.

pub mod capture;
pub mod certs;
pub mod config;
pub mod logstore;
pub mod macutil;
pub mod models;
pub mod pwhash;
pub mod settingsvc;
