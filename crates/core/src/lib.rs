//! webfilter core: a parental-control filtering proxy engine.
//!
//! The binary crate (`webfilter`) is a thin CLI over this library, so other
//! front-ends (e.g. a future Android binding) can embed the same engine.

#![allow(clippy::type_complexity)]

pub mod adblock;
pub mod addons;
pub mod app;
pub mod capture;
pub mod categories;
pub mod certs;
pub mod classify;
pub mod config;
pub mod dns;
pub mod logstore;
pub mod macutil;
pub mod metrics;
pub mod mgmtapi;
pub mod models;
pub mod neighbors;
pub mod proxy;
pub mod pwhash;
pub mod settingsvc;
pub mod state;
