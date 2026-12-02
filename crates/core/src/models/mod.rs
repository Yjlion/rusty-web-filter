//! The shared JSON schema for `policies/*.json` and `config/settings.json`.

pub mod de;
pub mod listen;
pub mod policy;
pub mod schedule;
pub mod settings;

pub use listen::{ListenSpec, split_host_port};
pub use policy::*;
pub use schedule::{ScheduleConfig, TimeWindow};
pub use settings::*;

#[cfg(test)]
mod tests;
