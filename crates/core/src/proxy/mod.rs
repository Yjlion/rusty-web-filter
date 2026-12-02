//! The MITM proxy engine and its listeners.

pub mod block;
pub mod body;
pub mod engine;
pub mod flow;
pub mod hostgate;
pub mod icap;
pub mod listeners;
pub mod matching;
pub mod pipeline;
pub mod redirected;
pub mod rewind;
pub mod sniff;
pub mod socks;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod transparent;
pub mod upstream;

pub use body::Body;
pub use engine::{ConnInfo, Engine, TunnelPlan, TunnelTarget};
pub use flow::{Flow, FlowResponse, Frontend};
pub use pipeline::{Addon, AuthGate, Pipeline};

use crate::models::{MitmUaMode, Policy};

/// MITM user-agent rules: whether this UA should not be filtered.
pub fn ua_passthrough(p: &Policy, ua: &str) -> bool {
    if p.mitm.ua_mode == MitmUaMode::Off || p.mitm.user_agents.is_empty() {
        return false;
    }
    let ua = ua.to_ascii_lowercase();
    let matched = p.mitm.user_agents.iter().any(|t| {
        let t = t.trim().to_ascii_lowercase();
        !t.is_empty() && ua.contains(&t)
    });
    matches!((p.mitm.ua_mode, matched), (MitmUaMode::Exclude, true) | (MitmUaMode::Include, false))
}
