//! Filtering addons. Wired in a fixed order by [`crate::app::build_pipeline`].

mod basic;
mod proxy_auth;
mod safesearch;
mod text;
mod youtube;

pub use basic::*;
pub use proxy_auth::ProxyAuth;
pub use safesearch::SafeSearch;
pub use text::TextClassifier;
pub use youtube::YouTubeFilter;
