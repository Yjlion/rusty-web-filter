//! Filtering addons. Wired in a fixed order by [`crate::app::build_pipeline`].

mod adblock;
mod basic;
mod image;
mod proxy_auth;
mod safesearch;
pub mod text;
mod youtube;

pub use adblock::Adblock;
pub use basic::*;
pub use image::ImageClassifier;
pub use proxy_auth::ProxyAuth;
pub use safesearch::SafeSearch;
pub use text::TextClassifier;
pub use youtube::YouTubeFilter;
