//! Engine wiring shared by every front-end. The addon order is fixed and
//! matters: edit it here, never per front-end.

use std::sync::Arc;

use crate::addons::*;
use crate::proxy::{Addon, Engine, Pipeline};
use crate::state::Runtime;

pub fn build_pipeline(rt: &Arc<Runtime>) -> Pipeline {
    let addons: Vec<Arc<dyn Addon>> = vec![
        Arc::new(ManagementAccess),
        Arc::new(ProxyAuth::new(rt.clone())),
        Arc::new(PolicyRouter),
        Arc::new(MitmControl),
        Arc::new(UrlFilter),
        Arc::new(QuicBlocker),
        Arc::new(DohFilter),
        Arc::new(SafeSearch),
        Arc::new(YouTubeFilter),
        Arc::new(TextClassifier),
        Arc::new(RequestLogger),
    ];
    Pipeline::new(addons)
}

pub fn build_engine(rt: &Arc<Runtime>) -> Arc<Engine> {
    Engine::new(rt.clone(), build_pipeline(rt))
}
