//! Everything SafeOwl does that is not user interface.
//! Kept free of Tauri so the planned background service can reuse it.

pub mod attention;
pub mod client;
pub mod grouping;
pub mod history;
pub mod image_path;
pub mod instance;
pub mod model;
pub mod protect;
pub mod protocol;
pub mod publisher;
pub mod sampler;
pub mod terminate;
