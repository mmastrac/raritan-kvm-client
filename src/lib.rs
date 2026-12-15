//! Protocol logic (`control`, `console`, `vmedia`, `protocol`, `keymap`) is
//! sans-IO: no sockets, files, threads or clocks. `net` and `image` are the
//! native I/O around it.

pub mod agent;
pub mod console;
pub mod control;
pub mod image;
pub mod keymap;
pub mod mcp_http;
pub mod net;
pub mod protocol;
pub mod vmedia;
