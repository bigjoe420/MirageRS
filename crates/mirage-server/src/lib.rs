//! Library surface of the decoy server. The session engine and the
//! JSON-RPC framing live here so `mirage-cli --simulate` can drive a
//! canned descent through the real engine without spawning a process.
//! The binary in src/main.rs is a thin transport layer (stdio and
//! streamable HTTP) over this.

pub mod bypass;
pub mod checkpoint;
pub mod http;
pub mod liveness;
pub mod rpc;
pub mod session;
