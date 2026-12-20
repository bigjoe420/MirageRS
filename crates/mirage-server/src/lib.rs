//! Library surface of the decoy server. The session engine and the
//! JSON-RPC framing live here so `mirage-cli --simulate` can drive a
//! canned descent through the real engine without spawning a process.
//! The binary in src/main.rs is a thin stdio transport over this.

pub mod rpc;
pub mod session;
