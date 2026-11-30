//! The continuation protocol as a library: the append-only session note (Issa's words
//! verbatim, then each turn's recap), the cache-warm fork relay timing (integer EOQ law)
//! and the list prices it uses. Durable note and remote-exchange state stays here;
//! Runner, relay-note and the network hook all link the same storage contract.
pub mod fork_relay;
pub mod note;
pub mod pricing;
pub mod remote;
pub mod session_key;
