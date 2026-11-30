//! Native protocol discovery; metadata never starts a compatibility adapter.
//! The Windows catalog preserves the incumbent RunnerRPC 3.2.0 contracts while
//! implementations migrate. Update it alongside RPC registration/routing changes.
//! A listed method is a supported contract, not evidence of native implementation,
//! caller authorization, a live connection or a subscription entitlement.
use crate::Result;
use serde_json::Value;

pub fn windows()->Result<Value>{
    serde_json::from_str(include_str!("rpc-capabilities.windows.json"))
        .map_err(|_|"native_rpc_capability_catalog_invalid".into())
}
