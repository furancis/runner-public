//! Native Runner MCP adapter. The existing resident remains the only scheduler.
pub mod canonical;
pub mod resident_repl;
pub mod char_classes;
pub mod config;
#[cfg(target_os = "linux")]
pub mod continuation;
#[cfg(target_os="linux")]
pub mod agent_surfaces;
pub mod decision;
pub mod dot_contract;
#[cfg(target_os="linux")]
pub mod work_source;
#[cfg(target_os="linux")]
pub mod dot_transport;
pub mod files;
pub mod ipc;
pub mod platform;
#[cfg(target_os="linux")]
pub(crate) mod unix_socket;
#[cfg(target_os="linux")]
pub mod linux_identity;
#[cfg(target_os="linux")]
#[path="../../universal/integration/windows-composite-20261104-v4/tools/Runner/rust-mcp/src/native_events.rs"]
pub mod native_events;
#[cfg(target_os="linux")]
pub mod linux_events;
#[cfg(target_os="linux")]
mod pending_context;
#[cfg(target_os="linux")]
mod context_receive;
#[cfg(target_os="linux")]
pub mod linux_composition;
#[cfg(target_os="linux")]
pub mod linux_host_binding;
#[cfg(target_os="linux")]
pub mod know;
#[cfg(target_os="linux")]
pub mod loopback_origin;
#[cfg(target_os="linux")]
pub(crate) mod linux_oauth_grants;
#[cfg(target_os="linux")]
pub mod linux_oauth_gateway;
#[cfg(target_os="linux")]
mod oauth_origin;
#[cfg(target_os="linux")]
pub mod linux_service;
#[cfg(target_os="linux")]
pub mod linux_install;
#[cfg(target_os="linux")]
pub mod linux_deploy;
#[cfg(target_os="linux")]
pub mod local_proxy;
#[cfg(target_os="linux")]
mod local_proxy_http;
#[cfg(target_os="linux")]
mod local_credentials;
#[cfg(target_os="linux")]
mod skills;
#[cfg(target_os="linux")]
pub mod linux_event_route;
#[cfg(target_os="linux")]
pub mod desktop_linux;
pub mod scheduler;
pub mod server;
pub mod sessions;
pub mod upstream;
pub type Result<T> = std::result::Result<T, String>;

pub mod warden;

pub mod journal;

pub mod native;

mod resident_processes;

pub mod recovery;

pub mod host;

pub mod invocation;

pub mod browser;
#[cfg(target_os="linux")]
pub mod browser_linux;

pub mod process;

pub mod windows;

pub mod mailbox;

pub mod process_policy;
pub mod surfaces;

// Global reset attention engine; built as the standalone global-reset-hook binary.
pub mod reset_hook;

#[cfg(windows)]
pub mod capabilities;

#[cfg(windows)]
pub mod snapshot;

#[cfg(target_os = "linux")]
pub mod snapshot_linux;

#[cfg(target_os = "linux")]
pub mod rpc_linux;

// Native scheduled-task supervisor and watchdog (runner-supervisor binary).
#[cfg(windows)]
pub mod supervisor;

pub mod cdp_surface;

pub mod dsh;

mod read_requests;
#[cfg(any(windows,test))]
mod codex_pipe;
#[cfg(windows)] pub mod rpc_native;

#[cfg(windows)]
pub mod uia_surface;

pub mod dispatch;

pub mod awareness;

pub mod voice_custom;

pub mod context_delivery;

pub mod agent_context;
pub(crate) mod context_ingress;

pub mod native_rpc;

pub(crate) mod atomic_file;

mod dispatch_mutation;

#[cfg(target_os="linux")]
pub use dispatch_mutation::LinuxExecutionAuthority;
