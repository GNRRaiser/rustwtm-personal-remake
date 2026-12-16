//! Process model, sampling and control for Kestrel.

#![forbid(unsafe_code)]

pub mod antivirus;
pub mod cleanup;
pub mod control;
pub mod devices;
pub mod diskscan;
pub mod docker;
pub mod find;
pub use wtm_sys::cpu;
pub mod gui_startup;
pub mod hardware;
pub mod incidents;
pub mod installed;
pub mod launch;
mod model;
pub mod packages;
pub mod ports;
pub mod power;
pub mod powershell;
mod probe;
pub mod project;
mod protection;
pub mod repair;
pub mod risk;
mod sampler;
pub mod startup;
pub mod startup_impact;
pub mod task_manager;
pub mod tasks;
mod tree;
pub mod tweaks;

pub use model::{
    GpuDetail, GpuEngineUse, IoTotals, MemoryCounters, NetAdapterUsage, ProcessInfo, Snapshot,
    SortKey, SystemStats, format_bytes, format_duration, sort_processes,
};
pub use protection::{automatic_end_blocked, protection_reason};
pub use sampler::{Sampler, StartWatcher};
pub use tree::descendants;
pub use wtm_sys::disk::DiskUsage;
pub use wtm_sys::disktrace::{DiskTracer, FileIo};
pub use wtm_sys::ending::{EndReport, Holder, why_alive};
pub use wtm_sys::etw::{owned_name as trace_session_name, stop_orphans as stop_trace_orphans};

/// Prefixes of the trace sessions a window started as administrator runs
/// without the service. The service clears those a closed window left.
pub const GUI_DISK_TRACE: &str = "Kestrel-GUI-Disk";
pub const GUI_NET_TRACE: &str = "Kestrel-GUI-Network";
pub use wtm_sys::firewall;
pub use wtm_sys::icon::{IconImage, small_icon};
pub use wtm_sys::modules::{Module, Signature, process_modules, signature};
pub use wtm_sys::net::{Connection, Protocol, TcpState, close_tcp, connections};
pub use wtm_sys::services::{
    ServiceEntry, ServiceState, StartType, list_services, restart_service, set_start_type,
    start_service, stop_service,
};
pub use wtm_sys::sessions::{
    Session, SessionState, disconnect as disconnect_session, log_off as log_off_session, sessions,
};
pub use wtm_sys::system_ui_language;
pub use wtm_sys::volumes::{DriveKind, Volume, volumes};
pub use wtm_sys::waits::{
    AppWindow, Chain, HungWindow, Link, LinkStatus, WaitKind, WaitReport, app_windows,
    hung_windows, wait_chains,
};
pub use wtm_sys::window::{self, foreground_fullscreen, foreground_pid};
pub use wtm_sys::{Error, Result};
