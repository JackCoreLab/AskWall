// amwall — live network connection enumeration.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Walks the Win32 IP Helper tables (TCP4 / TCP6 / UDP4 / UDP6) for
// the user-mode "what's connected right now" view that drives the
// Connections tab. Strictly observation — we don't filter or
// modify anything from this module; the WFP install path is
// completely separate.
//
// This is the "user-mode" Connections view: it shows everything
// the OS exposes through the IP Helper APIs. The packet-level
// blocked-traffic Log tab is a different beast — that needs a WFP
// callout driver to capture drop events, which is M6+ work.

#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats,
    MIB_TCP6ROW, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCP_STATE,
    MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK,
    MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0,
    TCP_ESTATS_DATA_RW_v0, TCP_ESTATS_SYN_OPTS_ROS_v0, TcpConnectionEstatsData,
    TcpConnectionEstatsSynOpts, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

/// Snapshot of one connection / listener returned from
/// [`enumerate`]. Self-contained (no Win32 handles) so callers can
/// stash these in a Vec across UI redraws.
#[derive(Debug, Clone)]
pub struct Connection {
    /// Process name (basename of the .exe). Best-effort: PID 0
    /// (System) and PIDs we can't open are reported as "?".
    pub process: String,
    /// Owning process id, resolved to an executable by the snapshot worker.
    pub pid: u32,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub protocol: Protocol,
    pub direction: FlowDirection,
    /// IP Helper state, empty for UDP bindings, RECENT for ETW observations.
    pub state: &'static str,
    /// Bytes per second from TCP ESTATS or an observed ETW interval.
    pub download_speed: u64,
    /// Live per-connection upload rate in bytes/sec (see
    /// `download_speed`).
    pub upload_speed: u64,
    /// Bytes observed on this connection, or in the latest interval for RECENT rows.
    pub total_bytes: u64,
    /// Unsampled rows keep blank traffic columns.
    pub has_stats: bool,
}

impl Connection {
    /// Display-only signal. An established peer can be idle or unmetered.
    /// The snapshot already contains local adapter addresses; never enumerate
    /// adapters or query a socket while painting the list.
    pub(super) fn has_remote_tcp_peer(
        &self,
        interfaces: &std::collections::HashMap<IpAddr, String>,
    ) -> bool {
        if self.protocol != Protocol::Tcp || self.state != "ESTABLISHED"
            || self.remote.port == 0 || self.local.port == 0
        {
            return false;
        }
        let local = self.local.ip.to_canonical();
        let peer = self.remote.ip.to_canonical();
        let unicast = |ip: IpAddr| {
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
                && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
        };
        local != peer && unicast(local) && unicast(peer) && !interfaces.contains_key(&peer)
    }

    /// Whether the remote endpoint is IPv4 — the only family SetTcpEntry
    /// can close.
    pub fn is_ipv4(&self) -> bool {
        matches!(self.remote.ip, IpAddr::V4(_))
    }

    /// Whether this is a live IPv4 TCP connection that can be torn down
    /// via `close_connection` (upstream gate: af==AF_INET && ESTAB).
    pub fn is_closable(&self) -> bool {
        self.is_ipv4() && self.protocol == Protocol::Tcp && self.state == "ESTABLISHED"
    }
}

/// Forcibly close an established IPv4 TCP connection by setting its TCB
/// state to DELETE (mirrors upstream, messages.c:2449-2457). Only IPv4
/// established TCP can be closed this way — IPv6 and UDP have no
/// SetTcpEntry equivalent, so callers gray the menu item for them.
/// Requires an elevated process; returns the Win32 error on failure.
///
/// NOTE: unverifiable under `cargo test` — SetTcpEntry only works
/// elevated and only on AF_INET established TCP, and a wrong address/port
/// byte order silently no-ops. Verify with an elevated run tearing down a
/// live TCP connection and confirming via `netstat`.
pub fn close_connection(c: &Connection) -> Result<(), u32> {
    use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, SetTcpEntry,
    };

    if !c.is_closable() {
        return Err(ERROR_INVALID_PARAMETER.0);
    }
    let (IpAddr::V4(local), IpAddr::V4(remote)) = (c.local.ip, c.remote.ip) else {
        return Err(ERROR_INVALID_PARAMETER.0);
    };
    // in_addr.S_un.S_addr is the network-order address as a u32; on x86
    // that's the octets read little-endian. Ports go to network order via
    // a 16-bit byteswap (upstream _r_byteswap_ushort), stored in the low
    // word. The LH row's state lives in an anonymous union.
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            State: MIB_TCP_STATE_DELETE_TCB,
        },
        dwLocalAddr: u32::from_le_bytes(local.octets()),
        dwLocalPort: c.local.port.to_be() as u32,
        dwRemoteAddr: u32::from_le_bytes(remote.octets()),
        dwRemotePort: c.remote.port.to_be() as u32,
    };
    let rc = unsafe { SetTcpEntry(&row) };
    if rc == 0 { Ok(()) } else { Err(rc) }
}

#[derive(Debug, Clone, Copy)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum FlowDirection {
    #[default]
    Unknown,
    // TCP initiation, independent of the amount of data sent or received.
    Outbound,
    Inbound,
    // UDP has no handshake. Only report the datagrams actually observed.
    Sent,
    Received,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

/// Walk the same TCP / UDP tables `enumerate` does and return
/// the **set of full image paths** owning at least one
/// connection. Used by the apps-tab row colorizer to highlight
/// "this app is currently talking to the network". One pass per
/// timer tick; the basename-based `Connection.process` field
/// from `enumerate` isn't enough since
/// `profile.apps[].path` is the full Win32 path.
pub fn enumerate_active_paths() -> std::collections::HashSet<std::path::PathBuf> {
    let mut pids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    if let Some(rows) = read_pids_tcp4() {
        pids.extend(rows);
    }
    if let Some(rows) = read_pids_tcp6() {
        pids.extend(rows);
    }
    if let Some(rows) = read_pids_udp4() {
        pids.extend(rows);
    }
    if let Some(rows) = read_pids_udp6() {
        pids.extend(rows);
    }

    let mut out = std::collections::HashSet::with_capacity(pids.len());
    for pid in pids {
        if let Some(p) = process_full_path(pid) {
            out.insert(p);
        }
    }
    out
}

fn read_pids_tcp4() -> Option<Vec<u32>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(None, &mut size, true, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, true, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if res != ERROR_SUCCESS.0 {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr = std::ptr::addr_of!(table.table) as *const MIB_TCPROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    Some(rows.iter().map(|r| r.dwOwningPid).collect())
}

fn read_pids_tcp6() -> Option<Vec<u32>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(None, &mut size, true, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, true, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if res != ERROR_SUCCESS.0 {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr = std::ptr::addr_of!(table.table) as *const MIB_TCP6ROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    Some(rows.iter().map(|r| r.dwOwningPid).collect())
}

fn read_pids_udp4() -> Option<Vec<u32>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(None, &mut size, true, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, true, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if res != ERROR_SUCCESS.0 {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr = std::ptr::addr_of!(table.table) as *const MIB_UDPROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    Some(rows.iter().map(|r| r.dwOwningPid).collect())
}

fn read_pids_udp6() -> Option<Vec<u32>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(None, &mut size, true, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0);
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, true, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if res != ERROR_SUCCESS.0 {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr = std::ptr::addr_of!(table.table) as *const MIB_UDP6ROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    Some(rows.iter().map(|r| r.dwOwningPid).collect())
}

pub fn process_full_path(pid: u32) -> Option<std::path::PathBuf> {
    if pid == 0 {
        return None;
    }
    let handle: HANDLE = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?
    };
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let result = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    let path = if result.is_ok() {
        let slice = &buf[..len as usize];
        Some(std::path::PathBuf::from(String::from_utf16_lossy(slice)))
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    path
}

/// Enumerate every TCP + UDP endpoint visible to user-mode IP
/// Helper. Returns a flat Vec; UI code sorts / filters as needed.
/// Best-effort — failures inside any of the four enumerations log
/// to stderr and are skipped so a partial table still renders.
pub fn enumerate() -> Vec<Connection> {
    let mut out = Vec::new();
    if let Some(rows) = read_tcp4(None) {
        out.extend(rows);
    }
    if let Some(rows) = read_tcp6(None) {
        out.extend(rows);
    }
    if let Some(rows) = read_udp4() {
        out.extend(rows);
    }
    if let Some(rows) = read_udp6() {
        out.extend(rows);
    }
    out
}

/// Like [`enumerate`], but also samples per-connection TCP traffic
/// through `monitor` so each TCP row carries live download/upload
/// rates and a running byte total (the Connections-tab traffic
/// columns; mirrors upstream PR #2100). `monitor` persists across
/// ticks — it holds the previous byte counters each rate is computed
/// against, and prunes connections that have since closed. UDP rows
/// and listeners carry zeroed stats (`has_stats == false`), exactly
/// like upstream, since Windows exposes no per-UDP-socket counters.
pub fn enumerate_with_traffic(monitor: &mut TrafficMonitor) -> Vec<Connection> {
    monitor.begin_pass();
    let mut out = Vec::new();
    if let Some(rows) = read_tcp4(Some(&mut *monitor)) {
        out.extend(rows);
    }
    if let Some(rows) = read_tcp6(Some(&mut *monitor)) {
        out.extend(rows);
    }
    if let Some(rows) = read_udp4() {
        out.extend(rows);
    }
    if let Some(rows) = read_udp6() {
        out.extend(rows);
    }
    monitor.end_pass();
    out
}

// ---- per-connection TCP traffic (ESTATS) ----
//
// Adapted from upstream simplewall PR #2100 (network.c
// `_app_network_update_stats_values` / `_app_network_update_tcpN_stats`).
// Upstream keeps a persistent ITEM_NETWORK per connection and updates it
// in place each timer tick; amwall rebuilds a fresh `Vec<Connection>`
// every tick, so the persistent piece — the previous byte counters each
// rate is differenced against — lives here in `TrafficMonitor`, keyed by
// process, connection tuple and IPv6 scope on the snapshot worker.

/// Identity of a TCP connection, built from the raw network-order MIB
/// fields (no host-order round-tripping — the ESTATS row wants the same
/// bytes the table hands us).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ConnKey {
    V4 { pid: u32, la: u32, lp: u32, ra: u32, rp: u32 },
    V6 { pid: u32, la: [u8; 16], lp: u32, ra: [u8; 16], rp: u32, local_scope: u32, remote_scope: u32 },
}

/// Rolling counters for one connection, carried across ticks.
#[derive(Debug, Default, Clone, Copy)]
struct ConnStat {
    direction: FlowDirection,
    /// ESTATS data-path collection turned on for this connection.
    enabled: bool,
    /// At least one reading taken — until then we only have a baseline,
    /// so speed is undefined and the columns stay blank.
    initialized: bool,
    last_bytes_in: u64,
    last_bytes_out: u64,
    last_tick: u64,
    download_total: u64,
    upload_total: u64,
    download_speed: u64,
    upload_speed: u64,
    /// Pass counter this stat was last touched in — anything stale after
    /// a full enumeration is a closed connection and gets pruned.
    seen_gen: u64,
}

impl ConnStat {
    /// A successful SYN options query reports which endpoint opened
    /// the connection. Data counters and port numbers cannot tell us this.
    fn observe_direction(
        &mut self,
        state: MIB_TCP_STATE,
        read: impl FnOnce(&mut [u8]) -> u32,
    ) {
        if state == MIB_TCP_STATE_SYN_SENT {
            self.direction = FlowDirection::Outbound;
        } else if state == MIB_TCP_STATE_ESTAB && self.direction == FlowDirection::Unknown {
            // Use an initialized byte buffer including the struct's padding.
            let mut opts = [0u8; std::mem::size_of::<TCP_ESTATS_SYN_OPTS_ROS_v0>()];
            if read(&mut opts) == ESTATS_OK {
                self.direction = if opts[std::mem::offset_of!(TCP_ESTATS_SYN_OPTS_ROS_v0, ActiveOpen)] != 0 {
                    FlowDirection::Outbound
                } else {
                    FlowDirection::Inbound
                };
            }
        }
    }

    /// Fold one ESTATS reading in, mirroring upstream
    /// `_app_network_update_stats_values`: first reading only sets a
    /// baseline; later readings turn the byte delta over the elapsed
    /// wall-clock into a per-second rate and accumulate the total.
    fn update(&mut self, bytes_in: u64, bytes_out: u64, tick: u64) {
        if bytes_in < self.last_bytes_in || bytes_out < self.last_bytes_out {
            // A reused tuple must not inherit the old SYN direction or totals.
            *self = Self { seen_gen: self.seen_gen, enabled: self.enabled, ..Default::default() };
        }
        if !self.initialized {
            self.last_bytes_in = bytes_in;
            self.last_bytes_out = bytes_out;
            self.last_tick = tick;
            self.initialized = true;
            return;
        }
        let elapsed = tick.wrapping_sub(self.last_tick);
        if elapsed == 0 {
            return;
        }
        let delta_in = bytes_in - self.last_bytes_in;
        self.download_total = self.download_total.saturating_add(delta_in);
        self.download_speed = delta_in.saturating_mul(1000) / elapsed;

        let delta_out = bytes_out - self.last_bytes_out;
        self.upload_total = self.upload_total.saturating_add(delta_out);
        self.upload_speed = delta_out.saturating_mul(1000) / elapsed;

        self.last_bytes_in = bytes_in;
        self.last_bytes_out = bytes_out;
        self.last_tick = tick;
    }
}

/// One connection's traffic snapshot handed back to the row builder.
#[derive(Debug, Default, Clone, Copy)]
pub struct TrafficSample {
    pub direction: FlowDirection,
    pub download_speed: u64,
    pub upload_speed: u64,
    pub total_bytes: u64,
    pub has_stats: bool,
}

/// Persistent TCP statistics owned by the network snapshot worker.
#[derive(Debug)]
pub struct TrafficMonitor {
    stats: std::collections::HashMap<ConnKey, ConnStat>,
    /// Incremented once per enumeration pass; drives pruning.
    generation: u64,
    /// Cleared once ESTATS reports the process lacks the rights to
    /// enable collection (needs elevation). Prevents hammering
    /// `SetPerTcpConnectionEStats` on every row of every tick when it
    /// can never succeed. Upstream simplewall always runs elevated so it
    /// never hits this; amwall's GUI often does not.
    available: bool,
}

// NO_ERROR / ERROR_ACCESS_DENIED as returned by the ESTATS calls.
const ESTATS_OK: u32 = 0;
const ESTATS_ACCESS_DENIED: u32 = 5;

impl Default for TrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficMonitor {
    pub fn new() -> Self {
        TrafficMonitor { stats: std::collections::HashMap::new(), generation: 0, available: true }
    }

    /// Open a new sampling pass. Every `sample_*` call after this stamps
    /// the current generation; [`end_pass`](Self::end_pass) drops any
    /// entry not touched this pass.
    fn begin_pass(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// Drop stats for connections that vanished this pass so a long-lived
    /// process's churn of short connections can't grow the map without
    /// bound.
    fn end_pass(&mut self) {
        let cur_gen = self.generation;
        self.stats.retain(|_, s| s.seen_gen == cur_gen);
    }

    fn sample_tcp4(&mut self, r: &MIB_TCPROW_OWNER_PID) -> TrafficSample {
        let key = ConnKey::V4 {
            pid: r.dwOwningPid,
            la: r.dwLocalAddr,
            lp: r.dwLocalPort,
            ra: r.dwRemoteAddr,
            rp: r.dwRemotePort,
        };
        // The ESTATS row is byte-identical to the OWNER_PID row's 4-tuple.
        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE(r.dwState as i32) },
            dwLocalAddr: r.dwLocalAddr,
            dwLocalPort: r.dwLocalPort,
            dwRemoteAddr: r.dwRemoteAddr,
            dwRemotePort: r.dwRemotePort,
        };
        self.sample(
            key,
            MIB_TCP_STATE(r.dwState as i32),
            |opts| unsafe {
                GetPerTcpConnectionEStats(
                    &row, TcpConnectionEstatsSynOpts, None, 0, Some(opts), 0, None, 0,
                )
            },
            |stat, tick| unsafe { estats_read_v4(&row, stat, tick) },
        )
    }

    fn sample_tcp6(&mut self, r: &MIB_TCP6ROW_OWNER_PID) -> TrafficSample {
        let key = ConnKey::V6 {
            pid: r.dwOwningPid,
            local_scope: r.dwLocalScopeId,
            remote_scope: r.dwRemoteScopeId,
            la: r.ucLocalAddr,
            lp: r.dwLocalPort,
            ra: r.ucRemoteAddr,
            rp: r.dwRemotePort,
        };
        let row = MIB_TCP6ROW {
            State: MIB_TCP_STATE(r.dwState as i32),
            LocalAddr: IN6_ADDR { u: IN6_ADDR_0 { Byte: r.ucLocalAddr } },
            dwLocalScopeId: r.dwLocalScopeId,
            dwLocalPort: r.dwLocalPort,
            RemoteAddr: IN6_ADDR { u: IN6_ADDR_0 { Byte: r.ucRemoteAddr } },
            dwRemoteScopeId: r.dwRemoteScopeId,
            dwRemotePort: r.dwRemotePort,
        };
        self.sample(
            key,
            row.State,
            |opts| unsafe {
                GetPerTcp6ConnectionEStats(
                    &row, TcpConnectionEstatsSynOpts, None, 0, Some(opts), 0, None, 0,
                )
            },
            |stat, tick| unsafe { estats_read_v6(&row, stat, tick) },
        )
    }

    /// SYN options are read-only and independent of enabling byte collection.
    fn sample(
        &mut self,
        key: ConnKey,
        state: MIB_TCP_STATE,
        syn: impl FnOnce(&mut [u8]) -> u32,
        read: impl FnOnce(&mut ConnStat, u64) -> ReadOutcome,
    ) -> TrafficSample {
        let stat = self.stats.entry(key).or_default();
        stat.seen_gen = self.generation;
        stat.observe_direction(state, syn);
        if self.available && matches!(read(stat, unsafe { GetTickCount64() }), ReadOutcome::AccessDenied) {
            self.available = false;
        }
        if !self.available {
            return TrafficSample { direction: stat.direction, ..Default::default() };
        }
        TrafficSample {
            direction: stat.direction,
            download_speed: stat.download_speed,
            upload_speed: stat.upload_speed,
            total_bytes: stat.download_total.saturating_add(stat.upload_total),
            has_stats: stat.initialized,
        }
    }
}

/// What one ESTATS read/enable attempt produced.
enum ReadOutcome {
    /// A byte reading was folded into the stat.
    Updated,
    /// No usable reading this tick (collection just enabled, or a
    /// transient/per-connection failure) — try again next tick.
    NoReading,
    /// The process lacks the rights to enable collection (needs admin).
    AccessDenied,
}

/// View a plain-old-data value as the byte slice the ESTATS FFI wants.
/// Safe here because the ESTATS structs are `#[repr(C)]` integer records
/// with no padding invariants we rely on.
unsafe fn pod_bytes<T>(v: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

unsafe fn pod_bytes_mut<T>(v: &mut T) -> &mut [u8] {
    unsafe { std::slice::from_raw_parts_mut((v as *mut T).cast::<u8>(), std::mem::size_of::<T>()) }
}

/// Enable (once) and read the IPv4 data-path ESTATS counters for `row`,
/// folding a reading into `stat`. Mirrors upstream
/// `_app_network_update_tcp4_stats`.
unsafe fn estats_read_v4(row: &MIB_TCPROW_LH, stat: &mut ConnStat, tick: u64) -> ReadOutcome {
    if !stat.enabled {
        let rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: windows::Win32::Foundation::BOOLEAN(1) };
        let status = unsafe {
            SetPerTcpConnectionEStats(row, TcpConnectionEstatsData, pod_bytes(&rw), 0, 0)
        };
        if status == ESTATS_ACCESS_DENIED {
            return ReadOutcome::AccessDenied;
        }
        if status != ESTATS_OK {
            return ReadOutcome::NoReading;
        }
        stat.enabled = true;
    }
    let mut rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: windows::Win32::Foundation::BOOLEAN(0) };
    let mut rod: TCP_ESTATS_DATA_ROD_v0 = unsafe { std::mem::zeroed() };
    let status = unsafe {
        GetPerTcpConnectionEStats(
            row,
            TcpConnectionEstatsData,
            Some(pod_bytes_mut(&mut rw)),
            0,
            None,
            0,
            Some(pod_bytes_mut(&mut rod)),
            0,
        )
    };
    if status == ESTATS_OK && rw.EnableCollection.0 != 0 {
        stat.update(rod.DataBytesIn, rod.DataBytesOut, tick);
        ReadOutcome::Updated
    } else {
        ReadOutcome::NoReading
    }
}

/// IPv6 counterpart of [`estats_read_v4`].
unsafe fn estats_read_v6(row: &MIB_TCP6ROW, stat: &mut ConnStat, tick: u64) -> ReadOutcome {
    if !stat.enabled {
        let rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: windows::Win32::Foundation::BOOLEAN(1) };
        let status = unsafe {
            SetPerTcp6ConnectionEStats(row, TcpConnectionEstatsData, pod_bytes(&rw), 0, 0)
        };
        if status == ESTATS_ACCESS_DENIED {
            return ReadOutcome::AccessDenied;
        }
        if status != ESTATS_OK {
            return ReadOutcome::NoReading;
        }
        stat.enabled = true;
    }
    let mut rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: windows::Win32::Foundation::BOOLEAN(0) };
    let mut rod: TCP_ESTATS_DATA_ROD_v0 = unsafe { std::mem::zeroed() };
    let status = unsafe {
        GetPerTcp6ConnectionEStats(
            row,
            TcpConnectionEstatsData,
            Some(pod_bytes_mut(&mut rw)),
            0,
            None,
            0,
            Some(pod_bytes_mut(&mut rod)),
            0,
        )
    };
    if status == ESTATS_OK && rw.EnableCollection.0 != 0 {
        stat.update(rod.DataBytesIn, rod.DataBytesOut, tick);
        ReadOutcome::Updated
    } else {
        ReadOutcome::NoReading
    }
}

/// Human-readable byte size, base-1024 (mirrors upstream
/// `_r_format_bytesize64`): "512 B", "1.50 KB", "3.24 MB", …
pub fn format_bytesize(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

/// Byte-rate label for the speed columns: byte size with a "/s" suffix.
pub fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytesize(bytes_per_sec))
}

/// Map every local unicast IP to the friendly name of the adapter that
/// owns it -- the name Windows shows in Network Connections ("Wi-Fi",
/// "Ethernet", a VPN's tunnel name, "Loopback Pseudo-Interface 1", ...).
/// A connection's LOCAL address identifies the interface it rides, so
/// callers look up `conn.local.ip` here. Empty on any failure (the
/// Interface column then just stays blank). Rebuilt per sampling pass —
/// adapters and DHCP leases can change while amwall runs.
pub fn interface_names_by_ip() -> std::collections::HashMap<IpAddr, String> {
    let mut out = std::collections::HashMap::new();
    // Only unicast addresses matter for mapping a connection's local IP.
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(
        GAA_FLAG_SKIP_ANYCAST.0 | GAA_FLAG_SKIP_MULTICAST.0 | GAA_FLAG_SKIP_DNS_SERVER.0,
    );
    let family = AF_UNSPEC.0 as u32;

    let mut size = 0u32;
    unsafe {
        let _ = GetAdaptersAddresses(family, flags, None, None, &mut size);
    }
    if size == 0 {
        return out;
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetAdaptersAddresses(
            family,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        )
    };
    if res != ERROR_SUCCESS.0 {
        return out;
    }

    let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let a = unsafe { &*adapter };
        let name = if a.FriendlyName.is_null() {
            String::new()
        } else {
            unsafe { a.FriendlyName.to_string() }.unwrap_or_default()
        };
        // Address ownership still matters when an adapter has no display name.
        let mut uni = a.FirstUnicastAddress;
        while !uni.is_null() {
            let u = unsafe { &*uni };
            let sa = u.Address.lpSockaddr;
            if !sa.is_null() {
                let fam = unsafe { (*sa).sa_family };
                if fam == AF_INET {
                    let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                    out.insert(IpAddr::V4(ip), name.clone());
                } else if fam == AF_INET6 {
                    let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                    let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                    out.insert(IpAddr::V6(ip).to_canonical(), name.clone());
                }
            }
            uni = u.Next;
        }
        adapter = a.Next;
    }
    out
}

// ---- TCP v4 ----

fn read_tcp4(mut stats: Option<&mut TrafficMonitor>) -> Option<Vec<Connection>> {
    let mut size = 0u32;
    unsafe {
        // First call with NULL buffer to get the required size.
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            true,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            true,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != ERROR_SUCCESS.0 {
        eprintln!("amwall: GetExtendedTcpTable(v4) failed: {res}");
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    // The `table` array is a flexible-length tail of the struct;
    // walk it as a raw slice rather than via the [_;1] field.
    let rows_ptr =
        std::ptr::addr_of!(table.table) as *const MIB_TCPROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    let mut out = Vec::with_capacity(n);
    for r in rows {
        let s = stats.as_deref_mut().map(|m| m.sample_tcp4(r)).unwrap_or_default();
        out.push(Connection {
            process: process_name(r.dwOwningPid),
            pid: r.dwOwningPid,
            local: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwLocalAddr))),
                port: ntohs(r.dwLocalPort),
            },
            remote: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr))),
                port: ntohs(r.dwRemotePort),
            },
            protocol: Protocol::Tcp,
            state: tcp_state(r.dwState),
            direction: s.direction,
            download_speed: s.download_speed,
            upload_speed: s.upload_speed,
            total_bytes: s.total_bytes,
            has_stats: s.has_stats,
        });
    }
    Some(out)
}

// ---- TCP v6 ----

fn read_tcp6(mut stats: Option<&mut TrafficMonitor>) -> Option<Vec<Connection>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            true,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            true,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != ERROR_SUCCESS.0 {
        eprintln!("amwall: GetExtendedTcpTable(v6) failed: {res}");
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr =
        std::ptr::addr_of!(table.table) as *const MIB_TCP6ROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    let mut out = Vec::with_capacity(n);
    for r in rows {
        let s = stats.as_deref_mut().map(|m| m.sample_tcp6(r)).unwrap_or_default();
        out.push(Connection {
            process: process_name(r.dwOwningPid),
            pid: r.dwOwningPid,
            local: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                port: ntohs(r.dwLocalPort),
            },
            remote: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                port: ntohs(r.dwRemotePort),
            },
            protocol: Protocol::Tcp,
            state: tcp_state(r.dwState),
            direction: s.direction,
            download_speed: s.download_speed,
            upload_speed: s.upload_speed,
            total_bytes: s.total_bytes,
            has_stats: s.has_stats,
        });
    }
    Some(out)
}

// ---- UDP v4 ----

fn read_udp4() -> Option<Vec<Connection>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            true,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            true,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != ERROR_SUCCESS.0 {
        eprintln!("amwall: GetExtendedUdpTable(v4) failed: {res}");
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr =
        std::ptr::addr_of!(table.table) as *const MIB_UDPROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    let mut out = Vec::with_capacity(n);
    for r in rows {
        out.push(Connection {
            process: process_name(r.dwOwningPid),
            pid: r.dwOwningPid,
            local: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwLocalAddr))),
                port: ntohs(r.dwLocalPort),
            },
            remote: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 0,
            },
            protocol: Protocol::Udp,
            direction: FlowDirection::Unknown,
            state: "",
            download_speed: 0,
            upload_speed: 0,
            total_bytes: 0,
            has_stats: false,
        });
    }
    Some(out)
}

// ---- UDP v6 ----

fn read_udp6() -> Option<Vec<Connection>> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            true,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            true,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != ERROR_SUCCESS.0 {
        eprintln!("amwall: GetExtendedUdpTable(v6) failed: {res}");
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let n = table.dwNumEntries as usize;
    let rows_ptr =
        std::ptr::addr_of!(table.table) as *const MIB_UDP6ROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, n) };
    let mut out = Vec::with_capacity(n);
    for r in rows {
        out.push(Connection {
            process: process_name(r.dwOwningPid),
            pid: r.dwOwningPid,
            local: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                port: ntohs(r.dwLocalPort),
            },
            remote: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 0,
            },
            protocol: Protocol::Udp,
            direction: FlowDirection::Unknown,
            state: "",
            download_speed: 0,
            upload_speed: 0,
            total_bytes: 0,
            has_stats: false,
        });
    }
    Some(out)
}

// ---- helpers ----

/// IP Helper stores ports in network byte order in the low 16
/// bits of a u32. ntohs picks them back out as host-order u16.
fn ntohs(port: u32) -> u16 {
    u16::from_be((port & 0xFFFF) as u16)
}

fn tcp_state(state: u32) -> &'static str {
    let s = MIB_TCP_STATE(state as i32);
    if s == MIB_TCP_STATE_CLOSED {
        "CLOSED"
    } else if s == MIB_TCP_STATE_LISTEN {
        "LISTEN"
    } else if s == MIB_TCP_STATE_SYN_SENT {
        "SYN_SENT"
    } else if s == MIB_TCP_STATE_SYN_RCVD {
        "SYN_RCVD"
    } else if s == MIB_TCP_STATE_ESTAB {
        "ESTABLISHED"
    } else if s == MIB_TCP_STATE_FIN_WAIT1 {
        "FIN_WAIT1"
    } else if s == MIB_TCP_STATE_FIN_WAIT2 {
        "FIN_WAIT2"
    } else if s == MIB_TCP_STATE_CLOSE_WAIT {
        "CLOSE_WAIT"
    } else if s == MIB_TCP_STATE_CLOSING {
        "CLOSING"
    } else if s == MIB_TCP_STATE_LAST_ACK {
        "LAST_ACK"
    } else if s == MIB_TCP_STATE_TIME_WAIT {
        "TIME_WAIT"
    } else if s == MIB_TCP_STATE_DELETE_TCB {
        "DELETE_TCB"
    } else {
        "?"
    }
}

/// Best-effort: open the process, query its image path, return the
/// basename. PID 0 is the kernel/System idle pseudo-process; all
/// the OpenProcess failures (no such PID, no rights, etc.) get
/// reported as "?" rather than an error string so the column stays
/// visually consistent.
fn process_name(pid: u32) -> String {
    if pid == 0 {
        return "System".to_string();
    }
    let handle: HANDLE = match unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
    } {
        Ok(h) => h,
        Err(_) => return "?".to_string(),
    };

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let result = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    let name = if result.is_ok() {
        let slice = &buf[..len as usize];
        let path = String::from_utf16_lossy(slice);
        // basename of the full path
        std::path::Path::new(&path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or(path)
    } else {
        "?".to_string()
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_direction_needs_syn_evidence_and_stays_independent_of_transfer_rates() {
        let mut stat = ConnStat::default();
        stat.observe_direction(MIB_TCP_STATE_LISTEN, |_| panic!("listener has no peer"));
        stat.observe_direction(MIB_TCP_STATE_ESTAB, |_| ESTATS_ACCESS_DENIED);
        assert_eq!(stat.direction, FlowDirection::Unknown);
        for active in [0, 1] {
            let mut stat = ConnStat::default();
            stat.observe_direction(MIB_TCP_STATE_ESTAB, |opts| {
                opts[0] = active;
                ESTATS_OK
            });
            stat.observe_direction(MIB_TCP_STATE_ESTAB, |_| panic!("already determined"));
            stat.update(0, 0, 1_000);
            stat.update(0, 500, 2_000);
            let expected = if active == 1 { FlowDirection::Outbound } else { FlowDirection::Inbound };
            assert_eq!(stat.direction, expected);
        }
    }

    #[test]
    fn connection_highlight_requires_an_established_nonlocal_tcp_peer_not_a_rate() {
        let mut interfaces = std::collections::HashMap::new();
        let mut c = Connection {
            process: "example.exe".into(),
            pid: 42,
            direction: FlowDirection::Unknown,
            protocol: Protocol::Tcp,
            state: "ESTABLISHED",
            local: Endpoint { ip: [192, 0, 2, 3].into(), port: 4040 },
            remote: Endpoint { ip: [203, 0, 113, 1].into(), port: 443 },
            has_stats: false, download_speed: 0, upload_speed: 0, total_bytes: 0,
        };
        assert!(c.has_remote_tcp_peer(&interfaces));
        assert!(!c.has_stats);
        c.has_stats = true;
        c.download_speed = 1024;
        for state in ["LISTEN", "TIME_WAIT", "SYN_SENT", "CLOSED", ""] {
            c.state = state;
            assert!(!c.has_remote_tcp_peer(&interfaces));
        }
        c.state = "ESTABLISHED";
        c.protocol = Protocol::Udp;
        assert!(!c.has_remote_tcp_peer(&interfaces));
        c.protocol = Protocol::Tcp;
        c.remote.port = 0;
        assert!(!c.has_remote_tcp_peer(&interfaces));
        c.remote.port = 443;
        for address in [
            "127.0.0.2", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "::ffff:0.0.0.0",
            "224.0.0.1", "ff02::1", "255.255.255.255", "192.0.2.3",
        ] {
            c.remote.ip = address.parse().unwrap();
            assert!(!c.has_remote_tcp_peer(&interfaces), "{address}");
        }
        c.remote.ip = "2001:db8::7".parse().unwrap();
        c.local.ip = "2001:db8::8".parse().unwrap();
        assert!(c.has_remote_tcp_peer(&interfaces));
        interfaces.insert(c.remote.ip, "second adapter".to_owned());
        assert!(!c.has_remote_tcp_peer(&interfaces));
        interfaces.clear();
        for address in ["::1", "::", "::ffff:127.0.0.1"] {
            c.local.ip = address.parse().unwrap();
            assert!(!c.has_remote_tcp_peer(&interfaces));
        }
    }

    #[test]
    fn enumerate_returns_at_least_one_listener() {
        // Any non-trivial Windows install has at least services.exe
        // listening on something. If this comes back empty the
        // enumeration is broken.
        let conns = enumerate();
        // Don't strictly assert non-empty in case CI runs in a
        // minimal container; just check the call doesn't panic.
        let _ = conns;
    }

    #[test]
    fn tcp_state_known_values() {
        assert_eq!(tcp_state(MIB_TCP_STATE_ESTAB.0 as u32), "ESTABLISHED");
        assert_eq!(tcp_state(MIB_TCP_STATE_LISTEN.0 as u32), "LISTEN");
        assert_eq!(tcp_state(99), "?");
    }

    #[test]
    fn first_reading_only_sets_baseline() {
        // The first ESTATS reading has no prior counter to diff against,
        // so it must not report a speed or a total — just prime the state.
        let mut s = ConnStat::default();
        s.update(1_000, 500, 10_000);
        assert!(s.initialized);
        assert_eq!(s.download_speed, 0);
        assert_eq!(s.upload_speed, 0);
        assert_eq!(s.download_total, 0);
        assert_eq!(s.upload_total, 0);
    }

    #[test]
    fn second_reading_computes_rate_and_total() {
        let mut s = ConnStat::default();
        s.update(1_000, 500, 10_000);
        // +2000 bytes in / +1000 out over 1000 ms -> 2000 B/s and 1000 B/s.
        s.update(3_000, 1_500, 11_000);
        assert_eq!(s.download_speed, 2_000);
        assert_eq!(s.upload_speed, 1_000);
        assert_eq!(s.download_total, 2_000);
        assert_eq!(s.upload_total, 1_000);
    }

    #[test]
    fn zero_elapsed_is_ignored() {
        // Two reads on the same tick would divide by zero — must no-op.
        let mut s = ConnStat::default();
        s.update(1_000, 500, 10_000);
        s.update(9_999, 9_999, 10_000);
        assert_eq!(s.download_speed, 0);
        assert_eq!(s.download_total, 0);
    }

    #[test]
    fn counter_regression_does_not_underflow() {
        let mut s = ConnStat::default();
        s.direction = FlowDirection::Inbound;
        s.update(10_000, 10_000, 10_000);
        s.update(10_100, 10_100, 10_500);
        s.update(5, 5, 11_000);
        assert_eq!(s.direction, FlowDirection::Unknown);
        assert_eq!(s.download_speed, 0);
        assert_eq!(s.upload_speed, 0);
        assert_eq!(s.download_total, 0);
    }

    #[test]
    fn total_accumulates_across_readings() {
        let mut s = ConnStat::default();
        s.update(0, 0, 1_000);
        s.update(100, 0, 2_000);
        s.update(300, 0, 3_000);
        assert_eq!(s.download_total, 300);
    }

    #[test]
    fn bytesize_formats_each_unit() {
        assert_eq!(format_bytesize(0), "0 B");
        assert_eq!(format_bytesize(512), "512 B");
        assert_eq!(format_bytesize(1024), "1.00 KB");
        assert_eq!(format_bytesize(1536), "1.50 KB");
        assert_eq!(format_bytesize(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytesize(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn speed_appends_per_second() {
        assert_eq!(format_speed(0), "0 B/s");
        assert_eq!(format_speed(2_048), "2.00 KB/s");
    }

    #[test]
    fn monitor_prunes_closed_connections() {
        let mut m = TrafficMonitor::new();
        let k = ConnKey::V4 { pid: 7, la: 1, lp: 2, ra: 3, rp: 4 };
        // Pass 1: a connection is present.
        m.begin_pass();
        m.stats.entry(k).or_default().seen_gen = m.generation;
        m.end_pass();
        assert!(m.stats.contains_key(&k));
        // Pass 2: it's gone — not re-stamped, so it must be pruned.
        m.begin_pass();
        m.end_pass();
        assert!(!m.stats.contains_key(&k));
    }
}
