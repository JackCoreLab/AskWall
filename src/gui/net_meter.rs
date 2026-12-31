// amwall — per-process network throughput meter (ETW).
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// TCP ESTATS (see `connections.rs`) only exposes per-connection TCP byte
// counters — so it misses UDP entirely, and a µTP/UDP torrent reads far
// below its real speed. This meter closes that gap the only way Windows
// allows: a real-time ETW trace of the `Microsoft-Windows-Kernel-Network`
// provider, which reports EVERY TCP and UDP datagram with the owning PID
// and byte count (the same source Task Manager / Resource Monitor use for
// their per-process network figures).
//
// Apps counts only traffic to or from other devices, by executable.
// Connections keeps raw per-socket traffic, preferring TCP ESTATS and
// using ETW only for uniquely matched rows.
//
// Requires elevation (a real-time trace session needs admin). When the
// session can't start, `start` returns `None` and callers fall back to
// blank speeds — exactly the ESTATS graceful-degradation path.

#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::connections::{Connection, Endpoint, FlowDirection, Protocol};
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, Mutex};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, ProcessTrace, StartTraceW, TRACE_LEVEL_VERBOSE,
    WNODE_FLAG_TRACED_GUID, CONTROLTRACE_HANDLE,
};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::core::{GUID, PCWSTR, PWSTR};

/// `Microsoft-Windows-Kernel-Network` provider.
const PROVIDER_GUID: GUID = GUID::from_u128(0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88);

/// Private real-time session name.
const SESSION_NAME: &str = "AskWall-netmeter";

// Kernel-Network data-event ids. Payload begins `{u32 pid, u32 size}`,
// then for IPv4 `{u32 daddr, u32 saddr, u16 dport, u16 sport}` and for
// IPv6 `{u8[16] daddr, u8[16] saddr, u16 dport, u16 sport}` — all in
// network byte order.
/// Received a datagram (download): TCP v4/v6 recv, UDP v4/v6 recv.
const RECV_IDS: [u16; 4] = [11, 27, 43, 59];
/// Sent a datagram (upload): TCP v4/v6 send, UDP v4/v6 send.
const SEND_IDS: [u16; 4] = [10, 26, 42, 58];
/// UDP (rather than TCP) data events.
const UDP_IDS: [u16; 4] = [42, 43, 58, 59];
/// IPv6 (rather than IPv4) data events — their addresses are 16 bytes,
/// so the port fields sit at a larger offset.
const V6_IDS: [u16; 4] = [26, 27, 58, 59];

/// UDP table rows have no peer. Real datagrams and TCP flows do, so a
/// single UDP binding can have several independent observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct EndpointKey {
    pid: u32,
    protocol: Protocol,
    local: SocketAddr,
    peer: Option<SocketAddr>,
}

impl EndpointKey {
    fn from_row(row: &Connection) -> Option<Self> {
        let peer = match row.protocol {
            Protocol::Tcp if row.remote.port == 0 || row.remote.ip.is_unspecified() => return None,
            Protocol::Tcp => Some(SocketAddr::new(row.remote.ip, row.remote.port)),
            Protocol::Udp => None,
        };
        Some(Self {
            pid: row.pid,
            protocol: row.protocol,
            local: SocketAddr::new(row.local.ip, row.local.port),
            peer,
        })
    }

    fn wildcard(self) -> Self {
        let ip = match self.local {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Self { local: SocketAddr::new(ip, self.local.port()), ..self }
    }
}

/// Incomplete events must never turn a partial sample into a local-only
/// label. Positive, confirmed network bytes still count in such a sample.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Scope {
    #[default]
    Idle,
    OnDevice,
    Network,
    Incomplete,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Traffic {
    pub download: u64,
    pub upload: u64,
    pub scope: Scope,
}

impl Traffic {
    pub(super) fn merge(&mut self, other: Self) {
        self.download = self.download.saturating_add(other.download);
        self.upload = self.upload.saturating_add(other.upload);
        self.scope = self.scope.max(other.scope);
    }

    pub(super) fn per_second(self, elapsed_ms: u64) -> Self {
        Self {
            download: self.download.saturating_mul(1000) / elapsed_ms,
            upload: self.upload.saturating_mul(1000) / elapsed_ms,
            ..self
        }
    }
}

/// A period may run much longer than two seconds while other tabs are open.
/// Bound transient socket churn independently of the process counters.
const MAX_ENDPOINTS: usize = 65_536;
// Keep at most the most active peers of one short sampling interval.
// The limit affects detail rows only, never process byte counters.
const MAX_RECENT: usize = 256;
const RECENT_INTERVAL_MS: u64 = 5_000;

#[derive(Default)]
struct Interval {
    // Snapshot installed at the start of this interval. No adapter queries
    // or process lookups are made by the ETW callback.
    local_ips: HashSet<IpAddr>,
    pids: HashMap<u32, Traffic>,
    endpoints: HashMap<EndpointKey, Traffic>,
}

#[derive(Default)]
struct Counters {
    interval: Mutex<Interval>,
}

impl Interval {
    fn scope(&self, local: IpAddr, remote: IpAddr) -> Scope {
        let (local, remote) = (local.to_canonical(), remote.to_canonical());
        if local.is_unspecified() || remote.is_unspecified() {
            return Scope::Incomplete;
        }
        if local == remote || (local.is_loopback() && remote.is_loopback()) {
            return Scope::OnDevice;
        }
        if self.local_ips.is_empty() || local.is_loopback() || remote.is_loopback() {
            return Scope::Incomplete;
        }
        if self.local_ips.contains(&remote) && self.local_ips.contains(&local) {
            Scope::OnDevice
        } else {
            Scope::Network
        }
    }

    fn record(&mut self, pid: u32, size: u64, kind: EventKind, data: &[u8]) {
        if size == 0 || pid == 0 {
            return;
        }
        let addresses = kind.addresses(data);
        // A single socket can talk to a local proxy and a LAN device in one tick.
        let scope = addresses.map_or(Scope::Incomplete, |(local, remote)| {
            self.scope(local.ip(), remote.ip())
        });
        let delta = Traffic {
            download: if kind.is_recv { size } else { 0 },
            upload: if kind.is_recv { 0 } else { size },
            scope,
        };
        let app = self.pids.entry(pid).or_default();
        if scope == Scope::Network {
            app.merge(delta);
        } else {
            app.scope = app.scope.max(scope);
        }
        // Per-connection details still include local traffic.
        let Some((local, remote)) = addresses else { return };
        if local.port() == 0 || local.ip().is_unspecified()
            || remote.port() == 0 || remote.ip().is_unspecified()
        {
            return;
        }
        let protocol = if kind.is_udp { Protocol::Udp } else { Protocol::Tcp };
        let key = EndpointKey { pid, protocol, local, peer: Some(remote) };
        if self.endpoints.len() < MAX_ENDPOINTS {
            self.endpoints.entry(key).or_default().merge(delta);
        } else if let Some(bytes) = self.endpoints.get_mut(&key) {
            bytes.merge(delta);
        }
    }
}

/// Keep bytes until all processes for an executable have been added.
/// Rounding each PID to B/s first loses low-volume concurrent transfers.
#[derive(Clone)]
pub(super) struct AppSample {
    pub bytes: HashMap<u32, Traffic>,
    pub elapsed_ms: u64,
}

#[derive(Default)]
struct Samples {
    last_tick: Option<u64>,
    totals: HashMap<EndpointKey, (u64, Traffic)>,
    recent: Vec<(EndpointKey, Traffic)>,
    cached: Option<AppSample>,
}

impl Samples {
    fn forget_reused(&mut self, counters: &Counters, pids: &HashSet<u32>) {
        if pids.is_empty() {
            return;
        }
        // A short-window refresh can still serve cached rates. Invalidate
        // those as well as undrained data from the two different owners.
        if let Some(sample) = &mut self.cached {
            sample.bytes.retain(|pid, _| !pids.contains(pid));
        }
        self.totals.retain(|key, _| !pids.contains(&key.pid));
        self.recent.retain(|(key, _)| !pids.contains(&key.pid));
        if let Ok(mut interval) = counters.interval.lock() {
            interval.pids.retain(|pid, _| !pids.contains(pid));
            interval.endpoints.retain(|key, _| !pids.contains(&key.pid));
        }
    }

    /// Swap the whole interval in one critical section. No callback can be
    /// lost between cloning a baseline and pruning the old counters.
    fn take(
        &mut self,
        counters: &Counters,
        now: u64,
        rows: &mut Vec<Connection>,
        local_ips: HashSet<IpAddr>,
    ) -> Option<AppSample> {
        // Rapid tab changes shouldn't split one ETW buffer into a spike
        // and a zero. After suspension a long average is no longer live.
        let mut current = counters.interval.lock().ok()?;
        let changed = current.local_ips != local_ips;
        if !changed && self.last_tick.is_some_and(|last| now.wrapping_sub(last) < 450) {
            drop(current);
            self.attach(rows, HashMap::new(), 0);
            return self.cached.clone();
        }
        let period = std::mem::replace(&mut *current, Interval { local_ips, ..Default::default() });
        drop(current);
        let elapsed = now.wrapping_sub(self.last_tick.replace(now)?);
        if elapsed > 35_000 || changed || period.local_ips.is_empty() {
            // Drop stale peer details and totals on VPN/adapter changes too.
            self.totals.clear();
            self.recent.clear();
            self.cached = None;
            return None;
        }
        self.attach(rows, period.endpoints, elapsed);
        let sample = AppSample { bytes: period.pids, elapsed_ms: elapsed };
        self.cached = Some(sample.clone());
        Some(sample)
    }

    fn attach(
        &mut self,
        rows: &mut Vec<Connection>,
        mut endpoints: HashMap<EndpointKey, Traffic>,
        elapsed: u64,
    ) {
        // None means multiple indistinguishable table rows. Count rows
        // already covered by ESTATS too, so a duplicate can't borrow them.
        let mut candidates = HashMap::new();
        for (idx, row) in rows.iter().enumerate() {
            if let Some(key) = EndpointKey::from_row(row) {
                candidates.entry(key).and_modify(|slot| *slot = None).or_insert(Some(idx));
            }
        }
        let mut totals = HashMap::new();
        for (&key, &idx) in &candidates {
            if key.protocol != Protocol::Tcp {
                continue;
            }
            // Consume matched events even for duplicate or ESTATS-covered
            // rows, so the same flow cannot reappear as recent activity.
            let delta = endpoints.remove(&key);
            let Some(idx) = idx else { continue };
            let row = &mut rows[idx];
            if row.has_stats {
                continue;
            }
            let old = self.totals.get(&key).copied();
            if old.is_none() && delta.is_none() {
                continue;
            }
            let delta = delta.unwrap_or_default();
            let (total, previous) = old.unwrap_or_default();
            let rate = if elapsed == 0 { previous } else { delta.per_second(elapsed) };
            row.download_speed = rate.download;
            row.upload_speed = rate.upload;
            row.total_bytes = total
                .saturating_add(delta.download)
                .saturating_add(delta.upload);
            row.has_stats = true;
            totals.insert(key, (row.total_bytes, rate));
        }
        // A closed socket must not contribute to a later port reuse.
        self.totals = totals;

        // Leftovers are observed UDP peers and TCP traffic missed by the
        // table snapshot. A click during a rapid refresh reuses this sample.
        if elapsed != 0 {
            self.recent.clear();
            if elapsed <= RECENT_INTERVAL_MS {
                let mut recent: Vec<_> = endpoints.into_iter().collect();
                if recent.len() > MAX_RECENT {
                    recent.select_nth_unstable_by_key(MAX_RECENT, |&(key, bytes)| {
                        (std::cmp::Reverse(bytes.download.saturating_add(bytes.upload)), key)
                    });
                    recent.truncate(MAX_RECENT);
                }
                recent.sort_unstable_by_key(|&(key, _)| key);
                self.recent.extend(recent);
            }
        }
        if self.recent.is_empty() {
            return;
        }
        let elapsed = if elapsed == 0 {
            let Some(sample) = &self.cached else { return };
            sample.elapsed_ms
        } else {
            elapsed
        };
        let owners: HashMap<_, _> = rows.iter().enumerate().map(|(i, c)| (c.pid, i)).collect();
        let mut expanded = HashSet::new();
        for &(key, bytes) in &self.recent {
            let Some(peer) = key.peer else { continue };
            let direction = if key.protocol == Protocol::Udp {
                let binding = EndpointKey { peer: None, ..key };
                match (candidates.get(&binding), candidates.get(&binding.wildcard())) {
                    (Some(&Some(i)), None) | (None, Some(&Some(i))) => {
                        // Replace the bound row with its observed peers.
                        // Never add the aggregate on top of their bytes.
                        expanded.insert(i);
                    }
                    (None, None) => {} // The binding has already disappeared.
                    _ => continue, // Ambiguous binding, leave the raw rows intact.
                }
                match (bytes.upload > 0, bytes.download > 0) {
                    (true, true) => FlowDirection::Both,
                    (true, false) => FlowDirection::Sent,
                    _ => FlowDirection::Received,
                }
            } else {
                if candidates.contains_key(&key) {
                    continue;
                }
                // TCP data events do not establish who initiated the connection.
                FlowDirection::Unknown
            };
            let process = owners.get(&key.pid)
                .map(|&i| rows[i].process.clone())
                .unwrap_or_else(|| format!("PID {}", key.pid));
            let rate = bytes.per_second(elapsed);
            rows.push(Connection {
                pid: key.pid,
                process,
                protocol: key.protocol,
                local: Endpoint { ip: key.local.ip(), port: key.local.port() },
                remote: Endpoint { ip: peer.ip(), port: peer.port() },
                direction,
                state: "RECENT",
                has_stats: true,
                download_speed: rate.download,
                upload_speed: rate.upload,
                total_bytes: bytes.download.saturating_add(bytes.upload),
            });
        }
        if !expanded.is_empty() {
            let mut index = 0;
            rows.retain(|_| {
                let keep = !expanded.contains(&index);
                index += 1;
                keep
            });
        }
    }
}

/// A running per-process network meter. Owns the trace session and the
/// consumer thread; stops both on drop.
pub struct NetMeter {
    counters: Arc<Counters>,
    /// Session handle from `StartTraceW`, as a raw u64 (the handle
    /// newtype isn't `Send`; we re-wrap it for the STOP call).
    session: u64,
    consumer: Option<std::thread::JoinHandle<()>>,
    samples: Samples,
}

/// What a Kernel-Network data-event id tells us, derived purely from the
/// id. Pulled out of the callback so the fragile bits — which ids we
/// meter, send-vs-recv, TCP-vs-UDP, and the payload offset of the LOCAL
/// port — are unit-testable (`classify_event_table`); a wrong offset here
/// would silently mis-key every UDP row and the gate triad couldn't see
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EventKind {
    /// True = a received datagram (download); false = sent (upload).
    is_recv: bool,
    /// True = UDP, false = TCP.
    is_udp: bool,
    /// Byte offset of the LOCAL port in the payload: the source port on a
    /// send, the destination port on a receive. IPv6's 16-byte addresses
    /// push it back vs IPv4. (Network byte order at that offset.)
    local_port_offset: usize,
}

/// Classify a data-event id, or `None` for ids we don't meter
/// (connect/disconnect/retransmit/... and everything non-network).
fn classify_event(id: u16) -> Option<EventKind> {
    let is_recv = RECV_IDS.contains(&id);
    let is_send = SEND_IDS.contains(&id);
    if !is_recv && !is_send {
        return None;
    }
    let is_v6 = V6_IDS.contains(&id);
    let local_port_offset = match (is_send, is_v6) {
        (true, false) => 18,  // sport, IPv4
        (true, true) => 42,   // sport, IPv6
        (false, false) => 16, // dport, IPv4
        (false, true) => 40,  // dport, IPv6
    };
    Some(EventKind { is_recv, is_udp: UDP_IDS.contains(&id), local_port_offset })
}

impl EventKind {
    fn addresses(self, data: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
        let ports = self.local_port_offset - if self.is_recv { 0 } else { 2 };
        let packet = data.get(..ports + 4)?;
        let (dst, src) = match ports {
            16 => (
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[8..12]).ok()?)),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
            ),
            40 => (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
            ),
            _ => return None,
        };
        let dst = SocketAddr::new(dst, u16::from_be_bytes([packet[ports], packet[ports + 1]]));
        let src = SocketAddr::new(src, u16::from_be_bytes([packet[ports + 2], packet[ports + 3]]));
        Some(if self.is_recv { (dst, src) } else { (src, dst) })
    }
}

/// The ETW real-time callback. Runs on the consumer thread for every
/// event the enabled provider emits. Adds the datagram's byte count to
/// its owning PID's and local endpoint's running totals. The owning PID
/// comes from the event PAYLOAD (`UserData[0..4]`), not
/// `EventHeader.ProcessId` — kernel network events are logged in
/// arbitrary thread context, so the header PID is unreliable; the payload
/// PID is the socket owner.
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = unsafe { &*record };
    if rec.EventHeader.ProviderId != PROVIDER_GUID {
        return;
    }
    let Some(kind) = classify_event(rec.EventHeader.EventDescriptor.Id) else {
        return;
    };
    if rec.UserData.is_null() || rec.UserDataLength < 8 {
        return;
    }
    if rec.UserContext.is_null() {
        return;
    }
    let data =
        unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize) };
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
    // System-idle / kernel PID 0 is noise for a per-app view.
    if pid == 0 {
        return;
    }
    let counters = unsafe { &*(rec.UserContext as *const Counters) };

    if let Ok(mut interval) = counters.interval.lock() {
        interval.record(pid, size, kind, data);
    }
}

/// Build a heap buffer holding an `EVENT_TRACE_PROPERTIES` followed by
/// space for the trailing logger-name string (which `StartTraceW` /
/// `ControlTraceW` copy in at `LoggerNameOffset`). Returns the buffer;
/// the caller sets the mode-specific fields.
fn make_properties_buffer() -> Vec<u8> {
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    // Room for the session name (and a would-be log-file name) as WCHARs.
    let total = props_size + 2 * (SESSION_NAME.len() + 1) * 2 + 16;
    let mut buf = vec![0u8; total];
    // SAFETY: buf is zeroed and large enough for the header.
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).Wnode.BufferSize = total as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1; // QPC timestamps
        (*props).LoggerNameOffset = props_size as u32;
    }
    buf
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

impl NetMeter {
    /// Start the trace session, enable the provider, and spawn the
    /// consumer thread. Returns `None` (with a note on stderr) if any
    /// step fails — most commonly because the process isn't elevated.
    pub fn start() -> Option<NetMeter> {
        let counters = Arc::new(Counters::default());
        let name_w = wide(SESSION_NAME);

        // Start (retrying once past a leftover session from a prior crash).
        let mut props = make_properties_buffer();
        set_realtime_mode(&mut props);
        let mut session = CONTROLTRACE_HANDLE::default();
        let mut rc = unsafe {
            StartTraceW(&mut session, PCWSTR(name_w.as_ptr()), props.as_mut_ptr() as *mut _)
        };
        if rc == ERROR_ALREADY_EXISTS {
            let mut stop = make_properties_buffer();
            unsafe {
                let _ = ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PCWSTR(name_w.as_ptr()),
                    stop.as_mut_ptr() as *mut _,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            props = make_properties_buffer();
            set_realtime_mode(&mut props);
            session = CONTROLTRACE_HANDLE::default();
            rc = unsafe {
                StartTraceW(&mut session, PCWSTR(name_w.as_ptr()), props.as_mut_ptr() as *mut _)
            };
        }
        if rc != ERROR_SUCCESS {
            eprintln!("AskWall: net meter StartTrace failed: {} (needs elevation)", rc.0);
            return None;
        }

        // Enable the Kernel-Network provider on the session (all keywords;
        // the callback filters by event id).
        let rc = unsafe {
            EnableTraceEx2(
                session,
                &PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_VERBOSE as u8,
                u64::MAX,
                0,
                0,
                None,
            )
        };
        if rc != ERROR_SUCCESS {
            eprintln!("AskWall: net meter EnableTraceEx2 failed: {}", rc.0);
            stop_session(session.Value, &name_w);
            return None;
        }

        // Consumer thread: OpenTrace + the blocking ProcessTrace loop.
        let acc = counters.clone();
        let consumer = match std::thread::Builder::new()
            .name("AskWall-netmeter".into())
            .spawn(move || run_consumer(acc))
        {
            Ok(h) => h,
            Err(_) => {
                stop_session(session.Value, &name_w);
                return None;
            }
        };

        Some(NetMeter {
            counters,
            session: session.Value,
            consumer: Some(consumer),
            samples: Samples::default(),
        })
    }

    /// First observation primes the baseline. One interval feeds both tabs.
    pub(super) fn sample(
        &mut self,
        rows: &mut Vec<Connection>,
        reused: &HashSet<u32>,
        interfaces: &HashMap<IpAddr, String>,
    ) -> Option<AppSample> {
        self.samples.forget_reused(&self.counters, reused);
        let local_ips = interfaces.keys().map(|ip| ip.to_canonical()).collect();
        let now = unsafe { GetTickCount64() };
        self.samples.take(&self.counters, now, rows, local_ips)
    }

    /// Standalone probe: attach endpoint stats to the supplied snapshot and
    /// return (PID, download B/s, upload B/s) for the same interval.
    pub fn sample_process_rates(
        &mut self,
        rows: &mut Vec<Connection>,
    ) -> Option<Vec<(u32, u64, u64)>> {
        let interfaces = super::connections::interface_names_by_ip();
        let sample = self.sample(rows, &HashSet::new(), &interfaces)?;
        let rates = sample.bytes.into_iter().map(|(pid, bytes)| {
            let rate = bytes.per_second(sample.elapsed_ms);
            (pid, rate.download, rate.upload)
        });
        Some(rates.collect())
    }
}

/// Set the real-time-logging fields on a freshly-built properties buffer.
fn set_realtime_mode(buf: &mut [u8]) {
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    }
}

/// Stop a session by handle + name. Idempotent enough for teardown.
fn stop_session(session_value: u64, name_w: &[u16]) {
    let mut stop = make_properties_buffer();
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: session_value },
            PCWSTR(name_w.as_ptr()),
            stop.as_mut_ptr() as *mut _,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Consumer thread body: open the real-time trace and pump events until
/// the session is stopped (which makes `ProcessTrace` return). Holds the
/// `Arc<Counters>` alive for the whole pump so the callback's
/// `UserContext` pointer stays valid.
fn run_consumer(acc: Arc<Counters>) {
    let mut name_w = wide(SESSION_NAME);
    // SAFETY: zeroed EVENT_TRACE_LOGFILEW is a valid "empty" consumer.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
    logfile.LoggerName = PWSTR(name_w.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(on_event);
    // The callback reads this back as EVENT_RECORD.UserContext.
    logfile.Context = Arc::as_ptr(&acc) as *mut c_void;

    let handle = unsafe { OpenTraceW(&mut logfile) };
    // INVALID_PROCESSTRACE_HANDLE is all-ones on 64-bit (and the low-32
    // all-ones form on 32-bit); either means OpenTrace failed.
    if handle.Value == u64::MAX || handle.Value == 0x0000_0000_ffff_ffff {
        eprintln!("AskWall: net meter OpenTrace failed");
        return;
    }
    // Blocks until the session stops; return value is best-effort.
    unsafe {
        let _ = ProcessTrace(&[handle], None, None);
        let _ = CloseTrace(handle);
    }
    // Keep the accumulator alive until the pump (and thus the callback)
    // has definitely stopped.
    drop(acc);
}

impl Drop for NetMeter {
    fn drop(&mut self) {
        // Stopping the session makes the consumer's ProcessTrace return.
        let name_w = wide(SESSION_NAME);
        stop_session(self.session, &name_w);
        if let Some(h) = self.consumer.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_ips() -> HashSet<IpAddr> {
        HashSet::from([[192, 0, 2, 1].into(), [10, 0, 0, 1].into()])
    }

    fn v4(id: u16, local: [u8; 4], peer: [u8; 4]) -> (EventKind, [u8; 20]) {
        let kind = classify_event(id).unwrap();
        let mut data = [0u8; 20];
        let (dst, src, dport, sport) = if kind.is_recv {
            (local, peer, 8080u16, 443u16)
        } else {
            (peer, local, 443u16, 8080u16)
        };
        data[8..12].copy_from_slice(&dst);
        data[12..16].copy_from_slice(&src);
        data[16..18].copy_from_slice(&dport.to_be_bytes());
        data[18..20].copy_from_slice(&sport.to_be_bytes());
        (kind, data)
    }

    fn row(pid: u32, protocol: Protocol, ip: [u8; 4]) -> Connection {
        Connection {
            pid,
            protocol,
            direction: FlowDirection::Unknown,
            process: String::new(),
            local: Endpoint { ip: ip.into(), port: 8080 },
            remote: Endpoint { ip: [192, 0, 2, 2].into(), port: 443 },
            state: "",
            download_speed: 0,
            upload_speed: 0,
            total_bytes: 0,
            has_stats: false,
        }
    }

    #[test]
    fn app_bytes_exclude_local_traffic_and_preserve_confirmed_network_bytes() {
        let mut interval = Interval { local_ips: local_ips(), ..Default::default() };
        let (send, local) = v4(10, [127, 0, 0, 1], [127, 0, 0, 2]);
        interval.record(7, 800, send, &local);
        let device = Traffic { scope: Scope::OnDevice, ..Default::default() };
        assert_eq!(interval.pids[&7], device);
        for peer in [[192, 0, 2, 1], [10, 0, 0, 1]] {
            let (kind, data) = v4(11, [192, 0, 2, 1], peer);
            interval.record(7, 100, kind, &data);
            assert_eq!(interval.pids[&7], device);
        }
        let (recv, lan) = v4(43, [10, 0, 0, 1], [10, 0, 0, 2]);
        interval.record(7, 500, recv, &lan);
        interval.record(7, 800, send, &local);
        assert_eq!(interval.pids[&7], Traffic { download: 500, upload: 0, scope: Scope::Network });
        interval.record(7, 600, recv, &lan[..8]);
        assert_eq!(interval.pids[&7], Traffic { download: 500, upload: 0, scope: Scope::Incomplete });
        for peer in [[0; 4], [127, 0, 0, 1]] {
            let (kind, data) = v4(42, [10, 0, 0, 1], peer);
            interval.record(8, 900, kind, &data);
            assert_eq!(interval.pids[&8], Traffic { scope: Scope::Incomplete, ..Default::default() });
        }
    }

    #[test]
    fn ipv6_and_mapped_ipv4_use_the_same_local_address_set() {
        let mut interval = Interval { local_ips: local_ips(), ..Default::default() };
        let nic: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let vpn: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        interval.local_ips.extend([IpAddr::V6(nic), IpAddr::V6(vpn)]);
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        for (local, peer, scope) in [
            (Ipv6Addr::LOCALHOST, Ipv4Addr::LOCALHOST.to_ipv6_mapped(), Scope::OnDevice),
            (mapped, Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped(), Scope::OnDevice),
            (nic, vpn, Scope::OnDevice),
            (nic, "2001:db8::2".parse().unwrap(), Scope::Network),
            (nic, Ipv6Addr::UNSPECIFIED, Scope::Incomplete),
        ] {
            let mut data = [0u8; 44];
            data[8..24].copy_from_slice(&local.octets());
            data[24..40].copy_from_slice(&peer.octets());
            data[40..42].copy_from_slice(&8080u16.to_be_bytes());
            data[42..44].copy_from_slice(&443u16.to_be_bytes());
            interval.record(9, 700, classify_event(59).unwrap(), &data);
            let bytes = interval.pids.remove(&9).unwrap();
            assert_eq!(bytes.scope, scope, "{local} <- {peer}");
            assert_eq!(bytes.download, if scope == Scope::Network { 700 } else { 0 });
        }
    }

    #[test]
    fn shared_udp_binding_keeps_local_bytes_only_in_connection_details() {
        let mut samples = Samples::default();
        let counters = Counters::default();
        let local = [192, 0, 2, 1];
        let mut rows = vec![row(7, Protocol::Udp, local)];
        assert!(samples.take(&counters, 0, &mut rows, local_ips()).is_none());
        for (id, peer, size) in [
            (42, [10, 0, 0, 1], 800), (43, [10, 0, 0, 1], 600),
            (42, [192, 0, 2, 2], 60), (43, [192, 0, 2, 2], 40),
        ] {
            let (kind, data) = v4(id, local, peer);
            counters.interval.lock().unwrap().record(7, size, kind, &data);
        }
        let sample = samples.take(&counters, 2_000, &mut rows, local_ips()).unwrap();
        assert_eq!(sample.bytes[&7], Traffic { download: 40, upload: 60, scope: Scope::Network });
        let rate = sample.bytes[&7].per_second(sample.elapsed_ms);
        assert_eq!((rate.download, rate.upload), (20, 30));
        assert_eq!(rows.len(), 2, "replace the binding without duplicating its traffic");
        assert_eq!(rows[0].remote.ip, IpAddr::from([10, 0, 0, 1]));
        assert_eq!((rows[0].download_speed, rows[0].upload_speed), (300, 400));
        assert_eq!(rows[0].total_bytes, 1_400);
        assert_eq!(rows[1].remote.ip, IpAddr::from([192, 0, 2, 2]));
        assert_eq!((rows[1].download_speed, rows[1].upload_speed), (20, 30));
        assert_eq!(rows[1].total_bytes, 100);
        assert!(rows.iter().all(|r| r.direction == FlowDirection::Both && r.state == "RECENT"));
    }

    #[test]
    fn adapter_changes_discard_cached_and_pending_app_bytes_even_on_fast_refresh() {
        let mut samples = Samples::default();
        let counters = Counters::default();
        let (send, data) = v4(42, [192, 0, 2, 1], [192, 0, 2, 2]);
        let emit = || counters.interval.lock().unwrap().record(7, 500, send, &data);
        let mut take = |tick, ips| samples.take(&counters, tick, &mut Vec::new(), ips);
        assert!(take(0, local_ips()).is_none());
        emit();
        assert_eq!(take(1_000, local_ips()).unwrap().bytes[&7].upload, 500);
        emit();
        let mut changed = local_ips();
        changed.insert([192, 0, 2, 2].into());
        assert!(take(1_100, changed.clone()).is_none());
        emit();
        assert!(take(1_200, changed.clone()).is_none());
        let sample = take(2_100, changed).unwrap();
        assert_eq!(sample.elapsed_ms, 1_000);
        assert_eq!(sample.bytes[&7], Traffic { scope: Scope::OnDevice, ..Default::default() });

        assert!(take(2_200, HashSet::new()).is_none());
        emit();
        assert!(take(3_200, HashSet::new()).is_none());
        emit();
        assert!(take(3_300, local_ips()).is_none());
        emit();
        assert!(take(3_400, local_ips()).is_none());
        let recovered = take(4_300, local_ips()).unwrap();
        assert_eq!(recovered.elapsed_ms, 1_000);
        assert_eq!(recovered.bytes[&7], Traffic { download: 0, upload: 500, scope: Scope::Network });
    }

    #[test]
    fn same_port_different_processes_peers_and_listeners_never_share_bytes() {
        let mut interval = Interval::default();
        let local = [192, 0, 2, 1];
        let (kind, data) = v4(11, local, [192, 0, 2, 2]);
        interval.record(10, 200, kind, &data);
        interval.record(20, 300, kind, &data);
        let tcp = row(10, Protocol::Tcp, local);
        let mut rows = vec![
            tcp.clone(), row(20, Protocol::Tcp, local), tcp.clone(), tcp,
            row(10, Protocol::Udp, local),
        ];
        rows[2].remote.ip = [192, 0, 2, 3].into();
        rows[3].remote.port = 0;
        Samples::default().attach(&mut rows, interval.endpoints, 2_000);
        assert_eq!((rows[0].download_speed, rows[1].download_speed), (100, 150));
        assert!(rows[2..].iter().all(|row| !row.has_stats));
    }

    #[test]
    fn fast_refresh_does_not_consume_bytes_and_resume_drops_stale_intervals() {
        let mut samples = Samples::default();
        let counters = Counters::default();
        let (send, data) = v4(42, [192, 0, 2, 1], [192, 0, 2, 2]);
        let emit = || counters.interval.lock().unwrap().record(7, 500, send, &data);
        let mut take = |tick| samples.take(&counters, tick, &mut Vec::new(), local_ips());
        let upload = |sample: AppSample| sample.bytes[&7].per_second(sample.elapsed_ms).upload;
        assert!(take(0).is_none());
        emit();
        assert!(take(100).is_none());
        assert_eq!(upload(take(500).unwrap()), 1_000);
        emit();
        assert_eq!(upload(take(650).unwrap()), 1_000);
        assert_eq!(upload(take(1_500).unwrap()), 500);
        emit();
        assert!(take(39_000).is_none());
        assert!(take(41_000).unwrap().bytes.is_empty());
        emit();
        assert_eq!(upload(take(43_000).unwrap()), 250);
    }

    #[test]
    fn pid_reuse_discards_history_and_inflight_bytes_for_only_that_owner() {
        let mut samples = Samples::default();
        let counters = Counters::default();
        let local = [192, 0, 2, 1];
        let (kind, data) = v4(42, local, [192, 0, 2, 2]);
        let emit = || {
            let mut interval = counters.interval.lock().unwrap();
            interval.record(7, 500, kind, &data);
            interval.record(8, 900, kind, &data);
        };
        let blank = vec![row(7, Protocol::Udp, local), row(8, Protocol::Udp, local)];
        assert!(samples.take(&counters, 0, &mut Vec::new(), local_ips()).is_none());
        emit();
        let mut first = blank.clone();
        assert!(samples.take(&counters, 1_000, &mut first, local_ips()).is_some());
        assert!(first.iter().all(|r| r.has_stats));
        emit();
        samples.forget_reused(&counters, &HashSet::from([7]));
        for tick in [1_200, 2_000] {
            let mut current = blank.clone();
            let sample = samples.take(&counters, tick, &mut current, local_ips()).unwrap();
            assert!(!sample.bytes.contains_key(&7));
            assert!(!current[0].has_stats);
            assert_eq!(sample.bytes[&8].per_second(sample.elapsed_ms).upload, 900);
            assert_eq!(current[1].upload_speed, 900);
        }
    }

    #[test]
    fn udp_requires_unique_binding_and_forgets_closed_rows() {
        let mut samples = Samples::default();
        let local = [192, 0, 2, 1];
        let (send, data) = v4(42, local, [192, 0, 2, 2]);
        let mut interval = Interval::default();
        interval.record(7, 300, send, &data);
        let wildcard = row(7, Protocol::Udp, [0; 4]);
        let exact = row(7, Protocol::Udp, local);
        let mut ambiguous = vec![wildcard.clone(), exact.clone()];
        samples.attach(&mut ambiguous, interval.endpoints.clone(), 1_000);
        assert!(ambiguous.iter().all(|row| !row.has_stats));
        let mut duplicate = vec![exact.clone(), exact];
        samples.attach(&mut duplicate, interval.endpoints.clone(), 1_000);
        assert!(duplicate.iter().all(|row| !row.has_stats));
        let mut sole = vec![wildcard.clone()];
        samples.attach(&mut sole, interval.endpoints, 1_000);
        assert_eq!(sole[0].upload_speed, 300);
        samples.attach(&mut Vec::new(), HashMap::new(), 1_000);
        let mut reused = vec![wildcard];
        samples.attach(&mut reused, HashMap::new(), 1_000);
        assert!(!reused[0].has_stats);
    }

    #[test]
    fn short_tcp_is_transient_and_never_guesses_an_initiator_or_supports_close() {
        let counters = Counters::default();
        let mut samples = Samples::default();
        samples.take(&counters, 0, &mut Vec::new(), local_ips());
        let local = [192, 0, 2, 1];
        let (kind, data) = v4(10, local, [192, 0, 2, 2]);
        counters.interval.lock().unwrap().record(7, 500, kind, &data);
        for tick in [2_000, 2_100] {
            let mut rows = Vec::new();
            samples.take(&counters, tick, &mut rows, local_ips());
            assert_eq!(rows.len(), 1);
            let c = &rows[0];
            assert_eq!(c.state, "RECENT");
            assert_eq!(c.process, "PID 7");
            assert_eq!(c.direction, FlowDirection::Unknown);
            assert_eq!(c.upload_speed, 250);
            assert!(!c.is_closable());
        }
        let mut live = vec![row(7, Protocol::Tcp, local)];
        samples.take(&counters, 2_200, &mut live, local_ips());
        assert_eq!(live.len(), 1, "a socket visible again must not gain a duplicate");
        let mut idle = Vec::new();
        samples.take(&counters, 4_000, &mut idle, local_ips());
        assert!(idle.is_empty());
    }

    #[test]
    fn udp_datagrams_show_the_actual_peer_and_direction_even_if_speed_rounds_to_zero() {
        let mut interval = Interval::default();
        for (id, peer) in [(42, 2), (43, 3)] {
            let (kind, data) = v4(id, [192, 0, 2, 1], [192, 0, 2, peer]);
            interval.record(9, 1, kind, &data);
        }
        let mut rows = vec![row(9, Protocol::Udp, [0; 4])];
        Samples::default().attach(&mut rows, interval.endpoints, 2_000);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].direction, FlowDirection::Sent);
        assert_eq!(rows[1].direction, FlowDirection::Received);
        assert!(rows.iter().all(|c| c.remote.port == 443 && c.total_bytes == 1));
        assert!(rows.iter().all(|c| c.download_speed == 0 && c.upload_speed == 0));
    }

    #[test]
    fn estats_rows_do_not_duplicate_etw_and_recent_details_are_bounded() {
        let mut interval = Interval { local_ips: local_ips(), ..Default::default() };
        let local = [192, 0, 2, 1];
        let (kind, data) = v4(11, local, [192, 0, 2, 2]);
        interval.record(7, 500, kind, &data);
        let mut rows = vec![row(7, Protocol::Tcp, local)];
        rows[0].has_stats = true;
        rows[0].download_speed = 100;
        Samples::default().attach(&mut rows, interval.endpoints, 1_000);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].download_speed, 100);
        let mut flood = Interval { local_ips: local_ips(), ..Default::default() };
        let (kind, mut data) = v4(42, local, [192, 0, 2, 2]);
        for port in 1..=MAX_RECENT + 10 {
            data[16..18].copy_from_slice(&(port as u16).to_be_bytes());
            flood.record(7, 10, kind, &data);
        }
        assert_eq!(flood.pids[&7].upload, (MAX_RECENT as u64 + 10) * 10);
        rows.clear();
        Samples::default().attach(&mut rows, flood.endpoints.clone(), RECENT_INTERVAL_MS + 1);
        assert!(rows.is_empty());
        Samples::default().attach(&mut rows, flood.endpoints, 1_000);
        assert_eq!(rows.len(), MAX_RECENT);
    }

    /// Pin the full id → (direction, protocol, local-port offset) table.
    /// These offsets are read straight out of raw ETW payloads, so a
    /// silent drift would mis-key every row with no compile-time warning.
    #[test]
    fn classify_event_table() {
        // (id, is_recv, is_udp, local_port_offset)
        let cases = [
            (10u16, false, false, 18), // TCP v4 send  -> sport @18
            (11, true, false, 16),     // TCP v4 recv  -> dport @16
            (26, false, false, 42),    // TCP v6 send  -> sport @42
            (27, true, false, 40),     // TCP v6 recv  -> dport @40
            (42, false, true, 18),     // UDP v4 send  -> sport @18
            (43, true, true, 16),      // UDP v4 recv  -> dport @16
            (58, false, true, 42),     // UDP v6 send  -> sport @42
            (59, true, true, 40),      // UDP v6 recv  -> dport @40
        ];
        for (id, is_recv, is_udp, off) in cases {
            assert_eq!(
                classify_event(id),
                Some(EventKind { is_recv, is_udp, local_port_offset: off }),
                "id {id}"
            );
        }
    }

    #[test]
    fn classify_event_ignores_non_data_events() {
        // connect(12)/disconnect(13)/retransmit(14)/accept(15) and any
        // unrelated id carry no metered payload -> None.
        for id in [0u16, 12, 13, 14, 15, 28, 99, 1000] {
            assert_eq!(classify_event(id), None, "id {id} should not be metered");
        }
    }

    #[test]
    fn recv_and_send_ids_are_disjoint() {
        // An id is never both a send and a receive, so direction is
        // unambiguous.
        for id in super::RECV_IDS {
            assert!(!super::SEND_IDS.contains(&id));
        }
    }
}
