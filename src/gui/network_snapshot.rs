//! IP Helper, adapter and process queries belong off the window message thread.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

use super::connections::{self, Connection, TrafficMonitor};
use super::snapshot_worker::SnapshotWorker;

pub(super) const READY: u32 = WM_APP + 31;

#[derive(Default)]
pub(super) struct NetworkSnapshot {
    pub connections: Vec<Connection>,
    pub interfaces: HashMap<IpAddr, String>,
    pub process_paths: HashMap<u32, String>,
    /// ETW byte sample attached on the UI thread exactly once when this
    /// snapshot arrives. Sorting/repainting must not advance baselines.
    pub app_sample: Option<super::net_meter::AppSample>,
    pub uncertain_paths: HashSet<String>,
}

impl NetworkSnapshot {
    /// An observed path change proves PID reuse. A stable path cannot
    /// distinguish a restart of the same executable within one interval.
    pub fn reused_pids(&mut self, previous: &Self) -> HashSet<u32> {
        let mut reused = HashSet::new();
        for (&pid, path) in &self.process_paths {
            if previous.process_paths.get(&pid).is_some_and(|old| old != path) {
                reused.insert(pid);
                self.uncertain_paths.insert(path.clone());
            }
        }
        reused
    }
}

pub(super) fn start(hwnd: HWND) -> SnapshotWorker<NetworkSnapshot> {
    let raw = hwnd.0;
    let mut monitor = TrafficMonitor::new();
    SnapshotWorker::new(
        move || {
            let connections = connections::enumerate_with_traffic(&mut monitor);
            let interfaces = connections::interface_names_by_ip();
            let mut paths = HashMap::new();
            for connection in &connections {
                paths.entry(connection.pid).or_insert_with(|| {
                    connections::process_full_path(connection.pid)
                        .map(|path| path.to_string_lossy().to_ascii_lowercase())
                });
            }
            NetworkSnapshot {
                connections,
                interfaces,
                process_paths: paths
                    .into_iter()
                    .filter_map(|(pid, path)| path.map(|path| (pid, path)))
                    .collect(),
                app_sample: None,
                uncertain_paths: HashSet::new(),
            }
        },
        move || unsafe {
            let _ = PostMessageW(HWND(raw), READY, WPARAM(0), LPARAM(0));
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_with_changed_path_is_uncertain_without_affecting_other_processes() {
        let mut old = NetworkSnapshot::default();
        old.process_paths.insert(1, "a.exe".into());
        old.process_paths.insert(2, "b.exe".into());
        let mut current = NetworkSnapshot::default();
        current.process_paths.insert(1, "c.exe".into());
        current.process_paths.insert(2, "b.exe".into());
        current.process_paths.insert(3, "d.exe".into());
        assert_eq!(current.reused_pids(&old), HashSet::from([1]));
        assert_eq!(current.uncertain_paths, HashSet::from(["c.exe".to_owned()]));
    }
}
