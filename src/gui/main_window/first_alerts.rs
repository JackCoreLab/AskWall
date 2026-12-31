//! Match only requests that arrived together. A folder or publisher label
//! alone can never widen a prompt or a saved permission.
use super::{WndState, PendingPrompt, should_show_connect_prompt};
use crate::gui::{app_metadata::{AppFamily, Inventory}, connect_dialog as dialog, trusted_update};
use std::{path::{Path, PathBuf}, time::{Duration, Instant}};
use windows::Win32::Foundation::HWND;

const WINDOW: Duration = Duration::from_millis(350);

pub(super) struct Request {
    id: u64,
    parent: isize,
    path: PathBuf,
    individual: bool,
}

fn deadline(state: &WndState) -> Option<Instant> {
    state.pending_prompts.borrow().values().filter_map(|p| p.queued_at)
        .min().map(|start| start + WINDOW)
}

pub(super) fn due(state: &WndState) -> bool {
    deadline(state).is_some_and(|end| end <= Instant::now())
}

pub(super) fn requests(state: &WndState) -> Vec<Request> {
    let Some(end) = deadline(state).filter(|end| *end <= Instant::now()) else {
        return Vec::new();
    };
    // Use arrival times, even when the worker was busy with a previous scan.
    let mut batch: Vec<_> = state.pending_prompts.borrow().values()
        .filter(|p| p.queued_at.is_some_and(|time| time <= end))
        .map(|p| Request {
            id: p.id, parent: p.parent.0, path: p.app.path.clone(),
            individual: p.app.review_change || p.app.is_undeletable
                || crate::gui::apps_context_menu::is_system_host(&p.app),
        }).collect();
    batch.sort_by_key(|r| r.id);
    batch.truncate(20);
    batch
}

#[derive(PartialEq, Eq)]
struct Key {
    family: AppFamily,
    certificate: String,
}

pub(super) struct Ready {
    request: Request,
    identity: dialog::IdentityUpdate,
    hash: Option<String>,
    group: Option<(Key, String)>,
}

fn component(path: &Path, family: &AppFamily) -> bool {
    let Some(folder) = family.root.file_name().and_then(|s| s.to_str()) else { return false };
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { return false };
    let prefix = folder.to_lowercase();
    let stem = stem.to_lowercase();
    // Keep unrelated standalone tools, backups and staging files separate.
    if prefix.chars().count() < 3 || !stem.starts_with(&prefix)
        || crate::package_identity::drive_path(path).is_none() {
        return false;
    }
    let depth = family.root.components().count();
    let root: PathBuf = path.components().take(depth).collect();
    crate::package_identity::folded_eq(&family.root, &root)
        && !path.components().skip(depth).any(|part| matches!(
            part.as_os_str().to_string_lossy().to_ascii_lowercase().as_str(),
            "bak" | "backup" | "temp" | "tmp" | "staging" | "cache" | "tools"
        ))
}

pub(super) fn prepare(index: &Inventory, batch: Vec<Request>, show_signer: bool) -> Vec<Ready> {
    let multiple = batch.len() > 1;
    batch.into_iter().map(|request| {
        let path = crate::profile::App::resolve(&request.path);
        let info = index.lookup(&path);
        let family = info.family.filter(|f| multiple && !request.individual
            && component(&request.path, f));
        let sample = trusted_update::prompt_sample(&path, show_signer || family.is_some());
        let signer = sample.as_ref().and_then(|s| s.signer.as_ref());
        let label = signer.filter(|_| show_signer).map(|(_, name)| name.as_str());
        let group = family.zip(signer).map(|(family, (certificate, _))|
            (Key { family, certificate: certificate.clone() }, label.unwrap_or_default().to_owned()));
        let identity = dialog::prepare_identity(HWND(request.parent), request.id, &request.path,
            &info.name, &info.publisher, label, index);
        Ready { request, identity, group, hash: sample.map(|s| s.hash) }
    }).collect()
}

fn same_group(left: Option<&Key>, right: Option<&Key>) -> bool {
    matches!((left, right), (Some(a), Some(b)) if a == b)
}

fn item(p: &PendingPrompt) -> dialog::GroupItem {
    dialog::GroupItem { path: p.app.path.clone(), id: p.id, remote: p.remote.clone() }
}

pub(super) fn present(state: &WndState, mut ready: Vec<Ready>) {
    let settings = state.app.settings.borrow();
    let notify = state.filters_active() && settings.enable_notifications
        && !(settings.notification_fullscreen_silent && super::is_user_in_fullscreen());
    let mut sound = settings.notification_sound;
    drop(settings);
    let profile = state.app.profile.borrow();
    let mut pending = state.pending_prompts.borrow_mut();
    ready.retain(|r| {
        let Some(p) = pending.get(&r.request.path) else { return false };
        if r.request.id != p.id || p.queued_at.is_none() { return false; }
        if !notify || !profile.apps.iter().any(|a|
            crate::gui::prompt_checks::decision_unchanged(a, &p.app)
                && should_show_connect_prompt(a, false))
        {
            pending.remove(&r.request.path);
            return false;
        }
        true
    });
    drop(profile);
    while !ready.is_empty() {
        let first = ready.remove(0);
        let parent = HWND(first.request.parent);
        let mut items = vec![item(&pending[&first.request.path])];
        if let Some((key, publisher)) = &first.group {
            for r in &ready {
                if same_group(Some(key), r.group.as_ref().map(|group| &group.0)) {
                    items.push(item(&pending[&r.request.path]));
                    if items.len() == dialog::MAX_GROUP_ITEMS { break; }
                }
            }
            if items.len() > 1 && dialog::show_group(parent, &key.family.name, publisher,
                &key.family.root, items.clone())
            {
                let mut mark = |r: &Ready| {
                    let p = pending.get_mut(&r.request.path).unwrap();
                    p.queued_at = None;
                    p.displayed_hash = r.hash.clone();
                    p.sound = std::mem::take(&mut sound);
                };
                mark(&first);
                ready.retain(|r| {
                    let included = items.iter().any(|i| i.id == r.request.id);
                    if included { mark(r); }
                    !included
                });
                dialog::update_identity(first.identity);
                continue;
            }
        }
        let path = &first.request.path;
        let p = pending.get_mut(path).unwrap();
        if dialog::show_async(parent, path, &p.remote, p.app.review_change, p.id) {
            p.queued_at = None;
            p.displayed_hash = first.hash;
            p.sound = std::mem::take(&mut sound);
            dialog::update_identity(first.identity);
        } else {
            pending.remove(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_both_verified_certificate_and_installation() {
        let key = |path: &str, signer: &str| Key {
            family: AppFamily { root: path.into(), name: "Editor".into() },
            certificate: signer.into(),
        };
        let a = key(r"C:\Apps\Editor", "leaf-one");
        let b = key(r"D:\Apps\Editor", "leaf-one");
        let c = key(r"C:\Apps\Editor", "leaf-two");
        assert!(same_group(Some(&a), Some(&a)));
        assert!(!same_group(Some(&a), Some(&b)));
        assert!(!same_group(Some(&a), Some(&c)));
        assert!(!same_group(None, None));
        assert!(!same_group(None, Some(&a)));
        for path in [r"C:\Apps\Editor\Editor.exe", r"c:\apps\editor\bin\editorserver.exe"] {
            assert!(component(Path::new(path), &a.family));
        }
        for path in [r"C:\Apps\Editor\aria2c.exe", r"C:\Apps\Editor\bak\Editor.exe",
            r"C:\Apps\Editor2\Editor.exe", r"C:\Apps\Editor\tools\Editor.exe"] {
            assert!(!component(Path::new(path), &a.family));
        }
    }
}
