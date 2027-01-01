//! Installation groups are a view of specific programs already in the profile.
//! A negative list stamp addresses a group, never a grantable file or directory.
use super::*;
use crate::gui::listview_groups::*;
use crate::profile::{App as Entry, AppKind, Profile};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub(super) struct Family {
    pub root: PathBuf,
    pub paths: Vec<PathBuf>,
    pub allowed: usize,
}

impl Family {
    pub fn mixed(&self) -> bool {
        self.allowed > 0 && self.allowed < self.paths.len()
    }

    pub fn traffic(&self, state: &WndState) -> Option<AppTraffic> {
        let traffic = state.app_traffic.borrow();
        let mut sum: Option<AppTraffic> = None;
        for path in &self.paths {
            if let Some(t) = traffic.get(&path_match_key(path)) {
                let total = sum.get_or_insert_with(AppTraffic::default);
                total.rate.merge(t.rate);
                total.has_local_proxy |= t.has_local_proxy;
                for adapter in &t.interfaces {
                    if !total.interfaces.contains(adapter) {
                        total.interfaces.push(adapter.clone());
                    }
                }
            }
        }
        sum
    }
}

pub(super) fn references(profile: &Profile) -> HashSet<String> {
    profile.custom_rules.iter().chain(&profile.system_rules).chain(&profile.blocklist_rules)
        .filter_map(|r| r.apps.as_deref())
        .chain(profile.rule_configs.iter().filter_map(|r| r.apps.as_deref()))
        .flat_map(|s| s.split('|')).map(str::trim).filter(|s| !s.is_empty())
        .map(|s| path_match_key(Path::new(s))).collect()
}

/// The same title can describe several executables. Use the file name when
/// it distinguishes them, and the location when even the file name matches.
pub(super) fn distinguish_names(rows: &mut [AppListRow<'_>], same_title: &[usize]) {
    let mut files = HashMap::<String, Vec<usize>>::new();
    for &i in same_title {
        files.entry(rows[i].executable.to_lowercase()).or_default().push(i);
    }
    for ids in files.values() {
        if let &[i] = ids.as_slice() {
            let row = &mut rows[i];
            row.metadata.name = format!("{} · {}", row.label(true), row.executable);
            continue;
        }
        let folders: Vec<_> = ids.iter().map(|&i| {
            let mut path = rows[i].app.resolved_path().into_owned();
            path.pop();
            path
        }).collect();
        let first = &rows[ids[0]].metadata;
        let root = first.family.as_ref().filter(|_| first.family_certificate.is_some()
            && ids.iter().all(|&i| rows[i].metadata.family == first.family
                && rows[i].metadata.family_certificate == first.family_certificate));
        let locations = root.and_then(|family| installation_folders(&family.root, &folders))
            .unwrap_or_else(|| distinct_folders(&folders));
        for (&i, location) in ids.iter().zip(locations) {
            let row = &mut rows[i];
            let name = row.label(true);
            row.metadata.name = if files.len() == 1 {
                format!("{name} · {location}")
            } else {
                format!("{name} · {} · {location}", row.executable)
            };
        }
    }
}

/// A file in the install directory is not necessarily a launcher. Describe
/// only its observed location, preserving the spelling of nested folders.
fn installation_folders(root: &Path, folders: &[PathBuf]) -> Option<Vec<String>> {
    let depth = root.components().count();
    folders.iter().map(|folder| {
        let mut parts = folder.components();
        let prefix: PathBuf = parts.by_ref().take(depth).collect();
        if !crate::package_identity::folded_eq(&prefix, root) { return None; }
        let relative = parts.as_path().to_str()?;
        Some(if relative.is_empty() {
            t!("group.install_folder").to_string()
        } else {
            t!("group.subfolder", path = relative).to_string()
        })
    }).collect()
}

/// Across installations, include enough parent folders to tell two paths
/// ending in the same directory (for example, two copies in "bin") apart.
fn distinct_folders(folders: &[PathBuf]) -> Vec<String> {
    let mut depth = 1;
    loop {
        let mut seen = HashSet::new();
        let mut longer = false;
        let labels = folders.iter().map(|dir| {
            let suffix = dir.ancestors().nth(depth)
                .and_then(|base| dir.strip_prefix(base).ok()).unwrap_or(dir);
            longer |= suffix != dir;
            let label = suffix.to_string_lossy();
            seen.insert(label.to_lowercase());
            label.into_owned()
        }).collect();
        if seen.len() == folders.len() || !longer { return labels; }
        depth += 1;
    }
}

/// Keep exceptional decisions visible. Searching always returns individual files
/// so a checkbox beside a search hit cannot act on hidden siblings.
pub(super) fn layout<'a>(
    state: &WndState,
    profile: &'a Profile,
    filter: &str,
    short: bool,
) -> (Vec<AppListRow<'a>>, Vec<Family>) {
    let references = references(profile);
    let mut standalone = Vec::new();
    let mut grouped = std::collections::BTreeMap::<PathBuf, Vec<AppListRow>>::new();
    for mut row in app_list_rows(state, profile, filter) {
        let app = row.app;
        let referenced = references.contains(&path_match_key(&app.path));
        row.group = if row.metadata.missing {
            GROUP_APP_MISSING
        } else {
            app_group_id_with(app, referenced)
        };
        if filter.is_empty() && !referenced && !app.is_undeletable && !app.is_silent && !app.review_change
            && !row.metadata.missing && app.timer == 0 && !crate::gui::apps_context_menu::is_system_host(app)
        {
            if let Some(family) = &row.metadata.family {
                grouped.entry(family.root.clone()).or_default().push(row);
                continue;
            }
        }
        standalone.push(row);
    }

    let mut families = Vec::new();
    let mut parent_names = HashMap::<String, Vec<usize>>::new();
    let mut children = HashMap::new();
    let expanded = state.expanded_families.borrow();
    for (root, mut rows) in grouped {
        let first = &rows[0].metadata;
        if rows.len() == 1 || first.family_certificate.is_none() || rows.iter().skip(1).any(|r| {
            r.metadata.family != first.family
                || r.metadata.family_certificate != first.family_certificate
                || !r.metadata.publisher.eq_ignore_ascii_case(&first.publisher)
        }) {
            standalone.append(&mut rows);
            continue;
        }
        let lead = rows.iter().min_by_key(|r| (
            r.app.path.parent() != Some(root.as_path()), r.executable.len(), r.source,
        )).unwrap();
        let family = Family {
            root: root.clone(),
            paths: rows.iter().map(|r| r.app.path.clone()).collect(),
            allowed: rows.iter().filter(|r| startup::checked(state, r.app)).count(),
        };
        let pending = rows.iter().any(|r| r.group == GROUP_APP_BLOCKED);
        let group = if pending { GROUP_APP_BLOCKED }
            else if family.mixed() { GROUP_APP_MIXED }
            else { lead.group };
        let mut parent = lead.clone();
        parent.source = !families.len();
        parent.group = group;
        parent.path = root.to_string_lossy().into_owned();
        parent.metadata.name = lead.metadata.family.as_ref().unwrap().name.clone();
        parent.total = family.traffic(state);
        if rows.iter().any(|r| r.metadata.kind != lead.metadata.kind) {
            parent.metadata.kind.clear();
        }
        if rows.iter().any(|r| r.metadata.version != lead.metadata.version) {
            parent.metadata.version.clear();
        }
        if expanded.contains(&root) {
            sort_app_rows(state, &mut rows, short);
            for row in &mut rows {
                row.child = true;
                row.group = group;
            }
            children.insert(parent.source, rows);
        }
        parent_names.entry(parent.metadata.name.to_lowercase()).or_default().push(standalone.len());
        standalone.push(parent);
        families.push(family);
    }
    // Two installations can have identical titles and component counts.
    for ids in parent_names.values().filter(|ids| ids.len() > 1) {
        let roots: Vec<_> = ids.iter().map(|&i| PathBuf::from(&standalone[i].path)).collect();
        for (&i, folder) in ids.iter().zip(distinct_folders(&roots)) {
            standalone[i].metadata.name.push_str(" · ");
            standalone[i].metadata.name.push_str(&folder);
        }
    }
    sort_app_rows(state, &mut standalone, short);
    let mut visible = Vec::with_capacity(standalone.len());
    for row in standalone {
        let stamp = row.source;
        visible.push(row);
        if let Some(mut rows) = children.remove(&stamp) {
            visible.append(&mut rows);
        }
    }
    (visible, families)
}

pub(super) fn caption(row: &AppListRow, short: bool, family: Option<&Family>, open: bool) -> String {
    let label = row.label(short);
    if let Some(family) = family {
        let marker = if open { '▾' } else { '▸' };
        let count = family.paths.len();
        let suffix = if family.mixed() || row.group == GROUP_APP_BLOCKED {
            t!("group.components", allowed = family.allowed, count = count).into_owned()
        } else {
            count.to_string()
        };
        format!("{marker} {label} ({suffix})")
    } else if row.app.review_change {
        format!("{} · {label}", t!("group.changed"))
    } else if row.child && !row.app.is_enabled {
        let key = if row.app.explicit_block { "action.block" } else { "group.undecided" };
        format!("{} · {label}", t!(key))
    } else {
        label.to_owned()
    }
}

fn at(state: &WndState, row: i32) -> Option<Family> {
    if row < 0 { return None; }
    let stamp = listview_item_param(state.listviews[0].get(), row)?;
    let index = usize::try_from(!stamp).ok()?;
    state.families.borrow().get(index).cloned()
}

fn item_rect(list: HWND, row: i32, part: u32) -> Option<RECT> {
    use windows::Win32::UI::Controls::LVM_GETITEMRECT;
    let mut area = RECT { left: part as i32, ..Default::default() };
    let result = unsafe { SendMessageW(list, LVM_GETITEMRECT,
        WPARAM(row as usize), LPARAM(&mut area as *mut _ as isize)) };
    (result.0 != 0).then_some(area)
}

fn hits_checkbox(list: HWND, point: windows::Win32::Foundation::POINT) -> bool {
    use windows::Win32::UI::Controls::{LVHITTESTINFO, LVHT_ONITEMSTATEICON, LVM_HITTEST};
    let mut hit = LVHITTESTINFO { pt: point, ..Default::default() };
    unsafe { SendMessageW(list, LVM_HITTEST, WPARAM(0), LPARAM(&mut hit as *mut _ as isize)); }
    hit.flags.0 & LVHT_ONITEMSTATEICON.0 != 0
}

/// A click on the disclosure arrow or a double click elsewhere opens the group.
/// A rapid second click on the arrow must not undo the first one. Native state
/// images have their own input path, including keyboard toggling with Space.
pub(super) fn click(state: &WndState, event: &NMITEMACTIVATE, double: bool) -> bool {
    use windows::Win32::UI::Controls::LVIR_LABEL;
    let list = state.listviews[0].get();
    let row = event.iItem;
    let point = event.ptAction;
    if row < 0 || hits_checkbox(list, point) { return true; }
    let arrow = event.iSubItem == 0 && item_rect(list, row, LVIR_LABEL).is_some_and(|label| {
        let width = scale_dpi(16, unsafe { GetDpiForWindow(list) });
        (label.left..label.right.min(label.left + width)).contains(&point.x)
            && (label.top..label.bottom).contains(&point.y)
    });
    if arrow && double { return at(state, row).is_some(); }
    (arrow || double) && toggle(state, row)
}

/// Keep the native checkbox in its unchecked state for a partial group.
/// The first click still means “allow the listed components” and goes through
/// the standard bulk confirmation. Draw just the dash over its actual hit area.
pub(super) fn paint_mixed(draw: &NMLVCUSTOMDRAW) {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::{COLOR_HIGHLIGHT, FillRect, GetSysColorBrush};
    use windows::Win32::UI::Controls::{
        ImageList_GetIconSize, LVIR_ICON, LVM_GETIMAGELIST, LVSIL_STATE,
    };
    let list = draw.nmcd.hdr.hwndFrom;
    let Some(icon) = item_rect(list, draw.nmcd.dwItemSpec as i32, LVIR_ICON) else { return };
    let images = HIMAGELIST(unsafe { SendMessageW(list, LVM_GETIMAGELIST,
        WPARAM(LVSIL_STATE as usize), LPARAM(0)) }.0);
    let (mut width, mut height) = (0, 0);
    if images.is_invalid()
        || !unsafe { ImageList_GetIconSize(images, Some(&mut width), Some(&mut height)) }.as_bool()
    {
        return;
    }
    // The ListView leaves a gap between the state image and the file icon.
    let gap = scale_dpi(4, unsafe { GetDpiForWindow(list) });
    let center = POINT { x: icon.left - gap - width / 2, y: (icon.top + icon.bottom) / 2 };
    if !hits_checkbox(list, center) { return; }
    let half = (width / 4).max(2);
    let thickness = (height / 8).max(2);
    let dash = RECT {
        left: center.x - half, right: center.x + half,
        top: center.y - thickness / 2, bottom: center.y + (thickness + 1) / 2,
    };
    unsafe { FillRect(draw.nmcd.hdc, &dash, GetSysColorBrush(COLOR_HIGHLIGHT)); }
}

pub(super) fn toggle(state: &WndState, row: i32) -> bool {
    let Some(group) = at(state, row) else { return false };
    {
        let mut expanded = state.expanded_families.borrow_mut();
        if !expanded.remove(&group.root) {
            expanded.insert(group.root);
        }
    }
    populate_apps_tab(state);
    true
}

pub(super) fn reveal(state: &WndState, path: &Path) {
    let root = state.families.borrow().iter()
        .find(|g| g.paths.iter().any(|p| p == path)).map(|g| g.root.clone());
    if let Some(root) = root {
        let changed = state.expanded_families.borrow_mut().insert(root);
        if changed { populate_apps_tab(state); }
    }
}

fn selection(state: &WndState, group: &Family) -> Option<AccessSelection> {
    let profile = state.app.profile.try_borrow().ok()?;
    let selection = AccessSelection::new(&profile, group.paths.iter().cloned());
    (selection.saved.len() == group.paths.len() && selection.hosts == 0
        && selection.paths.len() == group.paths.len()).then_some(selection)
}

pub(super) fn check(hwnd: HWND, state: &WndState, row: i32, enabled: bool) {
    let Some(group) = at(state, row) else { return };
    let image = if group.allowed == group.paths.len() { 2 } else { 1 };
    set_checkbox_image(&state.applying_checkbox, state.listviews[0].get(), row, image);
    if let Some(items) = selection(state, &group) {
        if items.approve(&state.app.profile, enabled, |s| confirm_access(hwnd, s)) {
            startup::stage(hwnd, state, &items, enabled, true);
        }
    }
}

pub(super) fn menu(hwnd: HWND, state: &WndState, row: i32) -> bool {
    let Some(group) = at(state, row) else { return false };
    let Some(items) = selection(state, &group) else { return true };
    let open = state.expanded_families.borrow().contains(&group.root);
    match crate::gui::apps_context_menu::show_family(hwnd, items.paths.len(), open) {
        Some(IDM_PROPERTIES) => {
            if let Some(current) = at(state, row) {
                if current.root == group.root { toggle(state, row); }
            }
        }
        Some(id @ (IDM_ALLOW | IDM_BLOCK)) => apply_access(hwnd, state, "", &items, id),
        _ => {}
    }
    true
}

fn removable(app: &Entry, refs: &HashSet<String>, pending: bool) -> bool {
    app.kind() == AppKind::File && !app.is_undeletable && app.timer == 0 && !pending
        && !crate::gui::apps_context_menu::is_system_host(app)
        && !refs.contains(&path_match_key(&app.path))
}

/// Only confirm paths that fit in the dialog. Recheck both the decision and the
/// filesystem after the modal loop, including drive and reparse-point checks.
fn missing_batch(state: &WndState) -> Vec<Entry> {
    let profile = state.app.profile.borrow();
    let mut refs = references(&profile);
    refs.extend(references(&state.app.internal_profile));
    let prompts = state.pending_prompts.borrow();
    let mut space = 1200usize;
    profile.apps.iter()
        .filter(|a| removable(a, &refs, prompts.contains_key(&a.path)))
        .filter(|a| crate::package_identity::definitely_missing(&a.resolved_path()))
        .filter(|a| {
            let path = a.path.to_string_lossy();
            let size = path.encode_utf16().count();
            if size > space || path.contains(['\r', '\n']) { return false; }
            space -= size;
            true
        })
        .take(10).cloned().collect()
}

pub(super) fn purge_missing(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    let batch = missing_batch(state);
    if batch.is_empty() {
        set_status_text(state.status.get(), 0, &t!("status.no_missing"));
        return;
    }
    let paths = batch.iter().map(|a| a.path.display().to_string()).collect::<Vec<_>>().join("\n");
    let body = wide(&format!("{}\n\n{paths}", t!("message.remove_missing", count = batch.len())));
    let title = wide(&t!("edit.purge_missing"));
    let answer = unsafe { MessageBoxW(hwnd, PCWSTR(body.as_ptr()), PCWSTR(title.as_ptr()),
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) };
    if answer != IDYES { return; }
    if missing_batch(state) != batch {
        set_status_text(state.status.get(), 0, &t!("status.missing_changed"));
        return;
    }
    let previous = state.app.profile.borrow().apps.clone();
    state.app.profile.borrow_mut().apps.retain(|a| !batch.contains(a));
    if !save_app_choices(state, previous) { return; }
    populate_apps_tab(state);
    on_tab_change(hwnd);
    if reinstall_filters_if_active(hwnd, state) {
        set_status_text(state.status.get(), 0, &t!("status.purged_apps", count = batch.len()));
    }
}
