# AskWall V1.0.0 user guide

[Illustrated overview](https://github.com/JackCoreLab/AskWall) · [简体中文](https://github.com/JackCoreLab/AskWall/blob/main/docs/guide.zh-CN.md)

## Getting started

The standalone EXE stores settings in `%APPDATA%\AskWall`. For portable mode, extract the entire ZIP into its own writable folder and run `AskWall.exe`. Keep the empty `AskWall.ini` beside it to enable portable mode and store your settings. Portable mode changes where your settings live. Enabling protection still changes system network filtering.

Run AskWall as administrator to manage protection and receive connection requests. If you're working remotely, make sure you have another way to access the PC before enabling protection.

At startup, you can switch alerts on or off, turn off protection or change app checkboxes right away.

- **Protection on** — When you uncheck an app or temporary access expires, AskWall immediately requests a rule update for that app. New permissions wait only for the selected files to be checked. If you check a group, its permissions take effect together. The status bar indicates when a selection is pending. Existing rules stay in effect until the update succeeds.
- **Protection off** — Checking or unchecking an app only saves your choice. When you turn on protection, AskWall checks the apps that need access, then applies the rules together. Click **Cancel activation** while you wait to cancel the request. AskWall shows protection as on only after the rules are installed.

If a required check cannot be completed, AskWall leaves protection off or skips rebuilding the rules. Existing rules stay in effect. The exception for ordinary apps confirmed missing is described under **Missing files** below.

Closing the window keeps AskWall running in the tray. Exiting completely cancels selections still awaiting verification and any pending request to turn on protection manually. You can edit rules and respond to new connection requests after the startup check.

Both editions use `AskWall.exe`. Open **Help → About** to check the version or select **GitHub** to visit the project.

## Decisions and protection

The dot in the AskWall icon represents an app inside a network boundary. The window and tray icons are orange when protection is on and gray when it is off. Check the toolbar label or tray tooltip if Windows cannot verify the protection state.

With protection and network alerts on, AskWall prompts once when it first blocks an eligible connection from a new app. Choose **Allow** or **Block** to save your decision. You can change it later in **Apps**. While AskWall is running, blocking resumes when temporary access expires. More specific rules and system policies may still restrict access.

Closing the prompt without deciding leaves the current rules in effect. It neither grants access nor triggers repeat alerts. Find the app in **Apps → Pending** to allow or block it later. Connection prompts appear without stealing focus. Click a prompt to bring it forward. The path starts unselected and can be selected and copied.

When several components of one installation connect together, AskWall can show up to five files in one prompt if they share a verified signing certificate. Review each relative path and destination. **Allow** and **Block** apply only to the checked files. Unchecked files stay pending. Standalone tools, unverified components and changed files requiring review are handled individually.

Click **Refresh** on the toolbar or press F5 to refresh only the current view without dismissing pending connection prompts, rereading the profile or reinstalling filters. **File → Reload profile** reads the profile from disk. Once it passes validation, AskWall cancels pending prompts and reinstalls the filters if protection is on.

When protection is off, groups such as **Saved · Block** show saved choices. AskWall’s app rules are inactive. If the toolbar says **Protection unverified**, choose **Check protection status** from the tray menu. Until the check succeeds, group labels cannot tell you whether traffic is being allowed or blocked.

Press Alt or F10 to focus the menu bar. It contains **File**, **Edit**, **View** and **Help**. Use **View** to change the layout, icon size or font, or to toggle the search bar, automatic column sizing and short names.

## Settings and logs

Choose **Settings** on the toolbar or in the tray menu, or press Ctrl+P. All three open the same window with six categories in the sidebar — **General**, **Appearance**, **Network rules**, **Blocklist**, **Notifications** and **Logs**.

By default, AskWall enables network alerts, silences them in full screen, enables single-click tray access and shows the publisher from a verified signature. In-app and file logging are both off by default.

- **General → Start at sign-in** is off by default. Turn it on to start AskWall in the system tray when you sign in to Windows. If the tray is unavailable, the main window opens. Running `AskWall.exe` manually opens the main window or brings the existing window to the front. You may still see a permission prompt or first-time setup.
- If **Start at sign-in** is already on and the main window still opens at sign-in, exit AskWall completely from the tray, then run `AskWall.exe` manually once from its original location. AskWall adds the sign-in argument only if the entry contains just the full path to that executable.
- The display language in **General** follows Windows by default. You can also select one of nine languages. Saving a language change restarts AskWall.
- **General** has two independent exit confirmations. While temporary access is active, only the setting for active timers applies. Otherwise, only the regular exit setting applies.
- When protection is on and AskWall asks you to confirm exit, **Stay in tray** is selected by default if the tray is available. AskWall keeps running in the background. First-connection prompts still require enabled alerts, the necessary permissions and an eligible connection.
- Choosing **Exit completely** while protection is on leaves existing network rules in effect and stops first-connection alerts. Temporary access may last past its deadline until you start AskWall again. If protection could not be verified, existing rules may still apply.
- Check a regular app to allow it directly. Ctrl-click individual rows, Shift-click a range or use **Edit → Select all** (Ctrl+A). Right-click the selection to see the count. AskWall asks once before allowing multiple items. Blocking the selection takes effect immediately.
- Click the tray icon once to show or hide the main window. Turn off single-click access in **General** to use a double-click instead.
- **Appearance** lets you follow Windows (the default) or choose a light or dark theme. The settings window previews changes. Cancel leaves the main window unchanged.
- **Check apps for digital signatures** under **Network rules** controls whether AskWall shows the signer. A verified signature does not grant network access.
- **Network alerts** in **Settings → Notifications**, the toolbar and the tray menu control the same setting. Turning it off dims related options and leaves network rules unchanged.
- By default, AskWall skips prompts for connections it identifies as blocked by the **Blocklist** or **Custom rules**. These exclusions leave app discovery and network permissions unchanged. They do not apply when AskWall cannot identify the source rule.
- If alerts were off, muted in full screen or excluded, you can still decide in **Apps**. Restoring alerts does not immediately show missed prompts. A pending app that has never shown a prompt can trigger its first alert on its next eligible blocked connection.
- If **Firewall events** is empty, select **Log firewall events in the app** under **Settings → Logs** and save. This page shows up to 1,000 of the newest events recorded during the current session. It does not load past events from the file.
- By default, file logging skips **Allowed connections** and **Events blocked by stealth mode**. Only identified matches are excluded. These exclusions leave in-app events, prompts and network permissions unchanged.
- You can enable **Save firewall events to a file** independently. The default file is `%APPDATA%\AskWall\AskWall.log`, or `AskWall.log` next to `AskWall.exe` in portable mode. You can change the path under **Settings → Logs**. When running as administrator, AskWall writes to the default path if you choose a location outside the data folder.
- Use the tray menu to open or clear the event log or the error log. **Clear log** permanently clears the events shown in the app and the contents of the log file. Clearing the error log affects only that log.

## Managing app components and permissions after app updates

**Apps** groups components of one installation when their publishers and verified signing certificates match. For software under Program Files with no registered install folder, AskWall also checks the product name, version and folder structure to recognize components in different subfolders of the same version directory. Different products with the same publisher and version stay separate. Shared Windows hosts always stay separate.

Expand a row to see each file. A partial check means that only some components have access. Group actions cover only the components listed at that time. Each group counts as one item whether expanded or collapsed. Search results show and count individual matching files.

With change detection on, an upgrade at the same path uses the same row. AskWall keeps the decision when the signing certificate, product and original filename match the saved identity and the file version increases. Temporary access keeps its original deadline. If a changed executable cannot be verified, a previous grant needs review. Blocked programs stay blocked.

If an upgrade changes the path, AskWall updates the original entry only after confirming that the old file is gone.

- **Ordinary apps** must pass the identity checks above. Only the version number in one folder may change, and it must increase. Folder names may include a numeric revision, such as `4.18.26110.10-0`.
- **Store apps and built-in Windows packages** require Windows to confirm a single trusted newer version. The package family, architecture, resource ID and relative path of the executable within the package must match. With change detection on, an allowed file whose contents have changed must also pass the identity checks above or you’ll need to review its access.

If there is only one possible match and both files still exist, AskWall checks repeatedly for about two seconds. Verification starts as soon as the old file disappears. AskWall grants no new access during the wait, and other apps’ alerts continue as usual.

A verified upgrade keeps your original allow or block decision and any temporary access deadline. AskWall keeps the entries separate if both files remain after the wait, multiple versions could match, the entry is protected or a rule refers to it. A new helper does not inherit another component’s access.

AskWall checks for changes at startup and every ten minutes while running. When loading a profile or enabling hash checks, AskWall can verify an ordinary app’s missing signing identity only if the current file still matches its saved hash. If verification fails, an allowed app may need a new decision after an upgrade. Windows hosts updated in place keep their original row. Refreshing the list only updates displayed details.

**Missing files** is collapsed at the bottom of the list. An app’s files can disappear temporarily during an update. AskWall keeps the entries and your decisions for later verification.

- For **allowed apps**, AskWall skips the permit if it confirms an ordinary app’s EXE is missing from a local fixed drive. This excludes temporary grants and protected entries.
- If a **blocked app** disappears from a local fixed drive and AskWall can verify its full original path, it keeps that path blocked when enabling protection or rebuilding rules. This does not affect files with the same name in other folders. The same applies to blocks that resume after temporary access expires and to block rules for specific apps.

AskWall never grants access based on a missing path. If it cannot verify a required path, protection stays off. If protection is already on, the existing rules remain in effect when an update fails, so a permission you tried to revoke may still apply. Check the file location and access permissions shown in the error message.

Choose **Edit → Remove entries for missing files** to review up to ten paths at a time. AskWall removes entries and their saved decisions only after you confirm. Files on disk stay untouched. Cleanup skips inaccessible or offline paths, protected or referenced entries, open prompts and temporary grants.

## Identifying apps and reading network activity

The first connection prompt shows the app name when available, along with the icon, publisher and actual executable path. In **Apps**, **Name** uses the file description, an exact installation match or the product name, then the filename if no useful label exists. Duplicate names include the filename. If the filenames also match, AskWall shows the install folder or subfolder within one installation, or enough of the path to distinguish separate installations. Check the **Path** column or properties for the full path, or clear **View → Show short names**. You can search by name, original filename, publisher, version or path.

If a helper has no icon, AskWall can use the registered launcher icon for a uniquely identified installation under Program Files. Check the actual path before deciding. The icon does not transfer any permissions.

**Unverified** means the publisher name came from installation metadata or the file itself. **Unknown** means no publisher name was available. AskWall can check signatures using the local certificate cache. A verified signature alone cannot guarantee safe behavior.

With protection on, an explicit block on a regular app takes priority over AskWall allow rules. With the loopback exception on, ordinary communication on the same PC can still work. Muting only affects alerts. To deny access, select **Block** in the app list.

**Local proxy** in a prompt identifies the proxy endpoint. Your choice applies to the requesting app. The proxy program still needs its own network access. AskWall applies the usual outbound rules to TCP connections to loopback addresses and ports explicitly listed in Windows proxy settings or inherited at launch through `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`. It recognizes `localhost`, IPv4 loopback and `::1`. It does not inspect private app settings, run proxy scripts or identify arbitrary tunnels.

Keep AskWall running in the tray to detect Windows proxy changes. Allow a few seconds for rules to update. Reconnect the client to test a new setting. Existing connections can stay open. After a complete exit the last installed rules remain in effect until updated.

The **System hosts · Managed per service** group appears only in **Apps**, below the regular app groups. Double-click a host process to view its connections. Right-click it and choose **View related services** to see services using the same executable path. Clear the search to see all entries. Several services can share one process, so a matching path alone cannot tell you which service made a connection.

Checking a system host asks you to confirm access for the entire host. Unchecking it removes that grant and leaves service and other rules in effect. A batch that includes hosts shows the warning in the same confirmation. Right-click a host to grant temporary access or explicitly block it. To change access for just one service, use **Services**.

**Services** and **Store apps** show only the name and path. Automatic sizing controls whether columns are measured from their contents. Wider windows give spare space to text columns. Manually resized columns keep their widths. If the saved column count differs from the current one, that page starts with its default layout. Network rules are unaffected.

**Apps** groups TCP/UDP download and upload rates by executable path. Rates include traffic to and from other devices on the LAN or internet. They exclude loopback, traffic between this PC’s own adapter addresses and traffic with unknown addresses. For ordinary on-device traffic alone, the interface reads **On-device traffic** and both rates show `0 B/s`. Rates stay blank when no data is available.

**Local proxy** indicates an established outbound TCP connection to a recognized proxy on this PC. If the app or group also has direct connections, their adapters appear alongside the label. Connections can be idle. External traffic through the proxy counts only toward the proxy process. App rates do not measure total adapter traffic or prove the firewall allowed a connection. **Connections** still shows rates per connection.

In **Connections**, a blue highlight marks an established TCP connection to a different device by default. Check the rates to see whether data is moving. Listeners, loopback connections and connections in TIME_WAIT have no such highlight.

TCP direction identifies the initiator when known. UDP shows the observed peer and whether data was sent, received or both. **Recent activity** includes sampled exchanges that no longer match a live connection. These entries cannot be closed. The view is a limited snapshot and can miss short exchanges.

## Testing and backups

Test filtering in an isolated Windows environment with a recovery plan. It can affect existing firewall policies and remote sessions. This build has not completed live testing for reboot, recovery after power loss or coexistence with other firewalls.

Exit AskWall completely before backing up settings and rules together. For the standalone edition, copy `settings.txt` and `profile.xml` from `%APPDATA%\AskWall`. For portable mode, copy `AskWall.ini` and `profile.xml` from the program folder. Include any separate profile you use.

Keep a copy of your existing profile before importing rules. AskWall copies the rules into its own data directory. Resolve any decryption errors or conflicting duplicate entries before switching.

**Restoring a backup overwrites changes made since that backup.** Exit AskWall completely, save a separate copy of the current data and restore settings and rules from the same backup. Check the active rules and network behavior in an isolated environment before using the restored configuration.

## Credits

AskWall is an independent project based on [amwall 2.0.3](https://github.com/amrust/amwall/tree/98b6fa54eca4b2afa8410309f5d65e021e5fd114), a Rust port of [simplewall](https://github.com/henrypp/simplewall). See the included `LICENSE` and `NOTICE` for licensing and attribution.
