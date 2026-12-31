# AskWall V1.0.0 user guide

[Illustrated overview](https://github.com/JackCoreLab/AskWall) · [简体中文](https://github.com/JackCoreLab/AskWall/blob/main/docs/guide.zh-CN.md)

## Getting started

The standalone EXE uses the current user's application data folder. For portable mode, extract the entire ZIP to a writable folder, keeping the empty `AskWall.ini` beside `AskWall.exe`. Preserve your existing INI when upgrading. Portable mode changes where your settings live. Enabling protection still changes system network filtering.

Run AskWall as administrator to manage protection and receive connection requests. If you're working remotely, make sure you have another way to access the PC before enabling protection.

## Decisions and protection

The dot in the AskWall icon represents an app inside a network boundary. The window and tray icons are orange when protection is on and gray when it is off. Check the toolbar label or tray tooltip if Windows cannot verify the protection state.

With protection and network alerts on, AskWall prompts once when it first blocks an eligible connection from a new app. Choose **Allow** or **Block** to save your decision. You can change it later in **Apps**. While AskWall is running, blocking resumes when temporary access expires. More specific rules and system policies may still restrict access.

Closing the prompt without deciding leaves the current rules in effect. It neither grants access nor triggers repeat alerts. Find the app in **Apps → Pending** to allow or block it later. Connection prompts appear without stealing focus. Click a prompt to bring it forward. The path starts unselected and can be selected and copied.

Click **Refresh** on the toolbar or press F5 to refresh only the current view without dismissing pending connection prompts, rereading the profile or reinstalling filters. **File → Reload profile** reads the profile from disk. Once it passes validation, AskWall cancels pending prompts and reinstalls the filters if protection is on.

When protection is off, groups such as **Saved · Block** show saved choices. AskWall’s app rules are inactive. If the toolbar says **Protection unverified**, choose **Check protection status** from the tray menu. Until the check succeeds, group labels cannot tell you whether traffic is being allowed or blocked.

Press Alt or F10 to focus the menu bar. It contains **File**, **Edit**, **View** and **Help**. Use **View** to change the layout, icon size or font, or to toggle the search bar, automatic column sizing and short names.

## Settings and logs

Choose **Settings** on the toolbar or in the tray menu, or press Ctrl+P. All three open the same window with six categories in the sidebar — **General**, **Appearance**, **Network rules**, **Blocklist**, **Notifications** and **Logs**.

With no existing settings, AskWall enables network alerts, silences them in full screen, enables single-click tray access and shows the publisher from a verified signature. In-app and file logging are both off by default. Upgrades keep saved alert, logging and exclusion settings. Previous reminder intervals no longer apply.

- **General** controls startup at sign-in, starting minimized and display language. The language follows Windows by default. You can also select one of nine languages. Saving a language change restarts AskWall.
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

## Identifying apps and reading network activity

The first connection prompt shows the app name when available, along with the icon, publisher and actual executable path. In **Apps**, **Name** uses the file description, an exact installation match or the product name, then the filename if no useful label exists. Duplicate names include the filename or, for identical filenames, the containing folder. Check the **Path** column or properties for the full path, or clear **View → Show short names**. You can search by name, original filename, publisher, version or path.

**Unverified** means the publisher name came from installation metadata or the file itself. **Unknown** means no publisher name was available. AskWall can check signatures using the local certificate cache. A verified signature alone cannot guarantee safe behavior.

With protection on, an explicit block on a regular app takes priority over AskWall allow rules. If the loopback exception is enabled, local communication on the same PC can still work. Earlier muted entries retain their previous policy. Choose **Block** to record an explicit denial.

The **System hosts · Managed per service** group appears only in **Apps**, below the regular app groups. Double-click a host process to view its connections. Right-click it and choose **View related services** to see services using the same executable path. Clear the search to see all entries. Several services can share one process, so a matching path alone cannot tell you which service made a connection.

Checking a system host asks you to confirm access for the entire host. Unchecking it removes that grant and leaves service and other rules in effect. A batch that includes hosts shows the warning in the same confirmation. Right-click a host to grant temporary access or explicitly block it. To change access for just one service, use **Services**.

**Services** and **Store apps** show only the name and path. Automatic sizing controls whether columns are measured from their contents. Wider windows give spare space to text columns. Manually resized columns keep their widths. If the saved column count differs from the current one, that page starts with its default layout. Network rules are unaffected.

**Apps** groups TCP/UDP download and upload rates by executable path. Rates include traffic to and from other devices on the LAN or internet. They exclude loopback, traffic between this PC’s own adapter addresses and traffic with unknown addresses. If all sampled traffic is confirmed to stay on this PC, the interface reads **On-device traffic** and both rates show `0 B/s`. The interface list may also include idle connections. Rates stay blank when no data is available.

With a local proxy, external traffic counts toward the proxy process that sends or receives it. App rates do not measure total adapter traffic or prove the firewall allowed a connection. **Connections** still shows rates per connection.

In **Connections**, a blue highlight marks an established TCP connection to a different device by default. Check the rates to see whether data is moving. Listeners, loopback connections and connections in TIME_WAIT have no such highlight.

## Testing, upgrades and backups

Test filtering in an isolated Windows environment with a recovery plan. It can affect existing firewall policies and remote sessions. This build has not completed live testing for reboot, recovery after power loss or coexistence with other firewalls.

Before upgrading, exit AskWall and back up settings and rules together. The standalone build normally stores `settings.txt` and `profile.xml` in `%APPDATA%\AskWall`. For portable mode, copy `AskWall.ini` and `profile.xml` from the program folder. Include any separate profile you use.

Earlier builds did not record which apps had already shown a prompt. After upgrading, each app still under **Pending** may prompt once more on its next eligible connection. Saved allow and block decisions are preserved. Muted entries without an explicit block decision remain unchanged. Pages with a different column count revert to their default widths and order. Other pages retain their layouts.

**Do not open the updated profile in an older build.** Earlier builds cannot read the new alert state and may fail to load the rules. To roll back, exit AskWall and save a separate copy of your current data. Restore the old executable and its matching pre-upgrade settings and rules before starting it. Restoring the backup discards later changes. Review those changes and verify which filters are actually active.

Keep a copy of your existing profile before importing rules. AskWall copies the rules into its own data directory. Resolve any decryption errors or conflicting duplicate entries before switching.

## Credits

AskWall is an independent project based on [amwall 2.0.3](https://github.com/amrust/amwall/tree/98b6fa54eca4b2afa8410309f5d65e021e5fd114), a Rust port of [simplewall](https://github.com/henrypp/simplewall). See the included `LICENSE` and `NOTICE` for licensing and attribution.
