<p align="right">English &nbsp;·&nbsp; <a href="README.zh-CN.md"><strong>简体中文</strong></a></p>

<p align="center"><img src="assets/icons/askwall/app.png" alt="" width="76"></p>
<h1 align="center">AskWall</h1>

<p align="center">
  <strong>Choose which Windows apps can connect.</strong><br>
  Get one prompt when a new app is first blocked. AskWall remembers your choice.
</p>

<p align="center">
  <a href="https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.zip"><strong>Download portable ZIP</strong></a> &nbsp;·&nbsp;
  <a href="https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.exe">Standalone EXE</a> &nbsp;·&nbsp;
  <a href="https://github.com/JackCoreLab/AskWall/releases/tag/V1.0.0">V1.0.0 release notes</a> &nbsp;·&nbsp;
  <a href="docs/guide.md">User guide</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/apps-en-dark.png">
    <img src="docs/screenshots/apps-en-light.png" alt="AskWall showing pending, allowed and blocked apps, system hosts and transfer rates" width="994">
  </picture>
</p>

<p align="center"><em>Screenshots use sample data. Protection is off in this view, so the groups show saved choices.</em></p>

## Start on Windows x64

1. **Choose a download.** The standalone EXE stores settings in `%APPDATA%\AskWall`. For portable mode, extract the entire ZIP to a writable folder. Keep `AskWall.ini` beside `AskWall.exe`.
2. **Start AskWall as administrator.** Check your rules before turning on **Protection**. A fresh profile starts with protection off and network alerts on.
3. **Open an app.** The first time an eligible connection is blocked, review the publisher, file path and destination. Choose **Allow** or **Block**. If the app has already reported a connection error, retry the connection after allowing it.

> [!IMPORTANT]
> Enabling protection changes Windows network filtering and can interrupt remote access. If you rely on a remote session, make sure you have another way to reach the PC before switching it on.

## Decide now or come back later

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/prompt-en-dark.png">
    <img src="docs/screenshots/prompt-en-light.png" alt="First connection request showing the publisher, executable path, remote address and Block and Allow buttons" width="490">
  </picture>
</p>

Unsure about a request? Close the prompt. The current rules stay in effect and AskWall won't keep asking. Find the app under **Apps → Pending** when you're ready. A publisher marked **Unverified** comes from file or installation metadata.

| What you want to do | Where to go |
| --- | --- |
| Change a decision | In **Apps**, check or uncheck the program. Search by name, publisher or path with **Ctrl+F**. |
| Allow a program briefly | Right-click one app and choose **Allow for**. Keep AskWall running so it can withdraw access on time. |
| Change several apps | Ctrl-click or Shift-click rows, then right-click. The menu shows the count. One confirmation covers the entire selection when allowing access. |
| Manage one Windows service | Use **Services**. Allowing a shared host can affect multiple services, so AskWall asks first. |
| See which app is sending data | Check the upload and download columns in **Apps**. Open **Connections** for individual endpoints. |

Rates include traffic to other devices on your LAN and the internet. Traffic within the same PC is excluded. If you use a local proxy, the external traffic may appear under the proxy.

## Control when you're interrupted

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/notifications-en-dark.png">
    <img src="docs/screenshots/notifications-en-light.png" alt="Network alert settings with full-screen muting and exclusions for existing rules" width="802">
  </picture>
</p>

AskWall silences alerts in full screen by default. **Settings → Notifications** lets you adjust the sound and exclusions. Turning alerts off leaves protection unchanged. **Firewall events** stays empty until you enable in-app logging under **Settings → Logs**.

- **Close the window** to keep AskWall in the tray and continue receiving alerts.
- **Exit completely** to stop alerts. If protection was on, installed rules remain active. Temporary access can last until AskWall starts again.
- **Turn protection off** to stop enforcing AskWall rules while keeping your saved choices.

The interface follows Windows by default. Choose from nine languages under **Settings → General** and switch between light and dark themes under **Appearance**.

[Read the full guide](docs/guide.md) · [Verify downloads with SHA-256](https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.sha256) · [Get the source archive](https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.tar.gz)

## Build from source

On Windows, install stable Rust (1.85 or newer), a native linker and a Windows resource compiler.

```powershell
cargo build --release --locked --bin AskWall
cargo test --locked --no-run
```

The second command compiles tests without running them. Run live firewall tests only on an isolated Windows machine. For local packages, run `python package.py` with Python 3.11 or newer. It replaces the four local artifacts in `发布` and does not upload anything.

## Credits and license

AskWall is an independent Windows firewall written in Rust. It builds on [amwall 2.0.3](https://github.com/amrust/amwall/tree/98b6fa54eca4b2afa8410309f5d65e021e5fd114), a Rust port of [simplewall](https://github.com/henrypp/simplewall) by Henry++ and contributors.

[GPL-3.0-or-later](LICENSE) · [Upstream notices](NOTICE) · [Icon credits](assets/icons/README.md)
