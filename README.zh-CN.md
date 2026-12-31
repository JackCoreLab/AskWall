<p align="right"><a href="README.md">English</a> &nbsp;·&nbsp; 简体中文</p>

<p align="center"><img src="assets/icons/askwall/app.png" alt="" width="76"></p>
<h1 align="center">AskWall</h1>

<p align="center">
  <strong>哪些 Windows 应用可以联网，由你决定。</strong><br>
  首次拦截时提醒一次。记住你的选择，随时可以修改。
</p>

<p align="center">
  <a href="https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.zip"><strong>下载便携版 ZIP</strong></a> &nbsp;·&nbsp;
  <a href="https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.exe">单文件 EXE</a> &nbsp;·&nbsp;
  <a href="https://github.com/JackCoreLab/AskWall/releases/tag/V1.0.0">V1.0.0 发布说明</a> &nbsp;·&nbsp;
  <a href="docs/guide.zh-CN.md">使用手册</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/apps-zh-CN-dark.png">
    <img src="docs/screenshots/apps-zh-CN-light.png" alt="应用联网列表按等待决定、已允许、已阻止和系统宿主分组，显示各应用的网速" width="994">
  </picture>
</p>

<p align="center"><em>截图使用示例数据。图中保护已关闭，各分组显示保存的选择。</em></p>

## 在 Windows x64 上开始使用

1. **选择版本。** 单文件 EXE 将设置保存在 `%APPDATA%\AskWall`。使用便携版时，请将整个 ZIP 解压到可写文件夹，保留 `AskWall.exe` 旁的 `AskWall.ini`。
2. **以管理员身份启动 AskWall。** 首次使用时，保护默认关闭，联网提醒默认开启。检查规则后再开启保护。
3. **打开需要联网的应用。** 新应用的连接首次被拦截且符合提醒条件时，查看发布者、程序路径和远端地址，选择「允许联网」或「阻止联网」。如果应用已经提示连接失败，允许后可在该应用中重试连接。

> [!IMPORTANT]
> 开启保护会改变 Windows 的联网过滤策略，可能中断远程连接。如果你正在远程操作这台电脑，请先确保还有其他方式可以访问它。

## 现在决定，或者稍后再处理

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/prompt-zh-CN-dark.png">
    <img src="docs/screenshots/prompt-zh-CN-light.png" alt="首次联网请求显示应用、发布者、程序路径和远端地址，可选择阻止或允许" width="490">
  </picture>
</p>

一时无法判断，可以直接关闭弹窗。原有规则仍然生效，AskWall 不会反复询问。稍后到 **应用联网 → 等待决定** 处理即可。发布者标有「未验证」时，公司名称来自程序文件或安装信息。

| 想做什么 | 怎么操作 |
| --- | --- |
| 修改已保存的决定 | 在「应用联网」勾选或取消勾选程序。按 **Ctrl+F** 可按名称、发布者或路径查找。 |
| 只允许一段时间 | 右键单个应用，选择「临时允许」。保持 AskWall 运行，以便到期收回权限。 |
| 一次处理多个应用 | 按住 Ctrl 逐个选择或按住 Shift 连选，再点右键。菜单显示选中数量，批量允许只确认一次。 |
| 调整某个 Windows 服务 | 在「服务」页操作。允许整个系统宿主联网可能影响多个服务，AskWall 会先请你确认。 |
| 查看哪个应用正在收发数据 | 在「应用联网」查看上传和下载速度，在「连接」页查看各条连接的地址和端口。 |

网速包含与局域网其他设备和互联网之间的通信，排除同一台电脑内部的通信。使用本地代理时，对外流量可能显示在代理进程名下。

## 减少打扰，保留控制

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/notifications-zh-CN-dark.png">
    <img src="docs/screenshots/notifications-zh-CN-light.png" alt="通知设置支持全屏免打扰，以及对屏蔽列表和自定义规则的通知排除" width="802">
  </picture>
</p>

默认开启全屏免打扰。可以在 **设置 → 通知** 调整声音和免打扰范围。关闭联网提醒后，保护仍按原有规则运行。如需查看「防火墙事件」，请先在 **设置 → 日志** 开启界面记录。

- **关闭主窗口** 会让 AskWall 留在托盘，继续接收联网提醒。
- **完全退出** 会停止提醒。如果保护已开启，现有规则仍然生效。临时放行可能延续到下次启动 AskWall。
- **关闭保护** 会停止执行 AskWall 的联网规则，并保留已保存的选择。

界面默认跟随 Windows。可以在 **设置 → 常规** 选择九种语言之一，在「外观」切换浅色或深色主题。

[阅读完整使用手册](docs/guide.zh-CN.md) · [下载 SHA-256 校验清单](https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.sha256) · [下载源码包](https://github.com/JackCoreLab/AskWall/releases/download/V1.0.0/AskWall_V1.0.0.tar.gz)

## 从源码构建

请在 Windows 上安装 Rust 稳定版（1.85 或更高版本）、原生链接器和 Windows 资源编译器。

```powershell
cargo build --release --locked --bin AskWall
cargo test --locked --no-run
```

第二条命令只编译测试程序。涉及真实联网拦截的测试请在隔离的 Windows 环境中执行。使用 Python 3.11 或更高版本运行 `python package.py`，可在本机生成发布文件。脚本会替换 `发布` 目录中的四份交付物，不会上传到 GitHub。

## 项目来源与许可

AskWall 是用 Rust 编写的独立 Windows 防火墙项目，基于 [amwall 2.0.3](https://github.com/amrust/amwall/tree/98b6fa54eca4b2afa8410309f5d65e021e5fd114) 开发。amwall 是 Henry++ 及贡献者开发的 [simplewall](https://github.com/henrypp/simplewall) 的 Rust 移植版。

[GPL-3.0-or-later 许可证](LICENSE) · [上游项目声明](NOTICE) · [图标署名](assets/icons/README.md)
