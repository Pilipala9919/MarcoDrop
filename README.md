# MarcoDrop 1.0.2 传输性能测试版

MarcoDrop 让 Windows 电脑通过 iPhone 自带的隔空投送收发文件。1.0.2 是用于比较大文件传输速度的测试版本。下表提供 1.0.1 稳定版下载。拿到 1.0.2 测试包后，也可按下方步骤启动。

发送大文件时，MarcoDrop 会根据内容选择压缩方式。对于 JPEG、视频等难以再压小的数据，程序减少重复试压。通过 AX101 发送连续、容易压缩的内容时，程序提高压缩率以减少需要传输的字节。发件时的压缩和网络写入在后台执行。接收端在写入时同步计算回执所需的 SHA-256，文件提交后即可确认。

## 开始使用

先按电脑环境选一个 Windows x64 下载包。两个版本使用同一套托盘界面、收发程序和 AX101 驱动。[所有 1.0.1 发行文件与校验值](https://github.com/Pilipala9919/MarcoDrop/releases/tag/v1.0.1)

| 下载 | 适用场景 |
| --- | --- |
| [精简版 Lite](https://github.com/Pilipala9919/MarcoDrop/releases/download/v1.0.1/MarcoDrop-1.0.1-Windows-x64-Lite.zip) | 电脑已有 .NET 8 桌面运行时（x64），或可以联网安装。缺少运行时时，启动器会在请求管理员权限前提示。 |
| [完整离线版](https://github.com/Pilipala9919/MarcoDrop/releases/download/v1.0.1/MarcoDrop-1.0.1-Windows-x64.zip) | 自带 .NET 8 桌面运行时，适合离线安装。 |

精简版需要微软下载页中 **.NET Desktop Runtime 8.0** 的 **Windows x64** 安装程序。安装一次后，重新打开 MarcoDrop 即可。[微软官方下载](https://dotnet.microsoft.com/zh-cn/download/dotnet/8.0)

1. 下载后可用 PowerShell 的 `Get-FileHash` 对照发行页的 `SHA256SUMS.txt`。如果 Windows 在 ZIP 属性中显示「解除锁定」，请先核对摘要，再解除锁定并完整解压到本地目录。原生无线收发使用项目支持的 Intel AX101 网卡，设备和驱动条件由启动器检查。
2. 双击 `启动 MarcoDrop.cmd`，按 Windows 提示确认管理员权限。首次启动会把校验后的程序安装到 `%ProgramFiles%\MarcoDrop`。无线会话期间，AX101 暂时由 MarcoDrop 使用。
3. 将 iPhone 解锁，打开 Wi‑Fi 和蓝牙，在隔空投送设置中选择「所有人，10 分钟」。

**电脑发到 iPhone**　打开「发送文件」，点「添加」选择自己的文件。点击「查找设备」，核对手机名称后点「发送」，在 iPhone 上点「接受」。搜索期间才出现的接收方会陆续显示。若手机稍晚才开启接收，可以再点一次「查找设备」。Windows 在不同权限的窗口之间会限制拖放，这种情况下用「添加」即可。

**iPhone 发到电脑**　在电脑上开启接收，然后在 iPhone 的「分享 → 隔空投送」里选 MarcoDrop。电脑会显示对方名称、文件和保存位置。点击「接收」后，可以从最近收件记录打开文件所在目录。

**结束无线会话**　从托盘菜单或设置页选择「退出 MarcoDrop」，等待启动器提示原厂 Intel Wi‑Fi 已恢复。收起面板后仍可通过托盘图标打开。设置里可以选择收件文件夹。

日常使用同一个「启动 MarcoDrop」入口即可。包里的 `Start-SendTest.cmd` 和 `收件样本验收.cmd` 用于指定样本的复测。无线会话记录在安装版本目录的 `run-*` 下，自己的收件保存在设置页显示的收件文件夹。

## 界面和兼容性

主面板提供收发入口和最近文件，设置里可以查看无线接口和当前版本。界面随 Windows 切换深浅色。完整离线包自带 .NET 8 桌面运行时，沿用已验证的 AX101 UMDF `0.1.0.67` 和 Wintun `0.14.1`。需要六位隔空投送代码的接收设备仍待支持。

## 验证和构建

**比较无线速度。** 在同一台电脑和 iPhone 上，用 1.0.1 和测试版各传一份相同的大文件，分别记录两个方向。推荐从「文件」选取 100 MiB 以上已经压缩的 ZIP，保持两台设备距离相近。把文件大小除以开始上传至收到回执的时间，即可得到包含对端确认的有效速度。电脑收件时，可单独查看会话记录中的 `UploadHeadersToCommitMs`（上传开始至落盘）。本机回环基准用于比较程序开销。AX101 驱动 0.1.0.67 的 Windows 出站数据帧使用 6 Mbps，iPhone 入站方向需另测。

12 月 3 日，在一台 AX101 电脑上验证了 iPhone 向 Windows 传输照片和约 280 MB 的视频。12 月 4 日，同一项目的 preview.80 通过 Windows 向 iPhone 发送照片和视频的实测，手机端确认照片可打开、视频可播放，24 项恢复检查通过。这两轮记录对应收发代码的预览版本。

在 Windows 的源码根目录使用 .NET 8 SDK 运行以下检查。

```powershell
dotnet build MarcoDrop.sln -c Release -warnaserror
dotnet run -c Release --project tests/Ax101Ipv6Checks
dotnet run -c Release --project tests/SenderChecks
dotnet run -c Release --project tests/ReceiverEvidenceChecks
dotnet run -c Release --project tests/DesktopSendChecks
```

要从源码制作发行包，先解压本页的任一 Windows 发行包。其中包含打包所需的已签名驱动目录。也可以使用保留了同版驱动的完整 preview.78 目录。另行准备原版 Wintun 0.14.1 ZIP，每次使用新的输出目录。[Wintun 官网](https://www.wintun.net/)

```powershell
.\scripts\package-live-preview.ps1 -Edition Lite -Preview78Bundle <含驱动的目录> -WintunArchive <Wintun压缩包> -OutputDirectory <精简版新目录>
.\scripts\package-live-preview.ps1 -Edition Full -Preview78Bundle <含驱动的目录> -WintunArchive <Wintun压缩包> -OutputDirectory <完整版新目录>
```

普通权限下可以在交付目录运行 `.\Run-MarcoDrop.ps1 -VerifyBundleOnly` 校验文件。桌面交互回归使用 `tests/desktop-smoke.ps1 -Archive <桌面程序ZIP> -LoopbackOnly`。无线协议、驱动开发和模型测试见[开发与验证记录](docs/AX101-development.md)。

## 授权

协议实现参考公开的隔空投送互操作研究和属性列表规范。[TU Darmstadt 的研究](https://www.usenix.org/conference/usenixsecurity19/presentation/stute) · [Owly 协议文档](https://github.com/t4t5/owly/blob/658980a647696bdc45ac92e106f83fd9234517fe/docs/SPEC.md) · [Apple 属性列表指南](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/PropertyLists/Introduction/Introduction.html)

MarcoDrop 的代码和图标使用 GNU GPL 第 3 版。发行包附带对应源码和第三方许可。[GPL-3.0-only](LICENSE) · [第三方声明](THIRD-PARTY-NOTICES.txt)
