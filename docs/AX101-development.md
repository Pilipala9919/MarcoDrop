# AX101 开发与验证记录

以下是预览阶段留下的协议实现、驱动构建与测试笔记。带有具体预览版本的步骤对应当时的驱动和测试环境。1.0.1 的日常使用方法见项目首页。[返回使用说明](../README.md)

## 协议与无线接入

接收端支持 TLS 上的 Discover、Ask 和 Upload。它读写二进制属性列表，也可以读取 XML 属性列表。文件以 CPIO 归档传输，外层支持 gzip 和 DVZip。DVZip 的原样数据块和 zlib 压缩块都逐块处理，每块上限为 16 MiB。一次最多接受 64 个普通文件，单批接收默认合计上限为 4 GiB，通过接收端参数可配置至 16 GiB。每次接收需要批准，批准只在当前 TLS 连接内生效。收件同名时保留原件，多文件批次在完整接收后一起提交。[DVZip 格式说明](https://github.com/t4t5/owly/blob/main/docs/SPEC.md#66-dvzip)

在「所有人」模式下，发送端可直接询问接收方名称；接收器读完有限长度的发现请求后返回本机名称，不解析或保存其中可选的身份记录。iOS 可以在暂存文件夹中同时发送原图和 `._` 开头的 AppleDouble 元数据。MarcoDrop 能识别与已批准文件配对的元数据、跳过其内容，并在整包校验成功后保存原文件。

Windows 发现模块可以将 DNS-SD 服务注册在已就绪的专用 IPv6 接口上。当前包含一条实验性的 OWL 适配路径，仅识别预期 GUID、已启用且名为 `MarcoDrop-AWDL` 的接口。它适合已有对应实验设备的开发者，仍待 MarcoDrop 与 iPhone 实机验证。发行包包含桌面应用及调用 Windows 系统 API 所用的 .NET 程序集。AX101 使用项目自有驱动及专用 IPv6 接口。普通 WLAN、以太网和 VPN 不会被用作 AWDL 接口。[实验网桥的硬件和系统要求](https://github.com/dantdmdarealguy/omdrop-owl-windows/tree/441920466d8e388a60fe339e22cf26a8df497dda) · [第三方组件说明](../THIRD-PARTY-NOTICES.txt)

2026-11-22 的实机测试中，已安装的 nekodrop 建立了 AX101 无线链路并在 8771 上运行。MarcoDrop 的测试接收端在同一个 `awdl0` 的链路本地 IPv6 地址上单独监听 8772。用户在 iPhone 的原生列表中点选 MarcoDrop，随后在 Windows 确认接收。MarcoDrop 记录了远端 `/Discover`、获准的 `/Ask` 和 DVZip 上传，保存了一张 346,959 字节的照片。iPhone 显示已发送，电脑端验证文件可完整解码成 JPEG。这次接收使用了 nekodrop 的无线链路。preview.18 已提供 Windows 发件端，向 iPhone 实际投送仍待验证。[AirDrop 安全机制](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web)

2026-11-22 的一次 Windows 实机验证使用 Intel AX101（8086:7A70，子系统 02448086，驱动 23.150.0.4）。用户打开 iPhone 原生设备列表后，独立程序在启动监听约 0.3 秒后观察到匹配广播。当时没有独立 AWDL 接口。当前驱动报告网络监视模式不受支持。上游 nekodrop 将 Intel 无线后端的 Windows 移植列为自己的实现，因此它此前的双向传输结果没有计入 MarcoDrop 的实测。[上游来源说明](https://github.com/zheznanohana/nekodrop/blob/0b615bb1cca42de6ef07376301fc1ab33ede1e6d/README.md#where-the-code-comes-from)

在 Intel 原厂驱动管理 AX101 时，可以从仓库根目录运行 `pwsh -NoProfile -File tools/Ax101Identity/Read-WlanServices.ps1`，查看它通过 Windows WLAN API 公布的设备服务标识。工具只读取与本机板卡匹配的接口。`AccessDenied` 表示本次权限不足，服务数量未知。`EmptyServiceList` 表示查询成功且列表为空。`ServicesReported` 会列出原厂服务的 GUID，具体功能还需要厂商文档确认。[微软 WLAN 设备服务查询](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlangetsupporteddeviceservices)

本机 AX101 使用 Intel 驱动 `23.150.0.4` 时，管理员查询成功，返回了一个服务 `504304b4-1941-4a95-b819-a2102b69e5cd`。微软 SarTool 的头文件将它定义为 `WDI_SAR_DEVICE_SERVICE`，用途是管理射频暴露相关的发射功率限制。公开接口涵盖 SAR 状态、区域状态和接口版本，未提供 AWDL 帧收发、信道调度或固件 ALIVE 通知。这个结论适用于此次设备服务枚举。[微软 SarTool 的服务定义](https://github.com/microsoft/SarTool/blob/b4473c8230171c93e34214effcb7a4491057f984/SarTool/Dmf_Wlan_Public.h#L28-L53)

也可以从仓库根目录用 Windows 自带的 .NET Framework 4.x 编译同一项只读查询。普通终端和管理员终端都可以运行生成的程序，输出的 `elevated` 字段记录本次实际权限。

```powershell
New-Item -ItemType Directory -Force artifacts/wlan-inventory | Out-Null
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /platform:x64 /reference:System.Web.Extensions.dll /out:artifacts/wlan-inventory/MarcoDrop.WlanInventory.exe tools/Ax101Identity/ReadWlanServices.cs tools/Ax101Identity/WlanServiceInventory.cs
& ./artifacts/wlan-inventory/MarcoDrop.WlanInventory.exe
```

## 构建与测试

运行以下检查可复验桌面发件端。第三条在 IPv6 回环上传输三份可重复生成的文件，包括 350,000 字节和 100 MiB 伪随机数据，以及 100 MiB 重复数据。每次核对输入、发件回执、收件回执和落盘文件的 SHA-256。输出分别记录上传、等候最终 HTTP 确认的时间，以及编码后的 HTTP 请求体字节数。基准包含本机协议发现和自动同意，不经过无线链路。

```powershell
dotnet run -c Release --project tests/DesktopSendChecks
dotnet run -c Release --project tests/SenderChecks
dotnet run -c Release --project tests/SenderChecks -- --benchmark
```

### 独立无线后端

nekodrop 的 Intel 路径分为三层。它的 Windows 服务管理网卡，通过用户态 Intel 无线驱动控制收发和信道。该驱动移植自 itlwm/OpenBSD 系列的开源实现。AWDL 层沿用 OWL 的协议核心，在 Wintun 上向应用提供 IPv6 接口。应用层通过这个接口完成设备发现和收件。MarcoDrop 按这些职责独立开发，每层分别验收。[nekodrop v0.1.31 架构与来源](https://github.com/zheznanohana/nekodrop/blob/v0.1.31/README.md#how-it-works) · [Wintun 接口](https://www.wintun.net/)

| 层 | MarcoDrop 的实现与验收 |
| --- | --- |
| 无线硬件 | 驱动按 MIF 的无线时间戳计算对端时隙，校验板卡和地区允许的信道与带宽，通过固件回复确认 PHY 切换。用于监听的固件站点及队列负责提交发现公告、单播和受限多播数据帧，并按固件返回的队列号和序号回收。preview.78 的实测使用 5 GHz 信道 149，视频上传至落盘平均 22.23 Mbps。[Intel 监听接口的发送路径](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/mvm/tx.c#L797-L880) |
| AWDL 无线协议 | 发现前，主信道公告会预留一个安静时隙供网卡轮听其他允许的信道和带宽。对直接听到并通过选举校验的主设备，驱动按其完整的 16 槽时序跟随允许的信道。对其他已识别对端，只在双方当前信道和带宽匹配的窗口通信。切换中、窗口过期或地区许可失效时暂停发送。[Intel PHY 更新](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/mvm/phy-ctxt.c) |
| 原生隔空投送收件 | 2026-12-03 在本机独立 AX101 链路上，iPhone 连续投送的 PNG 与 279.66 MB 视频均完整落盘。下方命令用于另行复验协议与驱动模型。 |

目标卡的硬件编号为 `8086:7A70 / 02448086 / REV_11`。本次在 Intel 原厂驱动上查到的版本是 `23.150.0.4`。经机主授权，只读核对了已有无线服务日志中与完整 PCI 身份匹配的两项硬件记录：`hw_rev=0x00000430`、`rf_id=0x0010c000`。它们对应 **SoF + HR1**。MarcoDrop 已将这组记录纳入硬件识别测试。MarcoDrop 自己的用户态探针随后在这块实体网卡上读到了相同的两个值。[Intel 公开匹配表](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/pcie/drv.c#L982-L1014)

固定版本 Owly 公开了 iOS 26.x 与 Linux 网卡在信道 44 上的三段脱敏会话。MarcoDrop 对这三个文件的回放结果如下。计数包含双方的无线帧，也可能包含重传。数据为逐帧解封的 IPv6 报文数，不能换算为用户文件大小或实时吞吐。聚合和长数据头另以构造用例验证。[公开样本与脱敏方法](https://github.com/t4t5/owly/tree/658980a647696bdc45ac92e106f83fd9234517fe/tests/captures) · [Wireshark AWDL 解码字段](https://github.com/wireshark/wireshark/blob/v4.4.5/epan/dissectors/packet-awdl.c)

| 回放 | 总记录 | 成功读取的同步公告 | 解封的 IPv6 报文 |
| --- | ---: | ---: | ---: |
| 发现 | 1,229 | 1,219 | 1 |
| 接收 | 5,413 | 1,499 | 3,896 |
| 发送 | 2,731 | 2,175 | 527 |

对于这些会话采用的 16 槽时序，每个槽为 65,536 微秒。`AwdlPeerClock` 根据刚收到的公告，在最多一个周期内估计对端的信道及距离下一时隙的时间。用上一份公告推算下一份同源公告时刻的信道，与新公告推算的信道分别吻合 1,208/1,217、1,486/1,497 和 2,168/2,173 次。这是两份公告之间的一致性检查，包含对端公告的空闲槽。真实射频占用时间、网卡切换延迟及 AX101 的吞吐量需要在硬件上测量。[上游的时钟公式与回绕测试](https://github.com/t4t5/owly/blob/658980a647696bdc45ac92e106f83fd9234517fe/crates/owly-awdl/src/sync.rs#L49-L96)

独立建链的实机验收条件是：在 nekodrop 服务未参与、原有 `awdl0` 未被借用时，由 MarcoDrop 的无线后端发现邻近 iPhone，经它创建的专用链路完成发现、确认和文件校验。使用 `tools/Ax101Identity/Read-Identity.ps1 -Json` 可对照同一电源周期的换信道、固件单播回复、邻居或 TCP 握手确认、端口绑定计数，再与收件台的文件记录核对。性能验收分别记录打开列表至出现设备、点选至弹窗、确认至上传开始、上传至落盘的时间，并记录文件字节数。此前借用链路的收件与此处的回放结果分别保留。

下载上述目录中的任一 `.pcap`，在项目根目录运行以下命令可以重现。回放只读取本地文件，输出计数与时序，不显示报文内容或设备地址。

```powershell
dotnet run --project tools/AwdlReplay -c Release -- .\discovery-ios26.x-mt7925e-ch44-1.pcap
dotnet run --project tools/AwdlReplay -c Release -- .\discovery-ios26.x-mt7925e-ch44-1.pcap --listen 44 128
dotnet run --project tests/AwdlChecks -c Release
python -B tools/intel-firmware/test_inspect_firmware.py
```

开发者可在 Windows 上构建用户态回放 DLL，再将测试数据通过 AWDL 调度器、AX101 发送编码器和对端接收解码器逐字节核对。小样本在 20 MHz 的 44、6 两个主信道间往返。四个输入数据报和两个工具生成的探针分别计数。需要更长输入时，用同一条命令回放上面的公开会话，将参数换为 `--link 44 128`。没有标注频率的记录采用输入指定的主信道。模型中的站点、信道许可、固件回复及队列分配均为模拟值。该工具将一般捕获数据中的多播与单播分开计数。下方照片联测另用专用管理站点和多播站点验证 AWDL 公告与 AirDrop mDNS 报文。

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -ReplayModel
$model = (Get-ChildItem artifacts/ax101-driver/build-*/MarcoDropAx101Replay.dll | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
python tests/AwdlChecks/make_link_pcap.py artifacts/link20.pcap
dotnet run --project tools/AwdlReplay -c Release -- artifacts/link20.pcap --link 44 115 --native-model $model
```

80 MHz 模型按主信道、中心信道和控制信道位置生成固件命令。它要求本次无线配置明确允许该带宽及全部四个子信道。三段公开会话的回放共将 3,975 个源自抓包的单播数据报送入 AX101 发送编码，对端在相同信道通过原生接收解码器逐字节还原了 3,974 个。另一个发送时对端已在其他信道。发现会话的输入数据是多播，因此其原生单播收发计数全部来自工具探针。这些结果可用于复核时隙和报文格式，实机端到端速率仍需测量。[Intel PHY 信道几何](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/mvm/phy-ctxt.c#L13-L63)

`--listen 44 128` 假设本端一直监听主信道 44、操作类别 128。工具从每条公告推算下一次同信道时隙，统计有匹配时隙的公告数和其中最长的预测等待时间。三段样本中，这个值分别是 458.752、458.752、453.632 毫秒。只在已知时序的一个周期内预测；对仅有旧式中心信道的编码保持未匹配。

开发者可以用 `python tools/intel-firmware/inspect_firmware.py 文件路径 --sha256 预期摘要` 核对固件容器。通过校验的公开样本 `iwlwifi-so-a0-hr-b0-89.ucode` 大小为 1,530,736 字节，FW_VERSION 为 `89.6b44fa0b.0`。版本和摘要仅描述该样本。驱动选型还需核对目标硬件的射频类型与固件接口。发布包只含检查工具。[Intel 固件公开清单](https://gitlab.com/kernel-firmware/linux-firmware/-/blob/22a6c7dcc1d90b6026c56e168aad2d812e3bf54b/WHENCE) · [FreeBSD 对应 SHA-256](https://github.com/freebsd/freebsd-ports/blob/24919c784d2345c80dcf65b6444be15dea087c3e/net/wifi-firmware-iwlwifi-kmod/distinfo#L71-L72)

### 构建独立 AX101 驱动

在 Windows x64 开发机上安装 Visual Studio 2022 的 C++ x64 生成工具及 Windows 11 SDK 26100。下列命令在普通权限下运行。构建脚本可按固定摘要获取微软 WDK 26100.6584，也可用 `-WdkRoot` 指定本机 WDK 根目录。它先运行芯片与固件目录测试，再构建驱动并运行 InfVerif、Inf2Cat。目录生成验证的是打包格式，产物仍为未签名开发包。[微软 WDK 包](https://www.nuget.org/packages/Microsoft.Windows.WDK.x64/10.0.26100.6584) · [微软驱动签名说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing)

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1
pwsh -File tools/Ax101Identity/Test-Identity.ps1
pwsh -File tools/Ax101Identity/Read-Identity.ps1 -Json
```

如需验证包含真实固件的开发包，将指定公开版本的 `iwlwifi-so-a0-hr-b0-89.ucode` 和同版本 `LICENCE.iwlwifi_firmware` 放在同一目录，给构建命令加上 `-FirmwareFile <文件路径>`。构建过程核验两个输入的 SHA-256，保留 Intel 原始许可，并在实物文件上验证 13,944 字节的 IML 引导镜像、15 段 LMAC、15 段 UMAC 和 20 段分页数据。[固件文件](https://gitlab.com/kernel-firmware/linux-firmware/-/raw/22a6c7dcc1d90b6026c56e168aad2d812e3bf54b/iwlwifi-so-a0-hr-b0-89.ucode) · [该版本 Intel 许可](https://gitlab.com/kernel-firmware/linux-firmware/-/raw/22a6c7dcc1d90b6026c56e168aad2d812e3bf54b/LICENCE.iwlwifi_firmware)

驱动进入工作电源状态后，从本设备的固定识别寄存器取值，精确匹配目标才读取驱动包内的固定文件。身份查询返回 `IntelDriverActive` 时，硬件由 Intel 原厂驱动管理。旧版的 `ValidatedImageLayout` 表示镜像已在主机内存通过校验。本版的 `HostBootBuffersPrepared` 表示当前设备实例曾完成主机端的启动缓冲区准备。分配失败时记录 `BufferPreparationFailed` 和 Windows 错误码。缓冲区在退出 D0 时释放。

Windows 可能把某个设备缓冲区的末尾恰好分在 4 GiB 地址边界上。遇到这种映射时，驱动保留该块，再向 Windows 申请另一块，每个缓冲区最多尝试三次，并释放所有未采用的块。固件、启动数据和无线收发队列共用此逻辑。离线回归覆盖了初次成功、重试成功和资源耗尽。是否在这台 AX101 上发生过这种分配，仍无实机记录。[Intel 驱动的边界处理](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/pcie/ctxt-info.c#L12-L45)

硬件启动限定为 SoF/HR1 目标（硅片修订号 `0x430`、射频标识 `0x0010C000`）、两个 MSI-X 向量以及摘要匹配的固件。只有从硬件接收队列解码出有效的 ALIVE v6 才记录 `FirmwareAliveReceived`，其中包含固件状态和 UMAC/LMAC 版本。等待超时会报告 `AliveTimedOut`。诊断属性 `RadioRuntime` 单独列出当前电源周期、获准信道、温控确认、接收中断批次以及公告提交、回收和发送成功计数。休眠、设备移除和故障均触发停止流程。无法确认网卡停止 DMA 时会尝试功能复位，仍未确认则保留缓冲区并报告故障。

首次验证固件启动时，可以构建专用的 KMDF 诊断包。将下面的路径指向固定 Intel 固件，固件许可文件需在同一目录中。

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -AliveOnly -FirmwareFile <固件路径> -AttestationCab
```

此命令生成待签的 `MarcoDropAx101-alive-only-unsigned.cab`，设备管理器中的名称是 `MarcoDrop AX101 firmware ALIVE probe`，版本为 `0.1.0.14`。它与完整驱动 `0.1.0.13` 使用同一套固件启动等待逻辑。网卡报告就绪且驱动提交本次接收缓冲区后，驱动会响应接收中断，并在两秒等待窗口内每隔最多 20 毫秒复查队列。当同批通知中出现固件错误，或读取期间发生取消、致命中断时，驱动会报告失败。探针还要确认网卡已停机，才会发布本次成功记录。

实机验证使用 `Watch-RoundTrip.ps1` 依次记录原 Intel 驱动、MarcoDrop 当次启动的固件回执，以及原 Intel 驱动恢复。验收工具核对同一轮采样的驱动包和固件版本字段；出现矛盾时会保留失败原因。0.1.0.6 用户态探针曾读到 `NEVO_RESET=1`，当时在启动固件前即退出。独立内核驱动在接管后的冷启动阶段也会检查这一位；其当时的实机读数仍待验证。

常规无线驱动使用相同构建命令并省略 `-AliveOnly`。两种 CAB 都包含 SYS、INF、CAT、匹配的 PDB、固定 Intel 固件及许可，构建脚本会解包并逐一核对文件。在使用零售版 Windows 的安全启动策略进行实测前，内核驱动需要受信任的签名。微软提供面向测试的 attestation 签名，需通过合格的硬件开发者账户提交。驱动绑定实体卡期间会占用 AX101，日常 WLAN 使用 Intel 原厂驱动。[微软签名选项](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)

#### 在 Windows 上读取 AX101 芯片标识

独立的 UMDF 2.31 探针只匹配 `PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11`。绑定成功后，它在设备进入 D0 时读取芯片修订号和射频标识，并发布带 UTC 时间的设备属性。设备退出 D0 时清除记录。以下命令分别生成未签名开发包和查询当前设备，两条命令都不会切换网卡驱动。

探针 `0.1.0.4` 在修订值 `0x430`、射频标识 `0x0010C000` 的板卡上额外读取两个控制寄存器。读取器的 `PhysicalReadiness` 包含当时的 MAC 时钟、休眠、硬件射频开关、NIC_READY、MAC 访问请求和初始化请求位，还会报告 Windows 分配给本次探针的消息中断描述符条数。时钟位表示采样时的供电状态，描述符条数反映资源分配。这两个值都不能证明固件已启动或中断已经触发。探针保留原有的 160 字节寄存器窗口，仅执行读取。先前的 MDU1 记录仍可用同一工具解码。[Intel 的控制寄存器定义](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/iwl-csr.h)

2026-11-23 在安全启动开启、nekodrop 停止的 Windows 实机上，`0.1.0.4` 进入 D0 并发布了当次样本。六个状态位中，仅硬件射频开关允许无线工作；采样时 MAC 时钟就绪位为 0。本次绑定获得的消息中断描述符为 0。测试后，同一张 AX101 已交还给 Intel `Netwtw14 23.150.0.4`，设备状态正常，本次临时证书和驱动包均已清除。固件启动及独立链路上的 iPhone 投送仍待实测。

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -UmdfIdentity
pwsh -File tools/Ax101UserRadio/Read-Probe.ps1 -Json
```

#### AX101 冷启动时钟实验

在上一次只读实测中，`NIC_READY`、`INIT_DONE`、`MAC_CLOCK_READY` 均为 0。Intel 的早期探测流程先申请网卡控制权，再置位 `INIT_DONE` 并等候时钟。独立的 UMDF 实验包 `0.1.0.5` 针对这台 SoF/HR1 板卡执行这一步。以下命令只构建实验包。[Intel 的早期探测流程](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/pcie/drv.c#L1388-L1408)

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -UmdfColdClock
```

实测期间实验包会短暂独占 Wi-Fi 网卡。取得控制权后，它请求时钟，并记录是否观察到时钟就绪。清理阶段检查停机应答，执行网卡控制器复位，再读回控制位。若所有权丢失或设备消失，实验会记录停在了哪一步。读取器的 `ColdClock` 分别给出时钟观察结果和清理结果。Windows 交还测试还会复核原 Intel 驱动、设备状态和 WLAN 接口报告的 802.11ax 能力。验证固件 `ALIVE` 和 iPhone 直传需要后续独立测试。

2026-11-23 在同一张 AX101 上实测，`0.1.0.5` 报告 `Flags=0`、`AttemptReason=UnexpectedControlState`。这组结果定位在首次读取复位寄存器后的检查，实验在申请控制权前退出。此次没有向网卡写入命令。随后 Intel `23.150.0.4` 恢复正常，Windows WLAN 接口再次报告 802.11ax 能力。本次记录仅保留汇总原因，无法从中还原具体置位组合。

`-UmdfColdClock -ResetDiagnostics` 构建 `0.1.0.6`，在同一次初始读取中记录停机请求、总线主控已停止和三个复位相关标志。读取器在 `ColdClock.ResetBeforeClaim` 中列出各标志；未取得有效读数时返回 `null`。此选项保留原有的停止条件和实测流程。

在这台 AX101 的 `0.1.0.6` 记录里，五个已采样的指示中只有 `NEVO_RESET` 置位。读取器在 `ColdClock.StopDetail` 中给出该次停止的位置。Intel 的驱动在休眠恢复时也读取此位，判断网卡是否经历过复位。一次采样无法区分复位发生的时刻与持续时间。[Intel 对 NEVO_RESET 的判定](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/pcie/trans.c#L1637-L1645)

`-UmdfBufferCapability` 构建 `0.1.0.8`，使用 25H2 WDK 为 UMDF 2.35 指定的编译目标 `WIN11_GE`。此版本已通过离线构建，能否在本机加载仍待验证。探针设计为先核对 AX101 芯片和射频型号，再向 Windows 申请 4096 字节的设备缓冲区，读取实际长度并释放对象。固件启动另需网卡返回 ALIVE。[微软 WDK 发行包](https://www.nuget.org/packages/Microsoft.Windows.WDK.x64/10.0.26100.6584) · [微软 WDF 版本兼容说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/building-a-wdf-driver-for-multiple-versions-of-windows)

**Windows 2.35 驱动加载诊断。** 2026-11-24 用微软调试符号复核了本机已有的三份 Windows 错误报告。AX101 测试包两次、软件对照包一次，均在 Windows 注册 UMDF 驱动时，由 `FxLibraryIsV35DriverAllowed` 调用 `ReportDdiFunctionCountMismatch` 报错。三次都发生在进入设备工作状态之前。系统事件 10117 中记录的预期和实际函数数均为 287。本机框架的静态表也含 287 个函数和 80 项结构，MarcoDrop 准备固件所需的七个函数在对应位置均有匹配的实现符号。调用栈定位到了版本准入检查；错误报告没有说明未满足哪一项条件。新版固件包本身尚无实机加载结果。[微软 UMDF 加载诊断](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/determining-why-the-umdf-driver-fails-to-load-or-the-umdf-device-fails)

**软件设备对照（2026-11-23）。** 在同一台 Windows 11 25H2（26200.9974）上，用微软 WDK 26100.6584 的标准 MSBuild 工具链构建同一份极简驱动，分别指定 UMDF 2.33、2.35，最低版本均设为 2.33。2.33 的软件设备进入 D0 并发布标记 233。2.35 的软件设备返回 PnP 错误 31，系统再次记录 10117 和 10121，其中 10117 的实际和预期计数均为 287。两个软件设备、驱动包和临时信任均已清理。Intel 驱动全程管理 AX101。这次对照将失败缩小到 Windows 加载 2.35 驱动的阶段；网卡的固件加载能力仍待另外验证。

对照工程位于 `drivers/umdf-load-control/MarcoDropLoadControl.vcxproj`。使用 VS 2022 的 WDK 开发环境执行下列命令，两份产物分别写入工程的 `bin/x64/Release/MarcoDropLoadControl33` 和 `MarcoDropLoadControl35` 目录。安装文件只匹配这两个独立的软件设备。

```powershell
msbuild drivers/umdf-load-control/MarcoDropLoadControl.vcxproj /p:Configuration=Release /p:Platform=x64 /p:MarcoControlMinor=33
msbuild drivers/umdf-load-control/MarcoDropLoadControl.vcxproj /p:Configuration=Release /p:Platform=x64 /p:MarcoControlMinor=35
```

本机微软签名的 `WUDFx02000.dll`（文件版本 10.0.26100.9818）包含框架版本字符串 `02.035.0`。此前运行过的 2.35 软件对照包以 2.33 为最低版本。最低版本为 2.35 的 `ROOT\MARCODROPLOADCONTROL35EXACT` 对照包仅经过构建和 INF 校验；现有调用栈没有证据表明提高最低版本能改变准入结果。以下命令可复现离线构建。[微软多版本驱动说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/building-a-wdf-driver-for-multiple-versions-of-windows)

```powershell
msbuild drivers/umdf-load-control/MarcoDropLoadControl.vcxproj /p:Configuration=Release /p:Platform=x64 /p:MarcoControlMinor=35 /p:UMDF_MINIMUM_VERSION_REQUIRED=35
```

#### 用户态后端准备 AX101 固件

`-UmdfFirmwareStaging` 构建独立的 `MarcoDropAx101Firmware` 包。准备设备时，驱动检查 Windows 当次分配的中断资源，并为可用的独占消息建立中断对象。进入 D0 后，驱动核对板卡和射频标识，从自身驱动包目录读取指定固件，校验完整长度及 SHA-256，再建立固件目录和接收队列。Windows 完成中断连接后，驱动通过 `FirmwareInterruptResources` 事件记录资源数、对象数和前两个消息的连接状态。这个版本的结束位置在首次向网卡提交固件之前。它不会启用网卡的中断源，事件也不代表芯片已经发过中断。退出 D0 或移除时，驱动释放本轮准备的缓冲区。

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -UmdfFirmwareStaging -FirmwareFile <固定固件文件路径>
```

构建测试使用固定固件和模拟 WDF 分配器，逐字节核对 51 个缓冲区里的 1,494,816 字节，并逐一验证每处申请失败都能完整回收。真实设备上的准备成功记录使用 `MDU6` 格式，只发布段数、字节数和本次采样信息。固件真正运行仍需接收队列返回本次启动的 `ALIVE`。此包尚未在实体 AX101 上加载。

生成带 MarcoDrop 测试签名的用户态驱动包时，在构建命令中加上 `-LocalSign`。每次构建使用一张新的代码签名证书，私钥不可导出，签完目录文件便删除私钥。构建目录中会留下公开证书 `MarcoDropAx101Identity.cer` 和 `package` 中的 INF、DLL、CAT 三个文件。

拿到这样的包后，可用下面的命令核对签名和包内文件。如果从发布者另外拿到了公开证书的 SHA-256 指纹，可以用 `-ExpectedCertificateSha256` 指定它。签名检查和 Windows 是否信任该发布者会分别显示。生成和验证这个包均可在 Intel 驱动继续管理网卡时完成。

```powershell
pwsh -File tools/Ax101UserRadio/Verify-Package.ps1 -PackageDirectory .\package -CertificateFile .\MarcoDropAx101Identity.cer -Json
```

`IntelDriverActive` 表示当前由原厂驱动管理。实机绑定受信任的探针包后，`HardwareIdentityRead` 表示已读到两项芯片标识，`FirmwareAlive` 留空。验证独立固件启动时，须在安全启动开启、nekodrop 关闭的条件下取得本次网卡返回的 ALIVE。已有 KMDF 观察器 `pwsh -File tools/Ax101Identity/Watch-RoundTrip.ps1 -Observe -Json` 会核对同一块卡的原 Intel 驱动、本轮固件回执和 Intel 交还结果。原生隔空投送还需单独确认 iPhone 可见 MarcoDrop、发送成功，并在 Windows 收件目录核对照片。

在 Intel 驱动管理网卡时，运行 `pwsh -File tools/Ax101Identity/IntelHandback.ps1 -SaveBaseline .\intel-baseline.json -Json` 可记录本机原厂包，并检查 Windows 为该卡列出的恢复候选。已有基线可用 `-BaselineFile .\intel-baseline.json -Json` 复核。`AlreadyIntelNoHandoff` 表示原厂驱动已在工作。实测交还需要先由 MarcoDrop 接管，再恢复同一实体卡的原厂驱动，并由观察器核对结果。

#### 在保留安全启动的 Linux 上验证实体卡

原生启动带有受信任引导程序、内核及 `iwlwifi` 模块的 Linux，可以观察同一块 PCI 网卡的 Intel 固件启动回复。使用 Ubuntu 的发行版签名组件时无需个人 EV。对于支持 `CONFIG_IWLWIFI_DEBUG` 并采用此回调格式的内核，本次 Linux 启动可临时加入参数 `iwlwifi.debug=0x10000`，在固件首次启动时记录回调。进入系统后运行下方命令。脚本读取 UEFI 安全启动变量、完整 PCI 身份、绑定驱动和本次启动的内核消息，只输出所需字段。[Ubuntu 安全启动](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/) · [Intel 固件调试类别](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/iwl-debug.h#L145-L147) · [Intel 的 ALIVE 回调](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/mvm/fw.c#L218-L225)

```sh
sudo python3 tools/intel-firmware/check_linux_alive.py
```

`LinuxAliveObserved` 和 `0xcafe` 表示这块 AX101 的 Linux 驱动在本次启动中收到了成功状态。仅有固件加载记录时输出 `LinuxAliveUnobserved`。验证 MarcoDrop 自己的 Windows 启动和中断路径，需在 Windows 下加载获信任的 MarcoDrop 驱动，再读取其设备诊断。微软要求提交组织的硬件开发者账户关联有效 EV，个人可以与愿意审核并提交项目的合格组织合作。[微软签名资格](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)

### 桌面应用

#### 专用 IPv6 链路和照片联测

首次发现对端时，驱动先开放这个对端的 mDNS、IPv6 邻居发现和收件 TCP 握手，Windows 因此可以发布本机的 AirDrop 服务。完整数据传输有两条确认路径。一条匹配驱动的单播探测、固件发送结果和对端邻居回复。另一条匹配对端 TCP SYN、Windows 的 SYN-ACK 及其固件发送结果、对端确认序号。两种路径都保留相同的专用接口。换对端、关闭等待或电源周期变化会撤销旧会话。固件发送成功、对端往返和第三方空口抓包是不同的证据，本版没有这台 AX101 的独立抓包记录。

桌面使用 Wintun 建立名为 `MarcoDrop-AX101`、GUID 为 `630eaf94-fad4-4323-901b-fd2481db0a18` 的接口，在该接口的 IPv6 地址及 TCP 8773 启动收件服务并注册 `_airdrop._tcp.local`。桌面包内含官方 x64 Wintun 0.14.1 与原始许可，运行时还会检查 DLL 摘要。创建并配置专用网络接口需要 Windows 网络管理权限。系统拒绝时，收件台会显示原因。普通本机测试无需创建适配器。用 `scripts/package.ps1 -WintunArchive <官方 Wintun ZIP 路径>` 可重建含此组件的桌面包。[Wintun](https://www.wintun.net/) · [Windows IPv6 地址配置权限](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry)

在项目根目录运行下列命令，可复现同一张测试 PNG 的发现、拒收、同意和传输。先按上文安装 WDK 构建依赖，另备 .NET 8 和 Rust/Cargo。Cargo 根据随源码提供的锁文件构建测试用 TCP/IP 栈。该栈仅供测试使用。下方的回放 DLL 来自当前源码构建，其所有固件回复均由模型生成。

```powershell
pwsh -File drivers/ax101/Build-Driver.ps1 -ReplayModel
$model = (Get-ChildItem artifacts/ax101-driver/build-*/MarcoDropAx101Replay.dll | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
dotnet run --project tests/Ax101Ipv6Checks -c Release
dotnet run --project tests/AwdlReceiverChecks -c Release -- --native-model $model --native-port
dotnet run --project tests/Ax101Ipv6Checks -c Release -- --native-port $model
```

两端先通过 PSF/MIF 公告发现对方。在同一条 AWDL 会话上，测试发送 IPv6 多播 PTR 查询，从应答的 PTR、SRV、TXT 和 AAAA 记录中找到已选对端的收件端口，再建立 TCP 连接。DNS 应答由测试程序按 Windows 注册的服务字段生成。两个内存网络设备上的 smoltcp 负责 TCP。加上 `--native-port` 后，收件侧的每一个数据报都经过桌面实际使用的设备接口编码和驱动 C 语言收发队列，并逐字节核对。模拟端口从发现阶段开始，用 smoltcp 生成的三次握手和模拟固件完成通知升级到完整数据传输，全程使用同一个接口标识。测试将 TCP 字节流交给 Windows 回环地址 `::1` 上的实际 TLS 收件服务。首次拒收后目录为空，第二次同意后保存一张 345,993 字节的 PNG，SHA-256 为 `6ffaf86bbfdfaf664ae786daf79b546122e6f0bed876368e8915805c51d637bf`。测试无需创建实体接口，远端实机收件计数为零。iPhone 列表可见性、真实无线传输耗时和 Windows 在专用接口上的实际 DNS-SD 广播仍需实测。[smoltcp](https://docs.rs/smoltcp/0.12.0/smoltcp/) · [AWDL 报文规范](https://github.com/t4t5/owly/blob/658980a647696bdc45ac92e106f83fd9234517fe/docs/SPEC.md)

在 Windows 上安装 .NET 8 SDK。下列命令从源码根目录运行；回环验证另需 Python 3.9 或以上。

```powershell
dotnet build MarcoDrop.sln -c Release -warnaserror
dotnet run --project tests/BluetoothChecks -c Release
dotnet run --project tests/ReceiverEvidenceChecks -c Release
python tests/loopback.py
python tests/pipelining.py
dotnet publish src/MarcoDrop.Desktop -c Release -r win-x64 --self-contained false -o artifacts/windows-x64
```

运行 `./scripts/package.ps1` 会在 `artifacts` 中生成独立源码 ZIP 与 Windows x64 ZIP。Windows 包内含同一份源码压缩包和 GPLv3 全文。

在没有专用无线接口的 Windows 桌面，可以运行 `./tests/desktop-smoke.ps1 -Archive ./artifacts/MarcoDrop-1.0.1-win-x64.zip`，复验便携模式下的无线检查窗口、收件确认、拒收、保存和退出。加上 `-LoopbackOnly` 可跳过无线检查窗口，只验证本机收件流程。

### 在已知可用的无线链路上单独验证接收协议

`tests/DeviceReceiver` 供开发者自愿使用。它要求电脑上已经存在名为 `awdl0` 的 Wintun 接口及可用的链路本地 IPv6 地址。先运行 `dotnet run --project tests/DeviceReceiver -- --probe` 可只读检查。要进行实机联调，请从终端运行以下命令，并在 iPhone 的原生隔空投送列表中选取该测试名称：

```powershell
dotnet run --project tests/DeviceReceiver -- --inbox "$PWD/test-inbox" --name MarcoDrop-Test --port 8772
```

工具只向选定的链路地址绑定并发布服务。终端的 `READY` 表示本地注册成功，`OFFER` 表示收到文件请求。使用上述命令时，在终端输入 `accept` 或 `decline`。加入 `--confirm-window` 可改用 Windows 弹窗。核对发送方和文件后，在 15 秒内点击“是”接收。默认按钮为“否”，按 Esc、关闭、超时或取消都会拒绝。终端的 `SAVED` 表示文件已落盘。`quit` 会关闭监听、撤下公告。

输入 `status` 可查看本次测试的累计计数，服务结束时输出 `SUMMARY`。`RemoteTls` 是已建立的远端 TLS 连接数，`RemoteDiscover` 是已回复的发现请求数，`RemoteAsk` 是已解析的文件请求数（包括后来拒绝的请求），`RemoteConfirmedFiles` 是人工同意后已写入的远端文件数。只有能在指定链路上确认来自其他设备的事件才计数。一次 iPhone 实机收件仍需核对手机端状态、落盘文件及无线后端来源。桌面版正常启动时只使用其原有的独立接口规则。

通过 `dotnet publish tests/DeviceReceiver -c Release -r win-x64 --self-contained false -o artifacts/device-test` 可以另行构建实机工具。双击产物中的 `Start-MarcoTest.cmd` 会启用 Windows 确认窗口，在已有链路的 8770 端口上启动 5 分钟的人工收件测试。文件保存到工具旁边的 `inbox`。端口已被其他程序占用时，测试工具会报告绑定失败并退出。

回环测试在临时文件夹中启动单独的接收进程，使用 Python 标准库独立编码报文，检查发现、接受与拒绝、授权作用域、分块上传、中文文件名、多文件提交以及重名保护。它在单台电脑上运行。
