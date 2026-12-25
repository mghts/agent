# monitor-agent

[monitor](https://github.com/mghts/monitor) 的节点 Agent。采集本机指标，经 WebSocket 上报 Hub。

Linux 提供静态链接单文件。macOS 和 Windows 提供原生命令行二进制。

## 特性

- Linux 直接读 `/proc`、`/sys/class/net` 与 `statvfs`，内存对齐 `free(1)` 的 used 列，磁盘对齐 `df(1)` 的 Used 列
- 无状态：不写文件，不保存跨重启的数据，流量累加由 hub 负责
- token 走 `Authorization` 头，不进反向代理的 access log
- 非回环地址拒绝明文 `ws://`

## 安装

### Linux

在 hub 的面板添加节点，复制生成的命令在目标主机执行：

```bash
curl -fsSL https://your-hub/install.sh | sh -s -- --server https://your-hub --token <token>
```

安装脚本识别 systemd 与 OpenRC，二进制装到 `/opt/monitor/monitor-agent`，token 写入
`/opt/monitor/agent.env`（0600）——和 hub 同一个目录，那台机器上只有这一处要看。

Agent v1.3.0 起可在安装时附加 `--manage-upgrades`，以使用 Hub 的[后台批量升级](https://github.com/mghts/monitor#从后台批量升级-agent)。已安装的节点可用 `--upgrade --manage-upgrades` 启用，沿用原配置和 token。后台升级要求 HTTPS Hub，回环地址可使用 HTTP。

### macOS 和 Windows

支持桌面一键安装的 Hub 可在「节点」页生成命令。macOS 在当前用户的终端执行，Windows 在 PowerShell 执行。
安装器从 Hub 下载并校验二进制，立即启动 Agent，并在当前用户下次登录时自动启动。Hub v1.8.0 和 Agent v1.5.0 起支持在「更新」页一键升级。已安装旧版的节点需先用原节点的安装命令升级一次。

### macOS 和 Windows 手动运行

从 [Agent Releases](https://github.com/mghts/agent/releases) 下载 v1.4.0 或更新版本的二进制和同一版本的 `sha256sums.txt`。

| 系统 | 文件 |
|---|---|
| macOS Apple Silicon | `monitor-agent-aarch64-apple-darwin` |
| macOS Intel | `monitor-agent-x86_64-apple-darwin` |
| Windows x64 | `monitor-agent-x86_64-pc-windows-msvc.exe` |
| Windows ARM64 | `monitor-agent-aarch64-pc-windows-msvc.exe` |

用 `shasum -a 256 文件名`（macOS）或 `Get-FileHash 文件名 -Algorithm SHA256`（Windows）校验文件。确认与清单中的同名条目一致后，改名为 `monitor-agent`（macOS）或 `monitor-agent.exe`（Windows）。
macOS 还需执行 `chmod +x monitor-agent`。

启动参数见下文「运行」。手动启动的 Agent 在终端前台运行，按 Ctrl+C 停止。桌面节点通过 Hub 安装器启用后台升级。

两种系统都会上报 CPU、内存、磁盘、网卡流量、进程数和运行时间。macOS 的磁盘指标取启动数据卷，Windows 统计本地可写的固定卷。
TCP 和 UDP 数值以 `0` 占位。Windows 可在命令行手动给 `--iface` 传带空格的网卡名，例如 `--iface "Wi-Fi 2"`。

从 v1.6.0 起，Linux、macOS 和 Windows 的 Agent 会优先识别容器和虚拟机，再根据可读的硬件信息识别物理机。
识别为物理机时，`virt` 字段为 `physical`。信息不足时为 `unknown`。

## 运行

```bash
monitor-agent --server https://your-hub --token <token>
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `--server` | 必填 | hub 地址，也可用 `MONITOR_SERVER` |
| `--token` | 必填 | 节点 token，也可用 `MONITOR_TOKEN` |
| `--interval` | 1 | 上报间隔（秒），1–3600 |
| `--iface` | 空 | 流量统计的网卡，逗号分隔，也可用 `MONITOR_IFACE`；见下 |

### 统计哪些网卡的流量

在 Linux 上，默认规则是同一份线上的字节只数一次：lo、容器与虚拟机网卡、隧道不计；bond、网桥、VLAN、macvlan
这类叠在别的网卡上的设备也不计，只计它们底下的那块。除了按名字，还按内核给出的链路类型、`DEVTYPE`、
`lower_*` 链接和所属网桥判断，改过名的隧道、网桥，以及挂在网桥上的虚拟机 tap（如 libvirt 的 `vnet0`）
和容器 veth 同样认得出。PPPoE 只认 OpenWrt 的 `pppoe-wan`：pppd 拨号的
`ppp0` 默认照计，因为 LTE 拨号时它是唯一的链路，用 pppd 拨 PPPoE 的机器要用 `--iface` 指定。

转发流量的机器（软路由、桥接了软路由的宿主机）上，同一个包会经过两块真网卡，哪块面向运营商只有
使用者知道，这时用 `--iface`：

- `--iface eth1` 或 `--iface pppoe-wan`：只统计列出的网卡，写全名时内置规则不再生效
- `--iface -eth0`：从本来会计入的网卡里去掉一块（如软路由的 LAN 口），`-` 开头的都是排除，排除优先于列出。
  一批机器都有一块同名的内网网卡时，一条批量命令就能在每台上去掉它
- 只认完整的网卡名，不支持通配

启动时打印一行 `counting traffic on: ...`，列出此刻计入的网卡。所计网卡的集合一旦变化（改了 `--iface`、
网卡增减或被重新归类），上报的 `boot_id` 也跟着变，hub 重新对基线，不会把新旧两组读数之差记成流量。

## 上报字段

`src/collect.rs` 中的 `Facts` 与 `Metrics` 两个 struct 直接序列化为线上 JSON，是字段的权威定义。

- **`Facts`** 连接时上报一次：主机名、系统、内核、架构、机型（`virt`）、CPU 型号与核数、内存与磁盘总量、本机 IPv4 / IPv6（每族一个，公网地址优先；IPv6 不取临时地址和已废弃地址）
- **`Metrics`** 每 `--interval` 秒上报：CPU、负载、内存、swap、磁盘、网卡收发速率与内核累计计数器、TCP / UDP 连接数、进程数、运行时间

`net_rx_total` / `net_tx_total` 为所计网卡的内核 lifetime 计数器之和，原样上报。Linux 的 `boot_id` 取自
`/proc/sys/kernel/random/boot_id`，macOS 和 Windows 使用主机名和启动时间，后接 `/` 与所计网卡集合的摘要，标明这两个读数在哪段区间内可以相减，
是 hub 判定计数器重新开始的唯一依据，**不要删**。`iface` 回报当前的 `--iface`，供面板显示与预填。

连接 hub 时逐个尝试解析出的地址，除最后一个外每个限 5 秒。网卡上只有内网 IPv4（NAT）时先连 hub 的
IPv4：NAT 的公网地址不在网卡上，hub 只有看到一条 IPv4 连接才知道它。

协议说明见文档站的[架构与协议](https://monitor-document.pages.dev/dev/architecture)。

## 网络检测

从 Agent 1.7.0 和 Hub 1.15.0 起支持网络检测。Agent 1.8.0 配合 Hub 1.17.0 可查看五家邮件服务商的出站连接结果。沿用已有连接和节点凭据，无需安装 Bash 脚本、开放新的入站端口或在节点配置第三方密钥。旧 Hub 仍可接收常规指标。

在 Hub 后台「网络检测」按节点开启。流媒体检测从节点直连选定平台，可选 DNS 比对。IP 质量检测通过 ipify 或 icanhazip.com 获取出口地址，由 Hub 负责黑名单查询。可选的 TCP 25 出站检测只建立 TCP 连接，不发送邮件。支持多目标检测的 Hub 和 Agent 配对后会分别连接 Gmail、Outlook、Yahoo、QQ 和 163 的固定收件服务器。旧版配对只检测 Gmail。

任务只接受预设平台、协议和有限范围内的并发、超时及重试参数。没有 IPv6 路由、TLS 验证失败、超时或服务拒绝请求时可能无法判断解锁状态。升级和验收步骤见 [Hub 网络检测说明](https://github.com/mghts/monitor/blob/main/NETWORK_CHECKS.md)。

## 构建

需要 Rust stable。

```bash
cargo build --release
cargo test
cargo clippy --all-targets
```

推送 `v*` tag 后，`.github/workflows/release.yml` 构建各平台二进制，并发布校验清单和签名。

## 许可

MIT
