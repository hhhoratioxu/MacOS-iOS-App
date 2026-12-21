# AetherRoute Phase 1 架构

AetherRoute 的原生配置格式是 `aetherroute` 版本 1，不是 Surge、Quantumult X、Loon、Clash 或 sing-box 格式的别名。外部配置只能导入并转换成该格式。

## 模块

| 模块 | 职责 |
| --- | --- |
| `aether-config` | 解析、校验、导入，并生成兼容性报告 |
| `aether-rules` | 首条命中路由，返回解释轨迹 |
| `aether-proxy` | HTTP 与 SOCKS5 入站、直连、HTTP CONNECT 出站、SOCKS5 出站 |
| `aether-tun` | Linux TUN 设备、报文解析、ICMP 回显 |
| `aether-engine` | 绑定真实监听端口，按配置启动可选 TUN |
| `aetherroute` | 命令行：validate、import、explain、run |
| `aether-ffi` | 给 Apple 宿主使用的 C ABI |
| `apps/apple` | 原创 SwiftUI 界面和 Packet Tunnel 源码 |

## 数据路径

1. 客户端连到 HTTP 或 SOCKS5 监听端口。
2. 适配器解析目标主机、端口和源地址。
3. 规则路由器给出出站名称和命中解释。
4. 出站适配器建立真实 TCP 连接；`reject` 直接拒绝。
5. 双向转发真实字节。测试对照本地源站响应正文，不接受伪造的已连接状态。

## TUN

Linux 上，具备 `CAP_NET_ADMIN` 时可以创建 `aether0`，把进入隧道的 ICMP Echo 在用户态应答。TCP/UDP 报文会被解析，但 Phase 1 还没有把任意 TCP 流终止后再走代理出站。Apple 上的 Packet Tunnel 在引擎库未链接、且没有完成报文转发之前启动失败，不会显示已连接。

## 平台受限规则

- `process-name` / `process-path`：Linux 可在提供进程信息时匹配；iOS、iPadOS、tvOS 不可用。
- `ssid` / `network-type`：只有宿主提供上下文时才匹配。本机构建不读取 SSID。
- `geoip` / `geosite` / `asn`：需要本地数据集。仓库不捆绑商业地理库。数据集缺失时规则不命中，并在解释里标记不可用。
- `user-agent` / `url-regex`：只对 HTTP 代理请求有意义。
