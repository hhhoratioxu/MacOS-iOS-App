# AetherRoute 架构

AetherRoute 是独立实现的网络代理与调试产品。控制面使用 Apple 原生应用，数据面使用可跨平台复用的 Rust 网络内核。配置格式为原创的 AetherConf，不复制 Surge、Quantumult X、Loon、Clash 或 sing-box 的专有实现。

## 分层

```
┌─────────────────────────────────────────────┐
│  Apple Apps  iOS / iPadOS / macOS / tvOS    │
│  SwiftUI · 本地控制客户端 · Packet Tunnel    │
└──────────────────────┬──────────────────────┘
                       │ localhost + token
┌──────────────────────▼──────────────────────┐
│  Control API  仅 127.0.0.1                  │
│  状态、连接日志、配置重载、规则解释          │
└──────────────────────┬──────────────────────┘
                       │
┌──────────────────────▼──────────────────────┐
│  Rust Engine                                 │
│  Inbound HTTP/SOCKS5 → Rule Engine → Outbound│
│  DIRECT / HTTP / SOCKS5                      │
│  后续：DNS、策略组、更多协议、TUN netstack   │
└─────────────────────────────────────────────┘
```

## 为什么数据面用 Rust

- Network Extension 内存预算紧，无 GC 的原生代码更容易控制峰值内存。
- 同一套内核以后可编译到 Windows、Android、Linux。
- 通过静态库和 C ABI 交给 Swift 调用，避免在扩展进程里再拉起独立运行时。
- 依赖限定在 MIT、Apache-2.0、BSD 等宽松许可证。

Go 的开发效率更高，但 GC 和运行时体积对 Packet Tunnel 不友好，因此不作为 Apple 数据面的首选。

## Phase 1 已落地的数据路径

1. 应用或 CLI 加载 AetherConf。
2. 引擎在本机监听 mixed 端口，同一端口识别 HTTP 代理和 SOCKS5。
3. 每个连接提取目标主机、端口和协议，交给规则引擎。
4. 规则按书写顺序匹配，命中后选择 DIRECT、HTTP 或 SOCKS5 出站。
5. 双向转发真实字节流，并记录连接结果。失败会返回真实错误，不会伪造成功。

系统级接管流量需要 Packet Tunnel。当前环境没有 Apple 开发者签名和 Network Extension entitlement，因此 Phase 1 先提供可验证的本地代理模式。TUN 扩展代码会进入工程，但在获得 entitlement 之前不能当作已可在真机接管流量。

## 配置

原生格式为 TOML，扩展名 `.aether.toml`。导入器负责把其他客户端的公开配置语法转换成 AetherConf，并对无法等价转换的字段给出兼容性报告。

## 安全边界

- 控制接口默认只监听 `127.0.0.1`，请求必须带本地令牌。
- 不上传订阅，不采集用户流量内容。
- HTTPS MITM 不属于 Phase 1，默认关闭。
- 日志对密码、令牌和 URL 中的用户信息做脱敏。
