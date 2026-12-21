# 开发进度

更新日期：2026-12-21

## Phase 1 当前状态

已完成并可运行：

- Rust 工作区：`aether-core`、`aether-cli`、`aether-ffi`
- 原创 AetherConf（TOML）解析与校验
- Surge 风格分段配置、Clash 风格子集、sing-box JSON 子集的导入，以及兼容性报告
- 规则引擎：DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX、IP-CIDR、IP-CIDR6、DST-PORT、AND、OR、NOT、FINAL
- 域名 Trie、IP 前缀树、规则命中解释、重复规则检查
- 本机 mixed 端口上的真实 HTTP 代理和 SOCKS5 CONNECT
- 出站 DIRECT、HTTP CONNECT、SOCKS5
- 仅监听 127.0.0.1 的控制接口，请求需要令牌
- 连接日志与字节计数
- macOS / iOS SwiftUI 应用骨架，含总览、分流、活动、工具、设置
- iOS Packet Tunnel 扩展可以编译；启动时明确失败，避免伪装成已接管系统流量

明确未完成：

- 用户态 TUN 协议栈与系统流量接管
- DNS 引擎、策略组、订阅更新
- Shadowsocks 及后续加密协议
- GEOIP / GEOSITE / 进程 / SSID 等规则
- Rewrite、脚本、插件、私有网络、CLI 以外的 REST/MCP 完整面
- tvOS 应用
- 真机签名与 App Store 打包

## 本阶段验证

- `cargo test --workspace`：规则、配置、拒绝策略、HTTP/SOCKS 真实转发、SOCKS5 出站、控制接口鉴权均通过
- CLI 通过 mixed 端口把真实 HTTP 请求转发到本地源站，并记录下行字节
- `xcodebuild` 已成功编译 macOS 应用和 iOS Simulator 应用

## 阻塞

当前环境没有用户的 Apple Developer 证书、Provisioning Profile 和 Network Extension entitlement。真机 Packet Tunnel、系统 VPN 和商店分发因此不能验证。本地代理和规则引擎不受这项阻塞影响。
