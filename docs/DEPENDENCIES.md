# 依赖与许可证

原则：只引入实现当前阶段所必需、许可证允许商业分发的库。新增依赖前核对其 SPDX 许可证。

## Phase 1 计划依赖

| 组件 | 用途 | 许可证 |
| --- | --- | --- |
| Rust 标准库 / rustc | 引擎工具链 | MIT OR Apache-2.0 |
| tokio | 异步 I/O | MIT |
| serde / toml / serde_json | 配置与控制接口 | MIT OR Apache-2.0 |
| thiserror | 错误类型 | MIT OR Apache-2.0 |
| tracing / tracing-subscriber | 结构化日志 | MIT |
| regex | DOMAIN-REGEX、URL 规则 | MIT OR Apache-2.0 |
| ipnet | CIDR 解析 | MIT OR Apache-2.0 |
| bytes | 缓冲 | MIT |
| clap | CLI | MIT OR Apache-2.0 |
| Swift / SwiftUI / NetworkExtension | Apple 客户端 | Apple SDK，随系统分发 |

Phase 1 不引入 GPL、AGPL 或来源不明的代理实现。Shadowsocks、VMess 等协议在后续阶段若使用第三方库，必须单独登记许可证，并保留可替换的独立适配器边界。

## 明确不采用

- 复制或改名分发其他商业客户端的源码、规则数据库或图标。
- 把未实现的协议标记为已连接。
- 默认启用第三方分析或广告 SDK。

## 核对方式

引擎锁定 `Cargo.lock`。发布前用 `cargo metadata` 与人工清单复核传递依赖许可证。若出现 GPL 传递依赖，停止引入并改写该模块。
