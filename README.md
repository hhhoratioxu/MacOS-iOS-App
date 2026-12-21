# AetherRoute

AetherRoute 是一款独立实现的网络代理与网络调试工具。当前仓库完成的是 Phase 1：可运行的 Rust 网络内核、规则分流、本地 HTTP/SOCKS5 代理，以及 macOS / iOS 原生应用骨架。

它参考专业网络工具的能力范围，但不复制其他产品的源码、界面或品牌资产。

## 现在能做什么

- 用 `aether` 在本机启动 mixed 代理，默认 `127.0.0.1:17890`
- 按 AetherConf 规则把连接送到 DIRECT、HTTP 或 SOCKS5
- 查看规则命中、连接日志和控制接口状态
- 导入部分 Surge、Clash、sing-box 风格配置，并查看无法转换的项目
- 打开 macOS 或 iOS 应用，启动本地引擎

系统级 TUN、加密代理协议、完整 DNS、策略组和调试套件还在后续阶段。Packet Tunnel 扩展目前会拒绝启动，不会显示虚假的已连接状态。

## 构建

```bash
./scripts/build-engine.sh
cd engine && cargo test --workspace
```

打开 `Apps/Apple/AetherRoute.xcodeproj`，或：

```bash
cd Apps/Apple
xcodebuild -scheme AetherRouteMac -destination 'platform=macOS' build
```

iOS 构建前需要先生成静态库：

```bash
BUILD_IOS=1 ./scripts/build-engine.sh
```

## 配置

示例在 `configs/example.aether.toml`。

```bash
./dist/aether check -c configs/example.aether.toml
./dist/aether run -c configs/example.aether.toml
```

控制接口默认在 `127.0.0.1:17891`，请求需要启动时打印的令牌。

## 文档

- [架构](docs/ARCHITECTURE.md)
- [依赖与许可证](docs/DEPENDENCIES.md)
- [协议路线图](docs/PROTOCOL_ROADMAP.md)
- [Apple 权限与审核](docs/ENTITLEMENTS.md)
- [进度](docs/PROGRESS.md)

## 权限说明

真机接管系统流量需要 Apple Developer 的 Network Extension 权限。没有这些权限时，请使用本地代理模式验证转发和分流。
