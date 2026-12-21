# AetherRoute Phase 1 进度

日期：2026-12-21（用户时区 Asia/Shanghai）

## 本机环境

- 系统：Ubuntu 24.04.5 LTS，内核 Linux 6.12.120+，x86_64
- Rust：构建时使用 rustc 1.100.1。镜像自带的 1.83.0 无法解析当前 crates.io 上需要 edition2024 的依赖
- Go：go1.22.2，已安装，未用作引擎
- Swift、Xcode、Apple SDK：均未安装
- `/dev/net/tun` 存在。普通用户创建 TUN 返回 `Operation not permitted`。`sudo` 可以创建

共享引擎选择 Rust。理由见 `docs/engine-language.md`。

## 已经能工作的部分

- 原生配置格式 `aetherroute` v1 的解析和校验
- Surge、Quantumult X、Loon、Clash、sing-box 导入，并输出逐项兼容性报告
- 规则路由和命中解释。缺少上下文或数据集的规则不会被伪造成命中
- HTTP 代理：绝对 URI 转发和 CONNECT 隧道
- SOCKS5 CONNECT，无认证
- HTTP 入站经 SOCKS5 出站再访问本地源站
- 拒绝规则返回 403，且响应里没有源站正文
- Linux TUN：root 下创建设备，ICMP Echo 由用户态应答，`ping` 收到回复

## 命令和实际结果

```bash
cargo test --workspace -- --test-threads=1
```

结果：通过。

- `aether-config`：6
- `aether-engine`：1
- `aether-proxy`：5
- `aether-rules`：5
- `aether-tun`：单元测试 1，集成测试 2

```bash
cargo build -p aetherroute
./target/debug/aetherroute validate examples/default.aether.yaml
```

输出：`valid`

```bash
./target/debug/aetherroute import --from surge examples/surge-sample.conf --output /tmp/imported.aether.yaml
```

报告中转换了 `Office` SOCKS5 节点和 `DOMAIN-SUFFIX`；未转换 `dns-server` 和 `vmess` 节点 `Edge`。

```bash
./target/debug/aetherroute explain examples/default.aether.yaml --host www.ads.example --port 443
```

结果：命中规则 `block-example-ads`，出站 `reject`。

```bash
./scripts/test-tun.sh
```

结果：`opened aether0`，`ping -c 2 198.18.0.2` 收到 2 个回复，0% 丢包。该脚本需要 root。这组 ping 时间只说明隧道回显可用，不是产品性能基准。

普通用户执行 TUN 打开测试时，失败被当成错误返回，没有报告设备已打开。

## 明确没有做成的部分

- 本机没有编译 iOS、iPadOS、macOS、tvOS 应用，因为没有 Xcode
- Apple 界面源码在 `apps/apple/`，包含 iOS/iPadOS、macOS、tvOS 入口和 Packet Tunnel 源码；本机没有 Xcode，因此没有生成可在此验收的应用目标，也没有做界面验收
- Packet Tunnel 提供方在引擎库未链接时启动失败，不会显示已连接
- TUN 上的 TCP/UDP 还没有终止成代理会话
- SOCKS5 UDP ASSOCIATE、HTTPS 解密、DNS 引擎、策略组、订阅更新不在 Phase 1
- 没有真机、签名证书或 Network Extension 授权

## 阻塞

1. **Xcode / Apple SDK**：无法编译原生应用和 Network Extension。
2. **签名与开发者账户**：即使有 Mac，安装到设备仍需要签名。
3. **Network Extension entitlement**：`packet-tunnel-provider` 需要 Apple 开发者账户授权，当前环境没有。
4. **真机**：无法做设备上的隧道、SSID 或系统 VPN 验证。
5. **TUN 权限**：Linux 上创建接口需要 `CAP_NET_ADMIN`。无权限时引擎会把 TUN 标为未打开，并保留错误文本。

在这些阻塞解除前，可继续用 Linux 上的 `cargo test` 和 `aetherroute` 验证配置、规则和代理。

## 许可证

见 `docs/licenses.md`。当前依赖为宽松许可证。项目自身许可证尚未指定。
