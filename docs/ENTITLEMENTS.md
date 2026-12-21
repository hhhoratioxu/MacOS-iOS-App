# Apple 权限、沙箱与审核

## 当前阻塞

这台开发环境只有镜像自带的代码签名身份，没有用户的 Apple Developer 证书、Provisioning Profile，也没有 Network Extension entitlement。因此：

- 可以编译 macOS / iOS 应用和 Packet Tunnel 扩展。
- 不能在真机上启用系统 VPN / 数据包隧道。
- 不能提交 App Store 或 TestFlight。

本地 mixed 代理、规则匹配、配置导入和控制接口不依赖这些权限，可以继续开发和测试。

## 正式发行需要的能力

| 能力 | 用途 | 备注 |
| --- | --- | --- |
| `com.apple.developer.networking.networkextension` 含 `packet-tunnel-provider` | iOS / tvOS / macOS 系统流量接管 | 需要开发者账户申请 |
| `com.apple.developer.networking.vpn.api` | 个人 VPN 配置 | 与 Packet Tunnel 一起评估 |
| App Group | 主应用与扩展共享配置、日志 | 配置更新必须走原子写入 |
| Keychain Sharing | 订阅令牌和节点密码 | 不把密钥写入普通日志 |
| 网络客户端 / 服务器 | macOS 本地代理与控制端口 | 沙箱下需声明 |
| System Extension 或登录项 | macOS 菜单栏长期运行 | 按发行渠道选择 |

## 审核注意

- 应用必须说明代理、VPN 和调试用途，MITM 默认关闭并要求用户明确授权。
- 不得在未告知的情况下解密第三方 HTTPS。
- 隐私清单需要声明是否收集数据。产品默认不收集流量。
- tvOS 能力受系统限制，家庭网关功能只在系统允许的 API 范围内实现，不支持的能力要在界面标明。

## 内存

Packet Tunnel 扩展内存上限低于普通应用。引擎需要限制连接数、DNS 缓存和日志环缓，并在后续压力测试中实测峰值，而不是估算后写成结论。
