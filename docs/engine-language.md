# 共享网络引擎语言选择

## 结论

Phase 1 的共享网络引擎使用 **Rust**。

本机可编译的工具链：

| 工具 | 结果 |
| --- | --- |
| 操作系统 | Ubuntu 24.04.5 LTS，Linux 6.12.120+，x86_64 |
| Rust | 初始为 1.83.0；为编译当前依赖升级到 rustc 1.100.1 |
| Go | go1.22.2 linux/amd64，可用，但未选为引擎语言 |
| Swift | 未安装 |
| Xcode / xcodebuild | 未安装 |

## 为什么选 Rust

- **性能与内存**：引擎以后要进入 Apple Network Extension。扩展内存上限紧，Rust 没有垃圾回收停顿，静态库体积和常驻内存更容易控制。
- **稳定性**：所有权模型能在编译期排除大部分数据竞争和释放后使用，适合长期运行的代理进程。
- **跨平台**：同一套 crate 可在 Linux 上编译和测试，之后再为 `aarch64-apple-ios`、`aarch64-apple-darwin`、`aarch64-apple-tvos` 产出静态库，经 C ABI 交给 Swift。
- **许可证**：`rustc` 本身是 MIT OR Apache-2.0。当前依赖都落在 MIT、Apache-2.0、BSD/Boost、Unlicense、Unicode-3.0 这类宽松许可证，没有引入 GPL 引擎依赖。

## 为什么不选 Go

Go 1.22 在本机可用，开发速度也快。但它带运行时和垃圾回收，编成 `c-archive` 后体积和内存开销更大，嵌入 iOS Packet Tunnel 的约束更紧。Go 标准库许可证是 BSD-3-Clause，本身没有许可证障碍；落选原因是运行时形态，不是许可证。

## 本机不能完成的编译

- 不能编译 Swift / SwiftUI / Network Extension，因为没有 Xcode 和 Apple SDK。
- 不能签名，不能安装到 iPhone、iPad、Mac 或 Apple TV。
- 不能验证 `packet-tunnel-provider` 授权。
