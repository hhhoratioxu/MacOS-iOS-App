# 第三方许可证

项目自身的许可证尚未由仓库所有者指定，因此没有添加 LICENSE 文件。

引擎语言与 `rustc`：MIT OR Apache-2.0。

下列记录来自本次 `cargo metadata` 读到的 crate 许可证字段。传递依赖以锁文件为准。

## 直接依赖

| Crate | 许可证 |
| --- | --- |
| base64 | MIT OR Apache-2.0 |
| bytes | MIT |
| clap | MIT OR Apache-2.0 |
| ipnet | MIT OR Apache-2.0 |
| libc | MIT OR Apache-2.0 |
| regex | MIT OR Apache-2.0 |
| serde / serde_json / serde_yaml | MIT OR Apache-2.0 |
| thiserror | MIT OR Apache-2.0 |
| tokio | MIT |
| tracing / tracing-subscriber | MIT |

## 需要留意的传递依赖

| Crate | 许可证 |
| --- | --- |
| ryu | Apache-2.0 OR BSL-1.0 |
| unicode-ident | (MIT OR Apache-2.0) AND Unicode-3.0 |
| wasi | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| memchr、aho-corasick | Unlicense OR MIT |

以上都是宽松许可证。没有引入 GPL、LGPL 或商业代理内核。

`serde_yaml` 0.9 已标记 deprecated，许可证仍是 MIT OR Apache-2.0。后续可换成维护中的 YAML 库，更换前要再核许可证。

没有捆绑 MaxMind 或其他需要单独授权的 GeoIP 数据库。

Apple 系统框架随 Xcode SDK 使用，本阶段没有链接它们，因为本机没有 SDK。
