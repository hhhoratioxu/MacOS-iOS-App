# AetherRoute

AetherRoute is an original network proxy and routing engine. Phase 1 includes the native configuration format, rule routing, real HTTP and SOCKS5 adapters, and a Linux TUN path.

This repository does not reuse Surge, Quantumult X, Loon, Clash, or sing-box as its native config format. Those formats can be imported, and fields that cannot be converted are listed in a compatibility report.

## Build and test

```bash
cargo test --workspace
cargo build -p aetherroute
./target/debug/aetherroute validate examples/default.aether.yaml
./target/debug/aetherroute explain examples/default.aether.yaml --host www.ads.example --port 443
./target/debug/aetherroute import --from surge examples/surge-sample.conf
```

Linux TUN echo check, which needs root:

```bash
./scripts/test-tun.sh
```

## Apple apps

Swift sources for iOS, iPadOS, macOS, and tvOS are in `apps/apple/`. They were not compiled in the Linux environment used for Phase 1, because Xcode is not installed.

## Documents

- `docs/progress.zh-CN.md` — Phase 1 progress, test results, and blockers
- `docs/architecture.md`
- `docs/engine-language.md`
- `docs/config-format.md`
- `docs/licenses.md`
