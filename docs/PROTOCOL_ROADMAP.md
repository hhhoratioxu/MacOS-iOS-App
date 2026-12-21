# 协议路线图

状态只反映仓库里真实可运行的实现。

| 协议 | 阶段 | 状态 |
| --- | --- | --- |
| HTTP 代理 | Phase 1 | 已实现：绝对地址请求与 CONNECT，并有真实转发测试 |
| HTTPS（经 CONNECT 隧道） | Phase 1 | 已实现隧道转发：不解密，只转发 TLS 字节 |
| SOCKS5 TCP CONNECT | Phase 1 | 已实现，并有真实转发测试 |
| SOCKS5 UDP ASSOCIATE | Phase 2 | 未实现 |
| Shadowsocks AEAD | Phase 1/2 | 未实现 |
| Shadowsocks 2022 | Phase 3 | 未实现 |
| VMess | Phase 3 | 未实现 |
| VLESS | Phase 3 | 未实现 |
| VLESS Reality | Phase 3 | 未实现 |
| Trojan | Phase 3 | 未实现 |
| Hysteria 2 | Phase 3 | 未实现 |
| TUIC | Phase 3 | 未实现 |
| AnyTLS | Phase 3 | 未实现 |
| WireGuard | Phase 4 | 未实现 |
| SSH Tunnel | Phase 3 | 未实现 |
| HTTP/2 CONNECT | Phase 3 | 未实现 |
| MASQUE | Phase 4 | 未实现 |
| Tailscale 互联 | Phase 4 | 未实现 |
| Snell | 待定 | 仅在存在合法且可审计的实现时接入 |

每个已实现协议都要有独立适配器和自动化测试。测试必须穿过真实本地服务，不能用固定成功状态代替握手和转发。
