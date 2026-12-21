# AetherRoute 配置格式

文件是 YAML。必须包含：

```yaml
format: aetherroute
version: 1
```

## 主要字段

- `profile.name`、`profile.mode`：`simple` 或 `professional`
- `listeners`：`http` 或 `socks5`，绑定地址和端口
- `outbounds`：`direct`、`reject`、`http`、`socks5`
- `routing.otherwise`：没有规则命中时的出站
- `routing.rules`：按书写顺序首条命中
- `capture.tun`：是否请求 TUN，以及接口名、IPv4、MTU
- `datasets`：可选的本地 geoip / geosite / asn 文本路径

## 匹配器

`domain`、`domain-suffix`、`domain-keyword`、`domain-regex`、`ip-cidr`、`ip-cidr6`、`geoip`、`geosite`、`asn`、`process-name`、`process-path`、`user-agent`、`url-regex`、`src-ip`、`dst-port`、`protocol`、`network-type`、`ssid`、`rule-set`、`and`、`or`、`not`、`final`。

示例见 `examples/default.aether.yaml`。

## 导入

```bash
aetherroute import --from surge examples/surge-sample.conf
```

支持来源名：`surge`、`quantumult-x`、`loon`、`clash`、`sing-box`。

导入结果是原生 YAML，外加 JSON 兼容性报告。Phase 1 不能运行的协议、策略组、DNS、Rewrite、远程规则会逐项列入 `unconverted`，不会静默丢弃后假装转换成功。
