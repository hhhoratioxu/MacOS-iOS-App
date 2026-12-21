#!/usr/bin/env bash
# Privileged Linux TUN check. Requires CAP_NET_ADMIN (root).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/usr/local/cargo/bin:/usr/local/rustup/bin:$PATH"
cd "$ROOT"

PROBE_DIR="${AETHER_TUN_PROBE_DIR:-/tmp/aether-tun-probe}"
if [[ "$(id -u)" -ne 0 ]]; then
  cargo build --manifest-path "$PROBE_DIR/Cargo.toml" -q 2>/dev/null || true
  mkdir -p "$PROBE_DIR/src"
  cat > "$PROBE_DIR/Cargo.toml" << EOF
[package]
name = "aether-tun-probe"
version = "0.1.0"
edition = "2021"
[dependencies]
aether-tun = { path = "$ROOT/crates/aether-tun" }
EOF
  cat > "$PROBE_DIR/src/main.rs" << 'EOF'
use aether_tun::{run_icmp_gateway, TunConfig, TunDevice};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn main() {
    let device = TunDevice::create(&TunConfig {
        name: "aether0".into(),
        ipv4: "198.18.0.1/16".into(),
        mtu: 1500,
    })
    .expect("create tun");
    eprintln!("opened {}", device.name);
    let stop = Arc::new(AtomicBool::new(false));
    thread::spawn(move || {
        let _ = run_icmp_gateway(device, stop);
    });
    thread::sleep(Duration::from_secs(6));
}
EOF
  cargo build --manifest-path "$PROBE_DIR/Cargo.toml" -q
  echo "re-running probe as root"
  exec sudo -n env "PATH=$PATH" "AETHER_TUN_PROBE_DIR=$PROBE_DIR" "$0" "$@"
fi

"$PROBE_DIR/target/debug/aether-tun-probe" &
pid=$!
sleep 0.4
ping -c 2 -W 2 198.18.0.2
status=$?
kill "$pid" || true
wait "$pid" || true
exit "$status"
