#!/usr/bin/env bash
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found. Install Rust: https://rustup.rs" >&2
    exit 1
fi

cargo build --release

echo
echo "Built: target/release/ida-rpc"
echo "Run it with: ./target/release/ida-rpc"
