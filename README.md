# ida-rpc

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)

Discord Rich Presence for IDA Pro/Free. A standalone Rust binary that watches for a
running IDA process and reflects the open binary in your Discord status. No IDA
plugin required.

## Why

Every other Rich Presence tool for IDA I found is an IDA plugin: Python/IDC code
running inside IDA, using its scripting API. IDA Free doesn't support that.

`ida-rpc` runs as a separate process instead. It watches IDA from the outside (the
process list and open file handles) and never touches IDA's API. So it works the
same on IDA Pro and IDA Free.

## What it shows

- **Details**: the open binary's name, e.g. `ntoskrnl.exe`
- **State**: `Reversing <name>`, a `main`/`_start` symbol from the binary's symbol
  table if it has one, otherwise the binary name without its extension
- **Elapsed time**: since the IDA process started
- **Buttons**: IDA Docs, GitHub

## Setup

Ships with a working Discord Client ID, so no Discord Application setup needed.

```sh
git clone https://github.com/nvrmnd-png/ida-watcher
cd ida-watcher
./setup.sh                        # or: cargo build --release
./target/release/ida-rpc          # normal
./target/release/ida-rpc --debug  # verbose logging
```

## How detection works

Scans running processes for `ida`/`ida64`/`idafree64`. On Linux it reads
`/proc/<pid>/fd` for an open PE/ELF file and pulls the name and entry symbol
directly; macOS uses `lsof -p <pid>`; other platforms fall back to the command
line. If no binary is found, an open `.i64`/`.id0`/`.idb` database supplies the
name only.

### Platform support

| Platform | Status |
|---|---|
| Linux | Tested against a real IDA Free 9.0 install |
| macOS | Implemented via `lsof`, not verified on real hardware |
| Windows | Command line scanning only; won't detect the binary if IDA was opened via its GUI file picker |

## Output

Silent by default: the binary name once when IDA opens it, `closed` once when IDA
exits, errors to stderr. `--debug` adds connection and presence detail. Ctrl+C
shuts down quietly.

## Behavior notes

- Presence updates are throttled: pushed only when the binary or target changes,
  or every 30 seconds as a heartbeat.
- Discord reconnects use backoff (2s, 5s, 10s, 30s cap) and never panic.
- Closing IDA clears the Discord activity and drops the connection.

## License

MIT, see [LICENSE](LICENSE).

## Support

If this saved you the trouble of writing your own IDA Rich Presence tool,
donations are welcome:

| Coin | Address |
|---|---|
| BTC | `bc1qy92cfwlyttfjetchgcvcv89wug2snfqsnr22qa` |
| ETH | `0x2815B0a56EB1124E851Ff2aE2052c72daD52b257` |
| SOL | `9LcaQorpDoULf6tWBhCZDeNdYTEbzrbu2miqWNiaAUAr` |
