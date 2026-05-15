# Setup

This guide explains how to build, run, and test `packet_analyzer_rust`.

---

## Prerequisites

Required:

- Rust stable toolchain
- Cargo
- A terminal such as PowerShell, Command Prompt, or Git Bash

Optional:

- Npcap/libpcap for live capture
- Wireshark for inspecting input and output PCAP files

---

## Install Rust

Install Rust with `rustup`, then check the versions:

```powershell
rustup default stable
rustc --version
cargo --version
```

---

## Open the Project

PowerShell:

```powershell
cd "C:\Users\KIIT0001\Desktop\Personal Vault\Projects\Systems Development\Packer Sniffer Project\Packet_analyzer_rust"
```

Git Bash:

```bash
cd ~/Desktop/Personal\ Vault/Projects/Systems\ Development/Packer\ Sniffer\ Project/Packet_analyzer_rust
```

---

## Build

```powershell
cargo build
```

For an optimized release build:

```powershell
cargo build --release
```

The debug binary is created at:

```text
target/debug/packet_analyzer_rust.exe
```

The release binary is created at:

```text
target/release/packet_analyzer_rust.exe
```

---

## Run Tests

```powershell
cargo test
```

The test suite covers:

- CLI parsing
- PCAP file reading
- Ethernet/IP/TCP/UDP/ICMP decoding
- DNS, HTTP, and TLS parsing
- filters
- session tracking
- statistics
- scan detection

---

## Format

```powershell
cargo fmt
```

---

## Run Packet Analyzer Mode

PowerShell:

```powershell
cargo run -- analyze ..\Packet_analyzer\test_dpi.pcap
cargo run -- analyze ..\Packet_analyzer\test_dpi.pcap 10
```

Git Bash:

```bash
cargo run -- analyze ../Packet_analyzer/test_dpi.pcap
cargo run -- analyze ../Packet_analyzer/test_dpi.pcap 10
```

Important: Git Bash treats backslashes as escape characters. Use forward slashes in Git Bash.

---

## Run DPI Mode

PowerShell:

```powershell
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output.pcap
```

Git Bash:

```bash
cargo run -- dpi ../Packet_analyzer/test_dpi.pcap output.pcap
```

With blocking:

```powershell
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_filtered.pcap --block-app YouTube
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_filtered.pcap --block-domain facebook
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_filtered.pcap --block-ip 192.168.1.50
```

With LB/FP shard reporting:

```powershell
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_filtered.pcap --block-app YouTube --lbs 4 --fps 4
```

---

## Rules File

Create a file named `blocking_rules.txt`:

```text
ip 192.168.1.50
app YouTube
domain facebook
```

Run:

```powershell
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_rules.pcap --rules blocking_rules.txt
```

Supported rule types:

- `ip`
- `app`
- `domain`

---

## Inspect Output PCAP

After running DPI mode, the output file is written in the current directory:

```text
output.pcap
output_filtered.pcap
output_rules.pcap
```

Open it in Wireshark, or feed it back into analyzer mode:

```powershell
cargo run -- analyze output_filtered.pcap 20
```

---

## Run Rust-Native Offline Replay

Basic replay:

```powershell
cargo run -- read ..\Packet_analyzer\test_dpi.pcap --count 20
```

With filters:

```powershell
cargo run -- read ..\Packet_analyzer\test_dpi.pcap --tcp --port 443 --count 20
cargo run -- read ..\Packet_analyzer\test_dpi.pcap --udp --port 53 --count 20
```

With the bounded worker pipeline:

```powershell
cargo run -- read ..\Packet_analyzer\test_dpi.pcap --concurrent --workers 4 --queue-size 1024
```

---

## Live Capture Setup

Offline PCAP reading does not require Npcap/libpcap. Live capture does.

### Windows

1. Install Npcap from `https://npcap.com/`.
2. Install it with WinPcap-compatible API support.
3. Download the Npcap SDK.
4. Extract it somewhere stable, for example `C:\npcap-sdk`.
5. Set the SDK environment variable before building:

```powershell
$env:NPCAP_SDK_DIR = "C:\npcap-sdk"
cargo run --features live-capture -- interfaces
```

If your SDK layout is custom, point directly at the library folder:

```powershell
$env:NPCAP_SDK_LIB = "C:\npcap-sdk\Lib\x64"
cargo run --features live-capture -- interfaces
```

Capture example:

```powershell
cargo run --features live-capture -- capture --interface "\Device\NPF_{...}" --count 10
```

### Linux

Install libpcap development headers through your package manager. You may need root privileges or capabilities such as `CAP_NET_RAW` and `CAP_NET_ADMIN`.

### macOS

Install libpcap if needed and run with suitable capture permissions.

---

## Troubleshooting

### File not found in Git Bash

If the program prints a path like this:

```text
..Packet_analyzertest_dpi.pcap
```

you used backslashes in Git Bash. Use:

```bash
../Packet_analyzer/test_dpi.pcap
```

### `cargo` warning about canonicalizing path

You may see:

```text
warn: could not canonicalize path: 'C:\Users\KIIT0001'
```

In this workspace it is harmless if the build and tests still finish successfully.

### Live capture linker errors on Windows

Check that:

- Npcap is installed
- the Npcap SDK is downloaded
- `NPCAP_SDK_DIR` or `NPCAP_SDK_LIB` points to the correct location

---

## Quick Verification Checklist

Run these from the project root:

```powershell
cargo build
cargo test
cargo run -- analyze ..\Packet_analyzer\test_dpi.pcap 2
cargo run -- dpi ..\Packet_analyzer\test_dpi.pcap output_check.pcap --block-app YouTube --lbs 2 --fps 2
```

If those commands pass, the project is ready for normal offline use.
