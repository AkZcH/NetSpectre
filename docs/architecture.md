# Architecture

This document explains how `packet_analyzer_rust` is organized and how packets move through the system.

The project has two compatible layers:

1. The C++-compatible commands in `src/compat.rs`.
2. The modular Rust inspection engine in `src/capture`, `src/decoder`, `src/parser`, `src/session`, `src/stats`, and `src/detection`.

---

## High-Level Pipeline

```text
PCAP or live interface
  |
  v
capture
  |
  v
decoder
  |
  v
parser
  |
  +--> compat DPI filtering
  |
  +--> session tracking
          |
          +--> stats
          |
          +--> detection
```

The compatibility DPI command has one extra output stage:

```text
input.pcap -> decode -> classify -> rules -> output.pcap
```

Packets that pass the rules are written to the output PCAP. Packets that match a block rule are omitted.

---

## Main Modules

### `src/main.rs`

Program entry point. It parses CLI arguments, initializes telemetry, and dispatches to the requested command.

### `src/cli.rs`

Defines all command-line commands:

- `analyze`
- `dpi`
- `read`
- `capture`
- `interfaces`

The `analyze` and `dpi` commands are the direct equivalents of the original C++ project.

### `src/compat.rs`

Implements the original project behavior in Rust.

Responsibilities:

- packet summary output for `analyze`
- DPI filtering for `dpi`
- PCAP output writing
- app classification
- domain/IP/app blocking
- rules file loading
- LB/FP flow-shard reporting

This module is intentionally practical: it gives users the original experience while the rest of the project stays modular.

### `src/capture`

Owns packet sources.

Important files:

- `pcap_file.rs`: reads PCAP global headers and packet records
- `offline.rs`: synchronous offline replay
- `replay_pipeline.rs`: bounded concurrent offline replay
- `live.rs`: live capture when the `live-capture` feature is enabled
- `filter.rs`: protocol, port, and host filters

### `src/decoder`

Decodes link, network, and transport layers.

It turns raw packet bytes into typed data:

- Ethernet type
- IP addresses
- transport protocol
- ports
- TCP flags
- payload slices

Decoders do not own long-lived state. They borrow from packet bytes for one packet at a time.

### `src/parser`

Extracts application-level hints:

- DNS query names
- HTTP methods and Host headers
- TLS ClientHello SNI

These hints are used for app classification and reports.

### `src/session`

Tracks flows over time. Session keys are bidirectional in the Rust-native replay path, so packets in both directions can update the same flow.

### `src/stats`

Tracks packet counts, byte counts, protocol counts, displayed packet counts, and top talkers.

### `src/detection`

Runs simple security heuristics over session state, such as:

- SYN scan detection
- port scan detection

### `src/output`

Contains output helpers for console, JSON, and PCAP-related output paths.

---

## Data Ownership Model

Rust makes packet ownership explicit.

```text
Captured packet owns Vec<u8>
  |
  v
Decoder borrows &[u8]
  |
  v
Parser borrows payload slices
  |
  v
Session/stats store owned summaries, not borrowed packet bytes
```

This avoids dangling pointers and keeps parsing allocation-light.

---

## Flow Identity

The DPI compatibility command uses a five-tuple:

```text
source IP
destination IP
source port
destination port
transport protocol
```

This matches the original C++ project closely.

The Rust-native session table uses canonical bidirectional flow keys. That means reverse traffic can map to the same flow while still preserving direction.

---

## Load Balancer and Fast Path Model

The original C++ project uses load balancer threads and fast-path threads.

The Rust compatibility DPI command currently uses a synchronous implementation, but keeps the same sharding concept:

```text
hash(flow) % lbs       -> load balancer shard
hash(flow) % (lbs*fps) -> fast-path shard
```

The final report prints the LB and FP distribution. This preserves the architecture contract and makes it straightforward to replace the synchronous compatibility loop with real worker threads later.

The Rust-native replay pipeline already has a bounded worker model for concurrent offline replay:

```powershell
cargo run -- read input.pcap --concurrent --workers 4 --queue-size 1024
```

---

## Error Handling

Fallible operations return:

```rust
Result<T, NetSpectreError>
```

Errors include:

- invalid PCAP magic
- unsupported link type
- packet larger than snaplen
- truncated protocol headers
- malformed packet data
- I/O failures

At the CLI boundary, Rust prints the error and exits with a non-zero code.

---

## Design Priorities

1. Correct parsing before speed.
2. Clear ownership before cleverness.
3. Compatibility with the original project where users expect it.
4. Small modules with explicit responsibilities.
5. Tests for parsers, decoders, filters, sessions, stats, and detection.
