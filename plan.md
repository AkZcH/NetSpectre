NetSpectre development plan
===========================

This Rust rewrite will be built in phases. The rewrite is architectural, not a mechanical port of `Packet_analyzer`.

Current focus: Phase 10 detection engine MVP is implemented. Next work should polish CLI configurability, JSON output, and benchmark coverage.

Phase 1
- Cargo project structure
- CLI
- tracing-based logging
- typed errors
- documentation skeleton

Phase 2
- interface listing
- live capture
- basic packet metadata
- live capture is feature-gated with `live-capture`

Phase 3
- Ethernet, IPv4, IPv6, TCP, UDP, ICMP decoding
- malformed packet tests
- structured decoder errors

Phase 4
- offline PCAP reading
- replay support
- classic PCAP endian detection

Phase 5
- protocol, port, and host filters
- filter live capture and offline replay consistently

Phase 6
- bounded concurrent pipeline
- flow-sharded workers
- offline replay concurrent pipeline
- ordered output collector

Phase 7
- canonical bidirectional flow keys
- TCP state tracking

Phase 8
- DNS, HTTP Host, and TLS SNI evidence

Phase 9
- traffic summaries and top talkers

Phase 10
- SYN scan detection from incomplete TCP handshakes
- port scan detection from distinct destination ports
- session-table based alert output

Next polish
- configurable detection thresholds
- JSON event and alert output
- parser and replay benchmarks
