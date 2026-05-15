# Roadmap

## Phase 1: Foundations

- Cargo project
- module structure
- CLI parsing
- logging
- typed errors
- initial documentation

## Phase 2: Packet Capture

- interface listing
- live capture
- basic packet metadata
- console output for decoded packet summaries
- implemented behind `live-capture` feature because libpcap/Npcap requires platform development libraries

## Phase 3: Packet Decoding

- Ethernet
- IPv4
- IPv6
- TCP
- UDP
- ICMP
- parser tests with malformed packets

## Phase 4: PCAP Support

- offline PCAP reading
- replay mode
- historical traffic analysis
- classic PCAP parser with endian detection

## Phase 5: Filtering

- protocol filters
- host filters
- port filters
- composable filter predicates
- implemented for live capture and offline PCAP replay

## Phase 6: Concurrent Pipeline

- bounded channels
- decode workers
- flow-sharded analysis workers
- backpressure metrics
- implemented first for offline replay with ordered output collection

## Phase 7: Session Tracking

- canonical flow keys
- TCP state tracking
- timeout cleanup
- retransmission signals
- synchronous offline replay session accounting

## Phase 8: Protocol Analyzers

- DNS query parsing
- HTTP request parsing
- TLS ClientHello SNI parsing

## Phase 9: Statistics

- bandwidth metrics
- protocol distribution
- top talkers
- traffic summaries
- offline replay traffic summary report

## Phase 10: Detection Engine

- SYN scan detection
- port scan heuristics
- alert output
- session-table based MVP implemented
