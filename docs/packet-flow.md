# Packet Flow

The packet lifecycle is:

```text
CapturedPacket
  -> link decoder
  -> network decoder
  -> transport decoder
  -> filters
  -> application parser hints
  -> session update
  -> statistics update
  -> detection rules
  -> output event
```

`CapturedPacket` owns raw bytes. Decoded packet views borrow slices from that packet for the duration of processing.

Malformed packets should produce structured decode errors and increment counters. They should not panic or poison the pipeline.

## Offline Replay

Offline PCAP replay uses the same decoder path as live capture:

```text
PCAP global header
  -> packet records
  -> Ethernet bytes
  -> decoder summary
  -> console output
```

Classic PCAP is parsed directly so replay does not require Npcap/libpcap at build or runtime.

## Filtering

Phase 5 filters operate after summary decoding and before output.

Supported filters:

- `--tcp`
- `--udp`
- `--icmp`
- `--port <PORT>`
- `--host <IP>`

Different filter categories combine with AND. Multiple values in the same category combine with OR.

## Concurrent Replay

In concurrent replay mode, packet bytes are distributed across worker queues. Each worker decodes and filters independently, then sends an output event to a collector. The collector buffers out-of-order events and prints only when the next packet number is available.

## Session Tracking

Phase 7 adds canonical bidirectional flow keys. Packets from `A:port -> B:port` and `B:port -> A:port` update the same session entry.

The synchronous offline replay path updates session state and reports tracked/active flow counts. The concurrent replay path remains decode/filter only until session workers are sharded by canonical flow key.

## Statistics

Phase 9 adds aggregate traffic reporting for offline replay:

- total packets and bytes
- decoded/malformed packet counts
- displayed packet count after filters
- TCP/UDP/ICMP/other distribution
- top source/destination talkers

## Detection

Phase 10 evaluates session-level heuristics after offline replay:

- SYN scan: one source has several incomplete TCP handshakes
- port scan: one source touches several distinct TCP destination ports

The rules inspect the `SessionTable`, not raw packet bytes. TCP initiator direction is used when available so one-way SYN traffic is attributed to the sender correctly.

The live capture path uses the same decoder, parser, session, statistics, and detection building blocks. Live alerts are printed when the capture exits, usually after `--count` packets have been captured.
