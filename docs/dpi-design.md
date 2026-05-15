# DPI Design

packet_analyzer_rust treats DPI as protocol hint extraction, not magic classification.

Early analyzers:

- DNS query name
- HTTP Host header
- TLS ClientHello SNI

The detection layer consumes these hints along with flow metadata. Application labels should include confidence and evidence so users can understand why traffic was classified a certain way.

The original C++ project uses substring-based application mapping. packet_analyzer_rust may keep a simple version for early demos, but the design should isolate that logic so it can later be replaced with stronger signature handling.

## Phase 8

Phase 8 emits protocol evidence directly below packet summaries:

```text
#4 [IPv4][TCP]
192.168.1.100:54552 -> 142.250.185.206:443
  [TLS] SNI www.google.com
```

Supported evidence:

- DNS query names from UDP/53
- HTTP Host headers from TCP/80
- TLS ClientHello SNI from TCP/443

These are evidence records, not final application labels.

## Phase 10

The first detection pass is intentionally session-driven:

- SYN scan alerts count TCP flows stuck before `Established`
- port scan alerts count distinct destination ports by likely initiator
- alert text is printed after traffic statistics

This is heuristic detection, not a verdict system. Later work should add configurable thresholds, suppression windows, JSON alert output, and richer evidence fields.
