# Testing

Testing priorities:

- unit tests for byte-level decoders
- malformed packet tests for truncated headers and invalid lengths
- parser tests for DNS, HTTP, and TLS edge cases
- PCAP replay integration tests
- benchmarks for parser throughput after correctness is stable

Parser tests should use small byte arrays checked into the test code or small PCAP fixtures under `pcaps/`.

Critical parsing code should never be merged without malformed input coverage.

Current Phase 3 coverage includes:

- Ethernet truncation
- IPv4 TCP decoding
- IPv4 invalid header length
- IPv4 fragment rejection
- IPv6 UDP decoding
- TCP invalid header length
- UDP invalid length
- ICMP decoding

Current Phase 8 parser coverage includes:

- DNS query parsing
- DNS response rejection
- HTTP Host parsing
- TLS ClientHello SNI parsing
- truncated TLS rejection

Current Phase 10 detection coverage includes:

- SYN scan alerts from incomplete handshakes
- no SYN scan alert after a completed TCP handshake
- port scan alerts from distinct destination ports
