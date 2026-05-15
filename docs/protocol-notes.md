# Protocol Notes

## Ethernet

Initial support targets Ethernet II frames. VLAN tags are planned after the basic decoder is tested.

The Phase 3 decoder validates the 14-byte Ethernet header and exposes source MAC, destination MAC, EtherType, and payload.

## IPv4

IPv4 parsing must validate IHL, total length, protocol, and fragmentation fields. Fragment reassembly is not part of the first decoder pass.

Phase 3 rejects IPv4 fragments explicitly instead of pretending fragmented payloads can be decoded safely.

## IPv6

IPv6 support must account for extension headers. The first version can decode the base header and report unsupported extension chains explicitly.

Phase 3 decodes the base IPv6 header and treats the `next_header` value as the transport selector. Extension-header walking is deferred.

## TCP

TCP parsing must validate data offset and expose flags, ports, sequence number, and acknowledgment number. Stream reassembly is a later session-layer concern.

Phase 3 validates TCP data offset and returns the remaining payload slice.

## UDP

UDP parsing is simple but still needs length validation.

Phase 3 validates that the UDP length is at least 8 bytes and fits inside the captured payload.

## TLS

TLS SNI extraction only works reliably when the ClientHello is available. Real traffic may split the handshake across TCP segments, so long-term TLS analysis depends on session reconstruction.

Phase 8 extracts SNI from a TLS ClientHello when the full ClientHello appears in the current TCP segment.

## DNS

Phase 8 extracts query names from DNS requests. DNS responses are ignored by this parser.

## HTTP

Phase 8 extracts the HTTP method and Host header from cleartext HTTP requests.
