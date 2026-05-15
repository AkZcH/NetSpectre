# Concurrency Model

packet_analyzer_rust starts synchronous by design. Packet decoding has enough edge cases that correctness should be proven before adding scheduling complexity.

The target concurrent design is:

```text
capture
  -> bounded raw packet queue
  -> decode workers
  -> bounded decoded event queue
  -> flow-sharded analysis workers
  -> bounded output queue
  -> output writer
```

Session state must be owned by analysis shards. A packet is routed to a shard by hashing a canonical bidirectional flow key. This avoids a hot `Arc<Mutex<HashMap<...>>>` and keeps related packets on the same worker.

Bounded queues are required so overload produces backpressure instead of unbounded memory growth.

## Phase 6 Implementation

Phase 6 introduces a bounded concurrent pipeline for offline PCAP replay:

```text
PCAP reader thread
  -> bounded per-worker queues
  -> decode/filter worker threads
  -> bounded output queue
  -> ordered output collector
```

Offline replay is the first concurrent target because PCAP files are deterministic and easy to test. Live capture remains synchronous for now; it will move onto the same pipeline once the later analysis stages are stable.

The output collector preserves packet order even when workers finish out of order. Filtered packets still produce internal ordering events so packet numbers remain deterministic.

Run it with:

```powershell
cargo run -- read ..\Packet_analyzer\test_dpi.pcap --concurrent --workers 4 --queue-size 1024 --tcp --port 443 --count 50
```
