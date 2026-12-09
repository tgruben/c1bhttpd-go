# c1bhttpd architecture

The core is built as an early prototype (see the README for status). Figures marked *(measured)* come from a
simulation or from this development machine. Everything else is arithmetic or
an estimate. Section 12 has the results of the billion-connection run and
section 13 lists what still needs testing.

## 1. Constraints

| | Budget |
|---|---|
| Connections | 1,000,000,000, plain HTTP over IPv4 |
| RAM | 16 GB |
| Network | one 1 GbE port |

Two numbers fall out of this and shape everything else:

- **Memory:** about 13 bytes per connection, after the OS takes its share.
- **Link:** 1 Gbit/s across a billion connections is 1 bit per second each,
  in each direction. A minimum-size packet occupies 84 bytes on the wire, so
  the link carries at most 1.49 million packets per second each way.

CPU is not a constraint. 1.49 million packets per second is well within one
or two cores, so there is one table, no per-core sharding and no reliance on
special network card features.

## 2. Workload: weather alerts

The National Weather Service alert API (`api.weather.gov/alerts`) is
poll-only. c1bhttpd polls it once and fans alerts out to subscribers.

- **Subscribe:** `GET /alerts/<county code>`, for example `/alerts/OKC109`.
  County codes are the NWS "UGC" county form: state, the letter `C`, and a
  three-digit county number. Per the NWS documentation, querying by county
  code returns both county-based alerts and the zone-based alerts for that
  county, so one subscription covers both.
- **Hello:** the response is `200 OK`, `Content-Type: text/event-stream`,
  followed by any alerts currently active for that county. A client that
  reconnects therefore catches up on anything it missed.
- **Push:** each new alert is one Server-Sent Event of at most 536 bytes:
  alert ID, event type, severity, urgency, expiry and headline.
- **After that the client says nothing.** It only acknowledges.

Counties need 12 bits (there are roughly 3,200 counties and equivalents; the
exact count is not yet checked against the NWS zone list).

Alerts are targeted by county, as weather radios do. Storm warnings drawn as
smaller polygons will reach the whole county.

## 3. The record

| Field | Bits | Purpose |
|---|---|---|
| Address tag | 22 | The part of the client IP and port not implied by the bucket's position |
| Which-bucket bit | 1 | Each address has two candidate buckets |
| Age | 2 | Sweeps since the client was last heard from |
| County | 12 | Subscription |
| Our send position | 32 | Sequence number of the next byte we send |
| Client's position | 32 | Sequence number of the next byte we expect |
| **Total** | **101** | |

Both sequence numbers are stored in full. That is what allows a push to be
sent immediately, as an ordinary TCP segment, with no warm-up round trip.

### What is not stored

| Missing | Why that is safe |
|---|---|
| Handshake state | SYN cookies (section 5) |
| Client's receive window | Restated in every packet from the client; one 536-byte segment fits any sane window |
| Segment size | Every message is at most 536 bytes, which every IPv4 host must accept |
| Retransmit timer, bytes in flight | Exist only during a push; kept in the busy pool (section 7) |
| Congestion state | TCP's own rules reset it after an idle period (RFC 5681 section 4.1) |
| Timer list links | Replaced by the sweep (section 6) |
| Timestamps, window scaling, SACK | Not negotiated |
| Device-to-connection index | Pushes are addressed by county, and the sweep finds the subscribers |

## 4. The table

### Packing the address

A raw IP and port is 48 bits. The minimum to store a set of one billion of
them is 19.5 bits each. The table gets to 23:

1. Scramble the 48 bits with a keyed, reversible permutation (a four-round
   Feistel network). The key is secret so that nobody can aim connections at
   one bucket.
2. The high bits of the result choose the bucket. The remaining 22 bits are
   the tag.
3. To recover the address, combine the bucket number with the tag and reverse
   the permutation. The sweep does this to address keepalives and pushes.

Bucket counts need not be powers of two; the tag is the offset of the
scrambled value within the bucket's range.

### Buckets

Each bucket is 128 bytes (two cache lines) and holds 10 records at full size.

| Part | Contents | Size |
|---|---|---|
| Front (first cache line) | 10 × tag, which-bucket bit, age, county | 370 bits |
| Back | 10 × both sequence numbers | 640 bits |

The front is all that most operations read: rejecting junk packets, checking
ages, and finding a county's subscribers. The back is read only when a packet
matches or a segment is about to be sent.

Each address hashes to two candidate buckets (two permutation keys) and goes
in whichever has room, displacing an existing record to its alternate bucket
if both are full. In simulation, this scheme first failed an insert at 95.8%
full with 4-slot buckets, 97.1% with 5 and 98.8% with 8 *(measured)*. The
real table code first fails at 99.1% with both 9 and 10 slots *(measured, at
about 300,000 slots)*. The design assumes 97%.

### Growing with the client count

The table starts small (52 MB) and doubles as it fills, so memory follows the
number of clients instead of being claimed up front.

1. When the table passes about 90% full, extend it to twice its size.
2. Split each bucket `b` into buckets `2b` and `2b+1`, working from the last
   bucket down to the first so that nothing unsplit is overwritten.
3. A record's tag already says which half of the bucket's range it falls in,
   so it moves to one of the two new buckets and its tag loses one bit. Nothing
   is rehashed, and a split bucket can never overflow.

The split runs in short bursts between packet batches. While it is in
progress, a lookup compares the bucket number with the split cursor to decide
whether to use the old or the new position. The alert and keepalive cursors
treat a record moved by a split the same way as one displaced by an insert
(section 6).

Smaller tables imply fewer address bits, so tags are wider:

| Table size | Buckets | Tag bits | Records per bucket | Holds (97% full) |
|---|---|---|---|---|
| 12.5 GiB (full) | 104.9 million | 22 | 10 | 1,017 million |
| 6.25 GiB | 52.4 million | 23 | 10 | 508 million |
| 3.1 GiB | 26.2 million | 24 | 9 | 229 million |
| 1.6 GiB | 13.1 million | 25 | 9 | 114 million |
| 52 MB (start) | 0.4 million | 30 | 9 | 3.6 million |

Memory in use therefore runs between one and two times what the current
clients strictly need. The table does not shrink.

### Memory budget at full size

| Item | Size |
|---|---|
| Table: 104.9 million buckets × 128 bytes | 12.5 GiB |
| Busy pool, packet buffers, alert store | about 0.2 GiB |
| OS | about 1.5 GiB |
| Slack | about 1.5 GiB |

The table is ordinary process memory on huge pages. A restart forgets every
connection. That is accepted: this is a research project, and operational
robustness (surviving restarts, telling clients the server has forgotten
them, spreading out reconnects) is out of scope.

## 5. Life of a connection

1. **SYN.** Reply with a SYN-ACK whose sequence number is a keyed hash of the
   address and a coarse clock. Store nothing.
2. **First data segment.** If its acknowledgment number matches the cookie,
   the client is real. Parse the request, which must fit in one segment, map
   the county code to its 12-bit index, insert the record, and send the hello.
3. **Idle.** The record sits in the table. Keepalives and alerts arrive via
   the sweep.
4. **Close.** If the client sends FIN, answer with FIN and delete the record.
   If it sends a reset with the exact expected sequence number, delete.

### Packets on an idle connection

A segment is accepted only if its sequence number equals the client's
position and its acknowledgment equals our send position, both exactly.
Anything else on a known connection gets a bare acknowledgment carrying the
correct numbers, rate-limited. This is standard TCP behaviour, and stricter
than a normal stack against blind injection.

A segment for an unknown connection that is not a valid cookie gets a reset,
rate-limited. This is how clients learn that a connection has been dropped.

## 6. The sweep

There are no per-connection timers. Two cursors walk the bucket fronts.

### Keepalive cursor

One pass every 15 minutes, paced by the clock. For each record:

| Age found | Action |
|---|---|
| 0 | Set to 1 |
| 1 or 2 | Send a standard TCP keepalive, add 1 |
| 3 | Delete |

Any valid packet from the client resets the age to 0. A live idle client is
therefore probed every 30 minutes, and a client that vanishes silently is
deleted 45 to 60 minutes later. Because a record's position fixes its place
in the pass, keepalive load is spread evenly with no bursts.

### Alert cursor

Runs on demand. Pending alerts set bits in a 4,096-bit county bitmap, and the
cursor scans every bucket front, sending to each record whose county bit is
set. A full scan of a full-size table reads 6.7 GB and is expected to take a
few seconds; sending
is then limited by the link, not the scan.

Urgent alerts (tornado, flash flood) get their own pass that runs ahead of
any larger, slower fan-out already in progress.

Inserts can move records between buckets while a pass is running. A record
moved from ahead of the cursor to behind it is sent the pending alert at the
moment it moves. A record moved the other way may receive the alert twice;
clients drop duplicates by alert ID.

## 7. Pushes in flight

Sending an alert borrows a record from the busy pool: the full address, both
sequence numbers, a pointer to the shared alert payload, and a retransmit
deadline on a conventional timer wheel. When the client acknowledges, the
advanced send position is written back to the table and the busy record is
freed. After repeated retransmits with no answer, the connection is deleted.

The pool is sized by pushes per second times round-trip time, not by
connection count. One million records of 64 bytes is ample. If the pool
fills, the alert cursor pauses.

Packets arriving for a connection are checked against the busy pool first,
which is small enough to stay in cache.

## 8. Link budget

| Activity | Bytes on the wire | At 1 billion connections |
|---|---|---|
| Keepalive | 84 out, 84 in | 30-minute interval uses 37% of the link |
| Alert, 400-byte event | 474 out, 84 in | about 166,000 per second in the remaining 63% |
| New connection | about 285 out, 370 in | about 338,000 per second on the whole inbound link |

| Alert reaches | Time |
|---|---|
| 1 million subscribers | about 6 seconds |
| 50 million subscribers | about 5 minutes |
| All 1 billion | about 100 minutes |

Connections must be long-lived. If the average connection lasts one hour,
reconnects alone fill the inbound link. At six hours they use about 14%, and
roughly 15% of records belong to clients that have vanished and not yet been
swept out. Those records count against the billion: at a six-hour average
lifetime, a full table holds about 850 million live clients.

## 9. Alert ingestion

A separate small process polls `api.weather.gov/alerts/active`, works out
which alerts are new, and hands c1bhttpd a list of county indexes, a
priority and a ready-made payload. It also maintains the per-county list of
active alerts used in the hello. This is one polling client in place of a
billion.

## 10. Trust without TLS

There is no per-connection cryptography. Instead, each alert payload can
carry a signature made once, when the alert is ingested, and verified by the
client. The cost is 64 bytes of the 536, paid once per alert and never per
connection.

Other protections:

- **SYN floods:** no state exists before the cookie check.
- **Blind injection and resets:** exact-match rule (section 5).
- **Bucket targeting:** the permutation is keyed.

## 11. Deviations from a stock TCP

- No window scaling, timestamps, SACK or ECN.
- Requests must fit in one segment. Out-of-order or fragmented data is
  dropped and the client retransmits.
- Messages are capped at 536 bytes.
- Round-trip time and congestion window are forgotten between pushes.
- No TIME-WAIT state; segments for forgotten connections are reset.

## 12. Measured at one billion

The in-memory scale test (`src/bin/scale.rs`) was run to 1,000,000,000
connections on a Synology DS923+ (Ryzen Embedded R1600, 32 GB RAM), on one
thread. No network or kernel TCP was involved: a fake client built real
packets and the server processed them in memory. The connection rate
includes the fake client's own work.

| Measurement | Result |
|---|---|
| Connections held | 1,000,000,000, none evicted |
| Process memory | 12.51 GiB, or 13.4 bytes per connection |
| Table fill | 95.4% |
| Connection rate | about 264,000 per second |
| Time to fill | 62 minutes |
| Random lookup | 482 ns |
| Pause for the final doubling (6.25 to 12.5 GiB) | 34.6 s |
| Alert cursor, full scan | 9.1 s |
| Alert to one county of 312,500 subscribers | 9.7 s, all acknowledged |
| Keepalive pass with nothing to send | 46 s of processor time |
| Keepalive probes sent and answered | 1.4 million per second |

What this changes:

- **Doubling pauses are long.** They double with the table: 15.9 s, then
  34.6 s. Splitting in bursts between packets (section 4) is needed before
  this serves real traffic while growing.
- **The alert scan is slower than estimated**, at 0.69 GiB of bucket fronts
  per second. It adds about 9 seconds before the first subscriber of a
  county hears anything. The scan unpacks one record at a time and has not
  been optimized.
- **One thread is enough for keepalives** (1.4 million per second against
  the 0.56 million the 30-minute schedule needs) but is slower than the link
  at accepting new connections (264,000 against 338,000 per second).

### On a real gigabit link

The server ran on a laptop-class machine (Core Ultra 9 275HX, Linux 6.17)
using the raw-socket backend, with the load generator
(`src/bin/loadgen.rs`) on the Synology, through an ordinary switch. See
`scripts/lan-test.md`.

| Measurement | Result |
|---|---|
| 2 million clients at 50,000 per second | all connected, no retransmissions |
| Fastest lossless ramp | about 95,000 connections per second |
| What limited it | the load generator, at about 290,000 packets per second out |
| 20 million clients, ramped while keepalives ran | 19,933,522 connected (99.67%) |
| Server memory at 20 million | 412 MiB |
| Server processor use while ramping | about 13% of one core |
| Keepalives over four minutes | 31.9 million sent; 1,849 clients (0.009%) wrongly expired |
| Alert to one county of 19,935 subscribers | all delivered within the same second |

The server was never the bottleneck, so its own limit on a real link is
still unknown. With the roles swapped, the Synology as server lost about a
third of connections at 150,000 per second: its 4.4 kernel's raw-socket
path cannot keep up. The clients that failed to connect, and the ones
wrongly expired, came from packets the saturated load generator dropped.

## 13. Unmeasured

- **Router timeouts.** NAT devices are required to keep idle TCP connections
  for at least 124 minutes (RFC 5382), but many do not. Whether a 30-minute
  keepalive holds real mobile and home connections is unknown, and the link
  cannot probe much faster.
- **Keepalives under loss.** A client is deleted after two unanswered
  probes. With 20% packet loss injected on a test link, 8 of 100 live
  clients were deleted this way within 25 seconds *(measured, 3-second
  passes)*. At realistic loss rates the effect is far smaller, but at a
  billion connections it may still justify a third probe.
- **Huge pages.** The scale test ran on ordinary 4 KB pages.
- **County count** against the real NWS zone list.
- **NWS polling limits**, and whether a pushed NWS feed could replace polling.
- **The server's limit on a real link.** Finding it needs a faster load
  generator than the Synology, for example several generator processes.
- **AF_XDP (future work).** The real-network backend today is a raw socket,
  which costs a system call per batch and a copy per packet. AF_XDP would
  hand port-80 packets to the server without the kernel touching them. It
  needs a much newer kernel than the Synology's 4.4.
- **Multiple threads (future work).** The server and load generator are
  single-threaded. With a full-size table the server uses about 69% of one
  core at 140,000 new connections per second, so its ceiling is roughly
  200,000, against about 430,000 that the link allows. The intended design
  is one table per thread with the kernel steering each client to the same
  thread. Splitting the table four ways costs two tag bits per record,
  which takes a bucket from 10 records to 9 and a billion connections from
  12.5 GiB to about 13.7 GiB. The load generator is stateless, so it only
  needs its client range split and incoming packets spread across workers.
- **A billion over a real link.** The largest networked run is 20 million.

## References

- RFC 9293 (TCP), RFC 5961 (blind attack robustness), RFC 4987 (SYN cookies),
  RFC 5681 (congestion control), RFC 5382 (NAT behaviour for TCP).
- NWS API documentation: https://www.weather.gov/documentation/services-web-api
- Shieh, Myers, Sirer. "Trickles: A Stateless Network Stack." NSDI 2005.
- Hayes, Welzl, Armitage, Rossi. "Improving HTTP performance using
  'stateless' TCP." NOSSDAV 2011.
- Cleary. "Compact Hash Tables Using Bidirectional Linear Probing." IEEE
  Transactions on Computers, 1984.
