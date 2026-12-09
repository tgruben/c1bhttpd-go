# c1bhttpd (Go port)

A Go port of [solarkennedy/c1bhttpd](https://github.com/solarkennedy/c1bhttpd):
a push server that holds **one billion idle TCP connections on one machine
with 16 GB of RAM and a 1 GbE link**, and sends each client a notification
when there is something to say.

> **Status: early prototype, like the original.** The TCP stack, connection
> table, keepalives and alert pushes work on a development interface against
> real clients such as `curl`. An in-memory scale test has held 1,000,000,000
> connections in 12.63 GiB (13.6 bytes each) on one thread — measured on this
> port; see below. There is no NWS feed yet. See ARCHITECTURE.md for the
> design and what is unmeasured.

## Try it

```
scripts/tun-up.sh                # creates a virtual interface (needs sudo)
go run ./cmd/c1bhttpd            # type alerts on its standard input
curl -N http://10.4.0.2/alerts/OKC109
```

An input line such as `OKC109 Tornado Warning until 6:15 PM` is pushed to
every subscriber of that county.

Metrics are served in Prometheus text format on port 9100:
`curl http://localhost:9100/metrics`.

## Binaries

| Command | Purpose |
|---|---|
| `go run ./cmd/c1bhttpd` | The server. `tun` (default) or `raw <interface> <address>` backend. |
| `go run ./cmd/scale -- 1000000000` | In-memory scale test: no network, a stateless fake client. |
| `go run ./cmd/loadgen -- <iface> <server mac> <server ip> <conns> <rate>` | Load generator over a real interface (needs root). |

## Environment

- `C1B_METRICS_ADDR` — Prometheus endpoint (default `0.0.0.0:9100` server /
  `:9101` loadgen / off in scale; empty disables).
- `C1B_START_BUCKETS`, `C1B_MAX_BUCKETS` — table sizing. Default starts at
  52 MB and doubles to the full 12.5 GiB (104,857,600 buckets).
- `C1B_KEEPALIVE_PASS_SECS` — keepalive cursor period (default 900).
- `C1B_NEXT_HOPS` — raw backend: `11.0.0.0/8=90:09:d0:33:30:2f,...` routes
  replies for client ranges to given hardware addresses.
- `C1B_BASE_IP`, `C1B_WORKERS` — loadgen: client address range and thread
  count.

## Port notes

Faithful port of the Rust original's design (see ARCHITECTURE.md): the
128-byte buckets, the Feistel-scrambled addresses, SYN cookies, the
keepalive/alert sweeps and the cuckoo-kick inserts behave identically; the
unit tests are ported one for one.

Go-specific differences:

- The bucket array is one `mmap(MAP_NORESERVE)` region rather than a Go
  slice, so a reserved-but-unused table costs address space, not memory —
  matching the Rust `Vec` doubling behavior. Go's allocator would otherwise
  commit the whole reservation eagerly.
- `Rc<[u8]>` payloads became reference-counted shared buffers; fanout
  pushes hand every subscriber the same immutable bytes.

## Measured at one billion (this port)

`go run ./cmd/scale -- 1000000000 3200` on one thread, 62 GB machine:

| Measurement | This port | Rust original |
|---|---|---|
| Connections held | 1,000,000,000, none evicted | 1,000,000,000, none evicted |
| Process memory | 12.63 GiB | 12.51 GiB |
| Bytes per connection | 13.6 | 13.4 |
| Table fill | 95.4% | 95.4% |
| Connection rate | ~353,000/s | ~264,000/s |
| Time to fill | 47 min | 62 min |
| Random lookup | 338 ns | 482 ns |
| Final doubling pause (6.25 → 12.5 GiB) | 44 s | 34.6 s |
| Keepalive probes answered | 1.69 M/s | 1.4 M/s |

An alert to a county with 312,500 subscribers reached each exactly once in
6.4 s.

## License

As the original: Apache License 2.0 or MIT, at your option.
