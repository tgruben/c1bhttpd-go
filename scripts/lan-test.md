# Load test over a real link

Two machines on the same switch: one runs the server on a raw socket, the
other runs the load generator. All addresses involved are invented, and
frames are sent straight to the other machine's hardware address, so
nothing is routed.

Each machine's own kernel also sees these frames. A blackhole route makes
it discard them instead of forwarding them to the router:

    # on the server machine (the server answers as 10.9.0.2)
    sudo ip route add blackhole 10.9.0.2/32
    sudo ./c1bhttpd raw <interface> 10.9.0.2

    # on the load generator machine (clients are 11.0.0.0 and upward)
    sudo ip route add blackhole 11.0.0.0/8
    sudo ./loadgen <interface> <server hardware address> 10.9.0.2 <connections> <per second>

To push an alert, type on the server's standard input, for example
`LGC007 Tornado Warning`.

Remove the routes afterwards with `sudo ip route del blackhole ...`.

## Watching a run in Grafana

Both programs serve Prometheus-format metrics: the server on port 9100 and
the load generator on port 9101. `telegraf-c1b.conf` is a small, separate
Telegraf configuration that scrapes both every two seconds into one InfluxDB
table named `c1b`, and `grafana-c1bhttpd.json` is the dashboard that graphs
it (upload it with a POST to Grafana's `/api/dashboards/db`).

    telegraf --config telegraf-c1b.conf

Stop that Telegraf when the test is over, and drop the `c1b` table when the
data is no longer wanted.
