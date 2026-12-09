#!/bin/sh
# Create the development TUN interface, owned by the current user.
# The host is 10.4.0.1; c1bhttpd answers as 10.4.0.2.
set -eu
IF=${1:-c1b0}
sudo ip tuntap add dev "$IF" mode tun user "$(id -un)"
sudo ip addr add 10.4.0.1/24 dev "$IF"
sudo ip link set "$IF" up
echo "$IF is up. Run: cargo run --release    then: curl -N http://10.4.0.2/alerts/OKC109"
