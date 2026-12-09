#!/bin/sh
set -eu
sudo ip tuntap del dev "${1:-c1b0}" mode tun
