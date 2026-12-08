#!/usr/bin/env bash
# Two NATed peers and a public "internet" namespace for signal-server + relay.
#
#   p2p-a 10.0.1.2 -- 10.0.1.1 p2p-nata 203.0.113.2 --+
#                                                    +-- br0 203.0.113.1  p2p-pub
#   p2p-b 10.0.2.2 -- 10.0.2.1 p2p-natb 203.0.113.3 --+
#
# Usage (Linux, root): netns_setup.sh up | down | block | unblock | symmetric
set -euo pipefail

up() {
    down 2>/dev/null || true
    for ns in p2p-pub p2p-nata p2p-natb p2p-a p2p-b; do
        ip netns add "$ns"
        ip -n "$ns" link set lo up
    done
    ip -n p2p-pub link add br0 type bridge
    ip -n p2p-pub addr add 203.0.113.1/24 dev br0
    ip -n p2p-pub link set br0 up

    side() { # letter, lan subnet number, wan host number
        local x=$1 n=$2 w=$3
        ip -n "p2p-nat$x" link add wan type veth peer name "to$x" netns p2p-pub
        ip -n p2p-pub link set "to$x" master br0
        ip -n p2p-pub link set "to$x" up
        ip -n "p2p-nat$x" addr add "203.0.113.$w/24" dev wan
        ip -n "p2p-nat$x" link set wan up

        ip -n "p2p-$x" link add eth0 type veth peer name lan netns "p2p-nat$x"
        ip -n "p2p-nat$x" addr add "10.0.$n.1/24" dev lan
        ip -n "p2p-nat$x" link set lan up
        ip -n "p2p-$x" addr add "10.0.$n.2/24" dev eth0
        ip -n "p2p-$x" link set eth0 up
        ip -n "p2p-$x" route add default via "10.0.$n.1"
        ip -n "p2p-nat$x" route add default via 203.0.113.1

        ip netns exec "p2p-nat$x" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
        local ipt="ip netns exec p2p-nat$x iptables"
        $ipt -t nat -A POSTROUTING -o wan -j MASQUERADE
        # Drop unsolicited inbound like a home router. Dropping (not rejecting)
        # also stops stray packets from claiming the NAT mapping.
        $ipt -A INPUT -i wan -m conntrack --ctstate NEW -j DROP
        $ipt -A FORWARD -i wan -m conntrack --ctstate NEW -j DROP
    }
    side a 1 2
    side b 2 3
    echo "ready: servers in p2p-pub (203.0.113.1), peers in p2p-a and p2p-b"
}

down() {
    for ns in p2p-a p2p-b p2p-nata p2p-natb p2p-pub; do
        ip netns del "$ns" 2>/dev/null || true
    done
}

block() { # drop direct traffic between the two NATs
    ip netns exec p2p-nata iptables -I FORWARD 1 -p udp -d 203.0.113.3 -j DROP
    ip netns exec p2p-nata iptables -I FORWARD 1 -p udp -s 203.0.113.3 -j DROP
}

unblock() {
    ip netns exec p2p-nata iptables -D FORWARD -p udp -d 203.0.113.3 -j DROP
    ip netns exec p2p-nata iptables -D FORWARD -p udp -s 203.0.113.3 -j DROP
}

symmetric() { # random source port per destination: hole punching should fail
    for x in a b; do
        ip netns exec "p2p-nat$x" iptables -t nat -F POSTROUTING
        ip netns exec "p2p-nat$x" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully
    done
}

case "${1:-}" in
    up|down|block|unblock|symmetric) "$1" ;;
    *) echo "usage: $0 up|down|block|unblock|symmetric" >&2; exit 2 ;;
esac
