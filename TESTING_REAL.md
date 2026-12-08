# Testing on real networks

> Only test on devices, networks and servers you own or have permission to use.
> Evil mode and the on-path proxy are for attacking **your own** deployment.

You need a small VPS with a public IPv4 address and two computers (called A and B).
Below, `VPS_IP` is the server's public address.

## 1. Servers on the VPS

Open these ports in the provider firewall **and** the host firewall:

| Port | Protocol | Service |
|---|---|---|
| 7400 | TCP and UDP | signaling and reflector |
| 7401 | UDP | relay control |
| 49000–49100 | UDP | relay allocations |

Copy the project to `/opt/p2psf`, then:

```bash
cd /opt/p2psf && python3 -m venv .venv && .venv/bin/pip install .
```

Find the peer IDs on A and B first (section 2) so the relay can be limited to them.
Without `--allow`, anyone who finds the relay can use it to send UDP.

`/etc/systemd/system/p2psf-signal.service`:

```ini
[Unit]
Description=p2psf signaling and reflector
After=network-online.target

[Service]
ExecStart=/opt/p2psf/.venv/bin/p2psf-signal --host 0.0.0.0 --port 7400
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/p2psf-relay.service` (replace the three placeholders):

```ini
[Unit]
Description=p2psf relay
After=network-online.target

[Service]
ExecStart=/opt/p2psf/.venv/bin/p2psf-relay --host 0.0.0.0 --port 7401 --public-ip VPS_IP --port-range 49000-49100 --allow PEER_ID_A --allow PEER_ID_B
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now p2psf-signal p2psf-relay
journalctl -fu p2psf-signal -u p2psf-relay
```

Docker alternative: `PUBLIC_IP=VPS_IP docker compose up -d signal relay`.

## 2. Peers on different NATs

Put A on home Wi-Fi and B on a phone hotspot. On both:

```bash
python3 -m venv .venv && .venv/bin/pip install .
```

```bash
.venv/bin/p2psf-peer id
```

Exchange the printed IDs over a channel you trust.

On B:

```bash
.venv/bin/p2psf-peer listen --expect PEER_ID_A --signal VPS_IP:7400 --relay VPS_IP:7401
```

On A:

```bash
.venv/bin/p2psf-peer connect PEER_ID_B --alias bob --signal VPS_IP:7400 --relay VPS_IP:7401
```

Compare the six-digit SAS by voice, then type `/verified`. Type `/status`.

**Expected:** in most cases `type=srflx` (or `prflx`): traffic goes directly between
the two NATs. If both machines are on one LAN you will see `type=host`.

**Symmetric NAT** (common on mobile carriers and corporate networks) picks a new
external port for every destination, so the address the reflector reported is not
the one the peer must hit. If only one side is symmetric, hole punching can still
work when the other NAT filters loosely (you will see `prflx`). If both are
symmetric, or the filtering side is strict, direct checks fail after about 5 s and
`/status` shows `type=relay` with the reason
`relay fallback: direct connectivity checks failed`. This is correct behaviour.

## 3. Force the relay, then watch the upgrade

The quick way: type `/block-direct` on one side, later `/unblock-direct`.

The realistic way is a firewall rule on A against B's public IP (shown in A's
`/status` as the active direct path). The relay is a different address, so it stays
reachable.

Linux:

```bash
sudo iptables -I OUTPUT -p udp -d B_PUBLIC_IP -j DROP
```

```bash
sudo iptables -I INPUT -p udp -s B_PUBLIC_IP -j DROP
```

macOS (loads into an anchor that the default `pf.conf` already evaluates):

```bash
printf 'block drop quick proto udp from any to B_PUBLIC_IP\nblock drop quick proto udp from B_PUBLIC_IP to any\n' | sudo pfctl -a com.apple/p2psf -f -
```

```bash
sudo pfctl -E
```

Within a few seconds both sides log `PATH SWITCH ... -> relay` with the reason
`3 consecutive authenticated keepalives unanswered`. Keep chatting: messages sent
during the outage arrive.

Remove the rule:

```bash
sudo iptables -D OUTPUT -p udp -d B_PUBLIC_IP -j DROP && sudo iptables -D INPUT -p udp -s B_PUBLIC_IP -j DROP
```

```bash
sudo pfctl -a com.apple/p2psf -F rules
```

Within about 20 s (`--upgrade-interval`) you should see
`upgrade: validated srflx path is better than relay`.

## 4. Network change

With a chat running, switch A from Wi-Fi to a hotspot. A notices the new address
within a few seconds and logs `local addresses changed`, then `network change`,
then a new `PATH SWITCH`. No new handshake happens and the SAS is unchanged. Type a
few messages while switching; they are delivered once the new path validates. If
nothing is detected, type `/rebind`.

## 5. Attacks against your own components

Stop the normal service, then run the evil version by hand, for example:

```bash
sudo systemctl stop p2psf-signal
```

```bash
/opt/p2psf/.venv/bin/p2psf-signal --port 7400 --mitm-keys
```

Signal server attacks (restart A and B's session each time):

| Flag | What you should see on A |
|---|---|
| `--tamper-candidates` | `SECURITY: handshake rejected: transcript_mismatch` |
| `--downgrade-version` | `SECURITY: handshake rejected: transcript_mismatch` or `downgrade_detected` |
| `--mitm-keys` | `SECURITY: handshake rejected: identity_mismatch` |
| `--replay` | session works; B logs `replayed_msg1` rejected |
| `--lie-reflexive` | session works; the srflx path fails, so relay (or a LAN host path) |
| `--inject-switch` | session works; forged packets dropped |

Relay attacks only matter while on the relay, so use `--no-direct` on one peer:

```bash
/opt/p2psf/.venv/bin/p2psf-relay --port 7401 --public-ip VPS_IP --port-range 49000-49100 --flip-bits 0.2 --replay --inject-switch --redirect
```

**Expected:** chat and file transfer still work. Logs show
`SECURITY: dropped packet (auth_failure)` and `(replay)`, and
`authenticated packet from new address ...: validating (not switching)`.
`/status` shows rising drop counters, and no switch to the spoofed address.

Remember to restore the normal services afterwards.

### On-path proxy

On B, use a fixed port and advertise a proxy running on a machine you own
(`PROXY_IP`), so A's direct traffic crosses it:

```bash
.venv/bin/p2psf-peer listen --port 7403 --advertise PROXY_IP:7402 --signal VPS_IP:7400 --relay VPS_IP:7401
```

```bash
.venv/bin/p2psf-proxy --host 0.0.0.0 --port 7402 --target B_LAN_IP:7403 --replay --flip-bits --inject-switch --redirect --drop-after 30 --drop-for 20
```

This needs `PROXY_IP` to reach B directly, so run all of it on one LAN.

Only A-to-B candidate traffic is forced through the proxy. B can still reach A's
own addresses, so when the proxy starts dropping, expect A to move to a direct
`prflx` path to B if one exists, and to the relay otherwise.

## 6. Show that the relay sees only ciphertext

Run a normal relay, put one peer on `--no-direct`, and capture on the VPS. Capture
port 7401: that carries all traffic between peers and relay (two allocations on one
relay are forwarded internally and never appear on the allocation ports).

```bash
sudo tcpdump -i any -w relay.pcap udp port 7401
```

Send a recognisable message such as `THE-SECRET-PHRASE`, stop the capture, then:

```bash
grep -c "THE-SECRET-PHRASE" relay.pcap
```

**Expected:** `0`. In Wireshark each relayed frame starts with `RL`, a relay
header, then the 34-byte session header and random-looking bytes.

A capture of TCP port 7400 will show handshake JSON (identity keys and candidate
addresses: documented metadata) and never any chat content.

## Local alternative without a VPS (Linux)

`scripts/netns_setup.sh` builds two NATed namespaces and a public one.

```bash
sudo scripts/netns_setup.sh up
```

Run the servers with `sudo ip netns exec p2p-pub ... --host 203.0.113.1`, and the
peers in `p2p-a` and `p2p-b`. `block`, `unblock` and `symmetric` simulate the
failures above; `down` removes everything. The automated version is
`docker compose run --rm tests`.
