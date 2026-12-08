# blindrelay

Two peers set up an end-to-end encrypted session through an untrusted signaling
server, try a direct UDP path (hole punching), fall back to an untrusted relay, and
switch between paths with authentication and replay protection.

- [DESIGN.md](DESIGN.md): threat model, protocol, state machines, security argument, limitations
- [TESTING_REAL.md](TESTING_REAL.md): testing on your own VPS and networks

This is a demonstration project that has not been independently audited.

## Quick start

You need Git and Python 3.11 or newer (check with `python3 --version`). The commands
are for macOS and Linux.

**1. Clone**

```bash
git clone https://github.com/MithranHarsha/blindrelay.git
```

```bash
cd blindrelay
```

**2. Install** into a virtual environment

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

**3. Run the demo**

```bash
.venv/bin/python scripts/demo.py
```

To chat between two terminals, see the [five-minute walkthrough](#five-minute-walkthrough-four-terminals).
Run every command from the `blindrelay` folder.

## What the demo shows

`scripts/demo.py` runs servers and both peers locally: direct connection, forced relay fallback,
upgrade back to direct, rejected replay and forgery, network change, and a
malicious signaling server trying downgrade, candidate stripping and impersonation.

## Five-minute walkthrough (four terminals)

**1. Servers**

```bash
.venv/bin/p2psf-signal --host 127.0.0.1 --port 7400
```

```bash
.venv/bin/p2psf-relay --host 127.0.0.1 --port 7401
```

**2. Bob** (note the peer ID it prints)

```bash
.venv/bin/p2psf-peer listen --home /tmp/p2psf-bob --bind 127.0.0.1 --signal 127.0.0.1:7400 --relay 127.0.0.1:7401 --upgrade-interval 5
```

**3. Alice** (replace `BOB_ID`)

```bash
.venv/bin/p2psf-peer connect BOB_ID --alias bob --home /tmp/p2psf-alice --bind 127.0.0.1 --signal 127.0.0.1:7400 --relay 127.0.0.1:7401 --upgrade-interval 5
```

**4. Try it**

| Type | In | What happens |
|---|---|---|
| any text | either | encrypted chat; both show the same SAS |
| `/status` | alice | active path, RTT, counters, switch history |
| `/block-direct` | both | `PATH SWITCH ... -> relay` after missed keepalives |
| `/unblock-direct` | both | upgrade back to `host` within 5 s |
| `/send README.md` | alice | file arrives in bob's `downloads/` |
| `/rebind` | alice | new sockets, same session |
| `/rekey` | alice | key epoch advances |

To see attacks rejected, restart the signal server with `--downgrade-version`,
`--tamper-candidates` or `--mitm-keys` and connect again; Alice refuses the session.

## Tests

```bash
.venv/bin/pytest
```

Two tests need Linux with root (network namespaces with real NAT rules) and are
skipped elsewhere. With Docker, run everything, including those:

```bash
docker compose run --rm --build tests
```

| File | Covers |
|---|---|
| `test_handshake.py` | identity, SAS, TOFU, handshake, downgrade, replay of messages 1–3 |
| `test_transport.py`, `test_replay.py` | datagram format, replay window, rekey |
| `test_paths.py` | direct, fallback, upgrade, migration, rekey mid-session |
| `test_attacks.py` | hostile signaling, relay and on-path attacker |
| `test_fuzz.py` | random and mutated input |
| `test_e2e.py` | real CLI processes, demo script, network namespaces |

## Command reference

```
p2psf-peer   id | listen | connect TARGET   (--help for options)
p2psf-signal --host --port [evil flags]
p2psf-relay  --host --port --public-ip --port-range --allow [evil flags]
p2psf-proxy  --target HOST:PORT [--drop-direct --replay --flip-bits ...]
```
