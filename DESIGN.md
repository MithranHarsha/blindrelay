# Design

## 1. Architecture

```mermaid
flowchart LR
    A[peer A] <-- "direct UDP (hole punched)" --> B[peer B]
    A <-- "TCP: opaque blobs" --> S[signal-server + UDP reflector]
    B <-- "TCP: opaque blobs" --> S
    A <-- "UDP: ciphertext" --> R[relay]
    B <-- "UDP: ciphertext" --> R
```

Only the two peers hold keys. The signal server routes blobs and reports observed
addresses. The relay forwards datagrams. Neither is trusted for anything beyond
availability.

| Module | Role |
|---|---|
| `identity.py` | Ed25519 identity file (0600), peer ID, TOFU pins, SAS formatting |
| `handshake.py` | Three-message authenticated key exchange |
| `keyschedule.py` | HKDF key derivation, transcript hash, key ratchet |
| `transport.py` | Datagram format, AEAD, replay window, rekey |
| `replay.py` | Sliding window and nonce cache |
| `candidates.py` | Candidate parsing, priority, host address discovery |
| `netio.py` | Direct UDP socket and reflector query |
| `relay_client.py` | Relay wire protocol and client |
| `signaling_client.py` | Rendezvous client with reconnect |
| `pathmgr.py` | Probing, validation, switching, upgrade, migration |
| `reliable.py` | Ordered ack/retransmit for chat and files |
| `peer.py` | `Peer` (sockets, handshakes) and `Session` |
| `cli.py` | Chat and file demo |
| `servers/` | `signal_server`, `relay_server`, `evil`, `onpath_proxy` |

## 2. Threat model

**The attacker can**

- fully control the signal server (drop, delay, reorder, replay, modify, inject
  messages; lie about reflexive addresses);
- fully control the relay (the same powers over relayed datagrams);
- sit on any network link, capture and replay packets, and spoof source addresses;
- block the direct path to force relay use.

**Goals**

- **G1** Mutual authentication: each peer knows it talks to the holder of the expected identity key.
- **G2** Confidentiality and integrity of all session data on every path.
- **G3** A path carries data only after both peers prove liveness and key possession *on that path*.
- **G4** Replayed handshake messages, data packets and path messages are rejected.
- **G5** Offered versions, suites, capabilities and candidates cannot be stripped undetected.
- **G6** Compromise of relay or signaling yields at most metadata and denial of service.

**Non-goals**

- *Preventing denial of service.* An attacker who blocks the direct path can always
  force the relay, and one who blocks everything stops the session. What we
  guarantee is that security over the relay is identical to security over a
  direct path, not that a direct path always works.
- *Hiding traffic metadata* from the relay or signal server.

## 3. Identity and trust

- Identity: an Ed25519 key pair in `identity.key` (mode 0600; loading refuses a
  file others can read).
- Peer ID: `base32(SHA-256(public key))`, lowercase, first 26 characters (130 bits).
- The initiator dials a peer ID and rejects any identity that does not hash to it.
  If the ID was obtained over a trustworthy channel, there is no first-contact risk
  for the initiator.
- `known_peers.json` maps a local alias to a pinned key. A different key under a
  pinned alias is a hard failure, checked before message 3 is sent. A corrupt pin
  file is an error, never silently replaced.
- A listener accepts anyone (and pins them by ID) unless started with `--expect`.
- Identity claims from the signal server (the `from` field) are routing hints only.

### Short authentication string

Six digits. Because six digits can be brute forced, the SAS uses a commitment:

- message 1 carries `commit = SHA-256(label ‖ sas_nonce_i ‖ identity_i)`;
- message 2 carries the responder's `sas_nonce`;
- message 3 reveals `sas_nonce_i` and `identity_i`;
- `SAS = SHA-256(label ‖ transcript_through_msg2 ‖ sas_nonce_i ‖ identity_i)`.

Each side of a man-in-the-middle must fix its values before seeing the other
side's randomness, so one attempt succeeds with probability about 10⁻⁶ instead of
being grindable offline. An attacker may still abandon handshakes with a responder
and retry; the responder limits accepted message 1s to 5 per second (burst 20).

## 4. Handshake

SIGMA-style: ephemeral X25519, Ed25519 signatures, and a key-confirmation MAC. I
chose this over `noiseprotocol` because Noise XX has no signature keys (its static
keys are DH keys), and the task asks for Ed25519 identities.

```mermaid
sequenceDiagram
    participant I as Initiator
    participant S as signal-server (untrusted)
    participant R as Responder
    I->>S: msg1
    S->>R: msg1
    R->>S: msg2 + sig_R + mac_R
    S->>I: msg2 + sig_R + mac_R
    Note over I: check version/suite choice, signature,<br/>MAC, peer ID, pin
    I->>S: msg3 + sig_I + mac_I
    S->>R: msg3 + sig_I + mac_I
    Note over I,R: derive session keys, then probe paths
```

Encoding: `type u8 | length u16 | JSON body | [signature 64 | mac 32]`. Parsers
require exactly the listed fields with the right types.

| Message | Body fields |
|---|---|
| 1 | `version`, `versions`, `suites`, `eph`, `nonce`, `ts`, `candidates`, `caps{direct_ok, relay_ok}`, `target`, `commit` |
| 2 | `ref` (SHA-256 of msg1), `version`, `versions`, `suite`, `suites`, `eph`, `nonce`, `ts`, `candidates`, `caps`, `identity`, `sas_nonce` |
| 3 | `ref`, `identity`, `sas_nonce` |

Transcript: `h₀ = SHA-256("p2psf v1 transcript")`, `h' = SHA-256(h ‖ SHA-256(data))`.

- `sig_R` signs `context_R ‖ H(msg1, msg2 body)`; `mac_R` is an HMAC over the same
  hash under a key derived from the X25519 secret.
- `sig_I`, `mac_I` do the same over `H(msg1, msg2, msg3 body)`.
- The MAC matters: signatures alone would let an attacker replace message 3 with
  one signed by *its own* key, leaving the responder believing a session whose keys
  the real initiator holds belongs to the attacker (identity misbinding).

Checks:

- Both sides require the chosen version and suite to be the best mutual one.
- Timestamps must be within ±120 s.
- Message 1 nonces are remembered for 10 minutes. The cache is keyed on the nonce
  alone, which is stricter than (nonce, peer) and necessary because the initiator
  is not yet authenticated at message 1.
- `target` stops a message 1 for one peer being replayed at another.

Suites: `1` = AES-256-GCM, `2` = ChaCha20-Poly1305 (preferred). Version `1` is the
only protocol version; the negotiation is generic and tested with a second one.

## 5. Key schedule

`HKDF-SHA256(ikm = X25519 secret, salt = final transcript hash, info = label)`:

| Label | Use |
|---|---|
| `traffic i2r` / `traffic r2i` | everything except probes, one key per direction |
| `path_key i2r` / `path_key r2i` | `PROBE` and `PROBE_ACK` |
| `session id` (16 bytes) | session identifier in every header |

The task describes one `path_key`; it is split per direction so the two sides can
never use the same (key, nonce) pair.

Rekey: after 2²⁰ packets or 10 minutes a sender emits `KEY_UPDATE` under the old
key and ratchets (`k' = HKDF(k, "key update")`). The header's epoch field lets the
receiver follow even if `KEY_UPDATE` is lost; it commits a new key only after a
packet authenticates under it, keeps one previous epoch for reordering, and skips
at most 16 epochs.

## 6. Datagram format

```
 version u8 | type u8 | session_id [16] | path_id u32 | epoch u32 | packet_number u64
 AEAD ciphertext + 16-byte tag
```

- The 34-byte header is the associated data.
- Nonce = four zero bytes ‖ packet number.
- Packet numbers are **session-wide**, not per path, so a packet captured on one
  path is a duplicate on all paths.
- Replay protection is a 1024-packet sliding window per direction. It is updated
  only after authentication.

| Type | Name | Payload | Extra protection |
|---|---|---|---|
| 1 | `DATA` | reliability frame | window |
| 2 | `PROBE` | challenge [16], counter u64 | path key |
| 3 | `PROBE_ACK` | echoed challenge, counter | path key; challenge must be outstanding **on that path** |
| 4 | `PATH_SWITCH` | `session_id`, `new_path_id`, `reason`, `switch_seq`, `challenge_echo` | monotonic seq; bound to the path |
| 5 | `PATH_SWITCH_ACK` | `switch_seq` | must match the pending switch and path |
| 6 | `CANDIDATES_UPDATE` | `seq`, `network_change`, `candidates` | monotonic seq; rate limit; also sent via signaling |
| 7 | `KEY_UPDATE` | new epoch u32 | window |
| 8 | `CLOSE` | empty | window |

Other protocols:

| Protocol | Format |
|---|---|
| Signaling (TCP, JSON lines) | `challenge{nonce}` → `register{peer_id,pubkey,sig}` → `registered`; then `send{to,blob}` / `msg{from,blob}`. Blobs: `"H"`+handshake or `"S"`+session datagram |
| Reflector (UDP) | `"P2PR"`+txid[12], padded to 32 bytes → `"P2PS"`+txid+ip+port (22 bytes) |
| Relay (UDP) | `"RL"`+type: `ALLOCATE` (signed), `ALLOCATED`, `REFRESH`, `PERMIT`, `PERMITTED`, `SEND`, `DATA`, `ERROR` |
| Reliability (inside `DATA`) | `REL`+seq+bytes, `ACK`+seq, `UNRELIABLE`+bytes |

## 7. Candidates and connectivity checks

Candidates are `host`, `srflx` (from the reflector) and `relay`. They travel inside
the signed handshake. Direct sockets probe `host` and `srflx` addresses; the local
relay allocation probes the peer's relay address. An unexpected source address
becomes a peer-reflexive (`prflx`) path.

Both sides probe at once with backoff (0, 0.1, 0.3, 0.7, 1.5, 3, 4.5 s), which opens
NAT mappings; a received probe also triggers an immediate reverse check. A path is
**validated** only when our fresh random challenge returns, authenticated, on the
same (local socket, remote address) it was sent on.

## 8. Path management

```mermaid
stateDiagram-v2
    [*] --> candidate
    candidate --> probing: address learned
    probing --> validated: authenticated PROBE_ACK
    probing --> failed: checks time out
    validated --> active: PATH_SWITCH accepted / acknowledged
    validated --> standby: another path chosen
    standby --> active: PATH_SWITCH
    active --> standby: switched away, still healthy
    active --> failed: 3 keepalives unanswered / address retired
    standby --> failed: 3 keepalives unanswered
    validated --> failed: 3 keepalives unanswered
    failed --> probing: periodic re-probe or incoming probe
```

**One side decides.** The handshake initiator is *controlling*; only it sends
`PATH_SWITCH`. The peers therefore never choose conflicting paths. Its keepalives
need both directions to work, so it notices a failure in either one. The controlled
side never abandons its active path on its own (that could strand it when loss is
one-way); it keeps sending there until told to move.

**Switching.** The controller picks a path that (a) it validated within the last
5 s and (b) on which it recently received the peer's probe. It sends `PATH_SWITCH`
on that path, echoing the peer's challenge. The controlled side accepts only if the
seq is newer, the echo is a challenge it issued on *this* path, and it has
validated the path itself. Both then log the switch and its reason. Each
retransmission uses a new seq. If no acknowledgement arrives, the path is failed
and the controller restates its current choice so the two cannot stay out of step.

**Priority:** host > srflx = prflx > relay. A switch happens when the active path
fails or a strictly better class validates.

**Fallback** is caused only by local evidence: unanswered authenticated keepalives,
or checks timing out. Forged messages, ICMP errors and relay error replies are
logged at most.

**Upgrade:** failed direct candidates are re-probed every 20 s (configurable).

**Network change:** the peer watches its source addresses (every 2 s; `/rebind`
forces it), opens new sockets and a new relay allocation, reconnects signaling, and
sends `CANDIDATES_UPDATE`. Paths to retired addresses are failed and new ones
validated. The session keys, ID and packet numbers carry on; no new handshake.

**Anti-amplification.** For an address learned from a packet's source, at most 3×
the bytes received are sent before it validates. Addresses in the peer's
*authenticated* candidate list are exempt, because otherwise the first probe could
never be sent. That exemption is bounded: at most 16 candidates, small probes on a
fixed schedule, 32 paths, and rate-limited candidate updates. Application data is
never sent to an unvalidated address.

## 9. Servers

**Signal server:** registration proves key ownership (anti-squatting only), token
bucket per connection, 64 KiB line limit, 60 s queue for offline peers.

**Relay:** signed, timestamped allocation requests; forwards only between an
allocation and addresses its owner permitted (checked both ways); byte and rate
quotas; expiry after 10 minutes without refresh; at most 32 allocations per source
IP; optional `--allow PEER_ID` allowlist; never replies with more bytes than it
received from an unknown client. It has no keys.

## 10. Security argument per goal

Tests are in `tests/`. Each attack test asserts that the attack fails **and** that
the matching counter or log line appears.

### G1 Mutual authentication

Each side signs the transcript, which contains both fresh ephemerals, with its
identity key, and confirms possession of the DH secret with a MAC. The initiator
requires the responder key to hash to the dialled peer ID; pins catch key changes;
`--expect` constrains the responder.

Tests: `test_signaling_mitm_cannot_impersonate`,
`test_full_mitm_with_attacker_identity_rejected`,
`test_key_substitution_in_msg2_rejected`,
`test_resigned_msg3_without_dh_secret_rejected`, `test_tofu_pin_then_mismatch`,
`test_reconnect_pins_and_detects_changed_key`,
`test_listener_expecting_a_peer_rejects_others`.

### G2 Confidentiality and integrity

Session keys come from ephemeral-ephemeral X25519 known only to the two
authenticated ends. Every datagram on every path is AEAD-sealed with the header as
associated data; paths and relays only see ciphertext.

Tests: `test_header_and_body_are_authenticated`, `test_relay_sees_only_ciphertext`,
`test_relay_bit_flips_dropped_and_session_survives`,
`test_on_path_proxy_attacks_then_drop_and_recovery`.

### G3 Path switch authenticity

Data moves only to a path both sides have validated by fresh challenge/response.
`PATH_SWITCH` is sealed, sequenced, and tied to a challenge issued on that path. A
packet from a new address starts validation, never a switch.

Tests: `test_spoofed_source_does_not_migrate_and_amplification_is_bounded`,
`test_replayed_path_switch_rejected`,
`test_forged_switch_and_candidates_update_rejected`,
`test_unauthenticated_packets_never_cause_anything`.

### G4 Replay resistance

Handshake: nonce cache and timestamps for message 1; messages 2 and 3 are bound to
fresh values of the current exchange and pending state is consumed on use.
Datagrams: session-wide numbers and the sliding window. Path messages:
additionally their own monotonic sequence numbers.

Tests: `test_replayed_msg1_rejected`, `test_replayed_msg2_rejected`,
`test_replayed_msg3_rejected`, `test_replayed_handshake_messages_rejected`,
`test_replayed_data_dropped_on_same_and_other_paths`,
`test_replayed_path_switch_rejected`, `test_replayed_candidates_update_rejected`,
`test_window_matches_reference_model`.

### G5 Downgrade resistance

Everything offered is in the transcript both sides sign, so any change makes the
signatures disagree. Independently, each side recomputes the best mutual version
and suite. The `ref` echo in message 2 only gives a clearer error; a test shows
the signature still catches tampering when the echo is forged.

Tests: `test_tampered_msg1_aborts`,
`test_tampering_detected_by_signature_even_if_ref_is_forged`,
`test_version_downgrade_detected`, `test_signaling_tampering_aborts_handshake`.

### G6 Infrastructure compromise

By G1, G2, G4 and G5 a malicious server or relay cannot read, impersonate, alter or
replay. Lying about reflexive addresses only adds candidates that fail validation.
Unauthenticated input never changes the active path.

Tests: `test_relay_sees_only_ciphertext`,
`test_forced_relay_keeps_every_security_property`,
`test_hostile_relay_replay_inject_redirect`,
`test_lying_reflector_at_worst_forces_relay`,
`test_signaling_mitm_cannot_impersonate`, `test_relay_does_not_amplify`,
`test_candidate_update_flood_cannot_aim_probes_at_victims`.

Robustness: `tests/test_fuzz.py` feeds seeded random and mutated input to the packet
parser, handshake handlers, signaling and relay entry points, and authenticated but
malformed payloads to a session.

## 11. Evil mode

| Attack | Where |
|---|---|
| `--tamper-candidates`, `--downgrade-version`, `--mitm-keys`, `--lie-reflexive` | signal server |
| `--replay`, `--inject-switch` | signal server, relay, proxy |
| `--flip-bits`, `--redirect` | relay, proxy |
| `--drop-direct` (or `--drop-after`/`--drop-for`) | proxy |

The signal server learns a session ID only if a session datagram passes through it,
so its forged path messages are often rejected as unknown session; the relay and
proxy see the real ID and their forgeries reach the AEAD check.

## 12. Known limitations

- **Metadata** is visible: who talks to whom, when, how much, and IP addresses. The
  session ID and packet numbers are cleartext and constant across paths, so an
  observer can link a session before and after a network change.
- **Handshake contents are not encrypted.** Signaling sees identity keys and
  candidate addresses. A responder also reveals its candidates to anyone who knows
  its peer ID and sends a message 1, even with `--expect`.
- **Denial of service** is possible for signaling, relay or any on-path attacker.
- **First contact.** A listener without `--expect` trusts whoever connects first.
  Data sent before the SAS is compared relies on how you obtained the peer ID.
- **No post-compromise security.** Rekeying is a one-way ratchet: stealing a current
  key does not expose earlier epochs, but exposes later ones. Probe keys are not
  ratcheted. A new handshake is required to heal.
- **Keys on disk are not passphrase protected**, and Python cannot reliably erase
  secrets from memory.
- The handshake replay cache is lost on restart. A replayed message 1 within 120 s
  would then be answered, but cannot complete.
- An on-path attacker who faithfully forwards probes can become part of a validated
  path (as in QUIC). It gains metadata and the ability to drop, nothing more.
- A dishonest *authenticated peer* can make you send a bounded number of small
  probes to addresses it lists.
- A restarted relay is not rejoined automatically (its error replies are
  unauthenticated and deliberately not acted on); use `/rebind`.
- IPv4 only; one session per process; one reflector, so NAT type is not diagnosed;
  no UPnP, path MTU discovery or congestion control (fixed 64-message window).
- Not independently reviewed or audited. Treat it as a demonstration, not a
  production protocol.
