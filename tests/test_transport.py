"""Milestone 3: encrypted transport, replay protection, rekey."""

import pytest

from p2psf import transport as t
from p2psf.errors import PacketError

from helpers import channel_pair


def reason(channel, packet):
    with pytest.raises(PacketError) as err:
        channel.open(packet)
    return err.value.reason


def test_roundtrip_and_ciphertext_hides_plaintext():
    a, b = channel_pair()
    packet = a.seal(t.DATA, b"attack at dawn", path_id=7)
    assert b"attack at dawn" not in packet
    header, payload = b.open(packet)
    assert (header.type, header.path_id, payload) == (t.DATA, 7, b"attack at dawn")


def test_header_and_body_are_authenticated():
    a, b = channel_pair()
    packet = a.seal(t.DATA, b"x" * 20)
    for index in range(len(packet)):
        mutated = bytearray(packet)
        mutated[index] ^= 1
        with pytest.raises(PacketError):
            b.open(bytes(mutated))
    assert b.open(packet)[1] == b"x" * 20  # failures did not poison state


def test_duplicate_rejected_and_reflection_rejected():
    a, b = channel_pair()
    packet = a.seal(t.DATA, b"1")
    b.open(packet)
    assert reason(b, packet) == "replay"
    assert reason(a, a.seal(t.DATA, b"mine")) == "auth_failure"


def test_probe_uses_separate_key():
    a, b = channel_pair()
    packet = bytearray(a.seal(t.PROBE, b"p" * 24))
    packet[1] = t.DATA
    assert reason(b, bytes(packet)) == "auth_failure"


def test_manual_rekey_with_reordering():
    a, b = channel_pair()
    before = a.seal(t.DATA, b"old")
    update = a.rekey()
    after = a.seal(t.DATA, b"new")
    assert b.open(after)[1] == b"new"  # works even if KEY_UPDATE is late/lost
    assert b.recv_epoch == 1
    assert b.open(update)[0].type == t.KEY_UPDATE
    assert b.open(before)[1] == b"old"


def test_rekey_triggers_by_packet_count_and_time():
    a, b = channel_pair(rekey_packets=3, rekey_seconds=1000)
    for _ in range(3):
        assert not a.rekey_due()
        b.open(a.seal(t.DATA, b"."))
    assert a.rekey_due()
    c, _ = channel_pair(rekey_seconds=0)
    assert not c.rekey_due()
    c.seal(t.DATA, b".")
    assert c.rekey_due()


def test_old_epoch_discarded():
    a, b = channel_pair()
    ancient = a.seal(t.DATA, b"ancient")
    for _ in range(3):
        b.open(a.rekey())
        b.open(a.seal(t.DATA, b"."))
    assert reason(b, ancient) == "bad_epoch"


def test_reliable_adaptive_rto_and_deferred_first_send():
    from p2psf.reliable import Reliable

    sent: list[bytes] = []
    allow_send = False
    rtt = 0.01

    def send_cb(payload: bytes) -> bool:
        if not allow_send:
            return False
        sent.append(payload)
        return True

    rel = Reliable(send_cb, lambda _: None, rto=0.3, rtt_getter=lambda: rtt)
    assert rel.current_rto() == 0.15
    rtt = 0.4
    assert rel.current_rto() == pytest.approx(1.2)
    rtt = 2.0
    assert rel.current_rto() == 2.0

    rel.send(b"hello")
    assert sent == []
    allow_send = True
    rel.tick()  # first actual send after path became active is not a retransmit
    assert len(sent) == 1
    assert rel.retransmits == 0
