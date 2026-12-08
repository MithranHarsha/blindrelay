"""Milestones 1-2: identity, SAS, TOFU, handshake, key schedule, downgrade protection."""

import json
import os
import stat
import time

import pytest

from p2psf.config import Config
from p2psf.errors import HandshakeError, P2PError, PinMismatchError
from p2psf.handshake import (MSG1, MSG2, Initiator, Responder, encode_message, split_message)
from p2psf.identity import Identity, KnownPeers, peer_id_for

from helpers import run_handshake


def test_identity_file_is_private_and_reloadable(tmp_path):
    path = tmp_path / "id.key"
    first = Identity.load_or_create(path)
    assert Identity.load_or_create(path).peer_id == first.peer_id
    assert len(first.peer_id) == 26 and first.peer_id == peer_id_for(first.public_bytes)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        os.chmod(path, 0o644)
        with pytest.raises(P2PError):
            Identity.load(path)


def test_tofu_pin_then_mismatch(tmp_path):
    store = tmp_path / "known_peers.json"
    bob, mallory = Identity.generate(), Identity.generate()
    assert KnownPeers(store).check_and_pin("bob", bob.public_bytes) == "new"
    assert KnownPeers(store).check_and_pin("bob", bob.public_bytes) == "match"
    with pytest.raises(PinMismatchError, match="HAS CHANGED"):
        KnownPeers(store).check_and_pin("bob", mallory.public_bytes)


def test_known_peers_list_verify_and_remove(tmp_path):
    store = tmp_path / "known_peers.json"
    bob = Identity.generate()
    peers = KnownPeers(store)
    peers.check_and_pin("bob", bob.public_bytes)
    assert list(peers.list_all()) == ["bob"]
    assert not peers.list_all()["bob"]["verified"]
    assert peers.mark_verified("bob")
    assert not peers.mark_verified("unknown")
    assert KnownPeers(store).list_all()["bob"]["verified"]
    assert KnownPeers(store).remove("bob")
    assert not KnownPeers(store).remove("bob")
    assert KnownPeers(store).list_all() == {}


def test_corrupt_pin_store_fails_closed(tmp_path):
    store = tmp_path / "known_peers.json"
    store.write_text("{not json")
    with pytest.raises(P2PError):
        KnownPeers(store)


def test_handshake_success_keys_and_sas_agree():
    a, b = run_handshake()
    assert a.sas == b.sas and len(a.sas.replace(" ", "")) == 6
    assert a.keys.session_id == b.keys.session_id and len(a.keys.session_id) == 16
    assert a.keys.send == b.keys.recv and a.keys.recv == b.keys.send
    assert a.keys.path_send == b.keys.path_recv and a.keys.path_recv == b.keys.path_send
    assert len({a.keys.send, a.keys.recv, a.keys.path_send, a.keys.path_recv}) == 4
    assert a.suite == 2 and a.version == 1


def test_best_mutual_version_is_chosen():
    a, b = run_handshake(Config(versions=(1, 2)), Config(versions=(1, 2, 3)))
    assert a.version == b.version == 2


def _setup(config_i=None, config_r=None):
    alice, bob = Identity.generate(), Identity.generate()
    initiator = Initiator(alice, bob.peer_id, [], config_i or Config())
    responder = Responder(bob, config_r or Config())
    return alice, bob, initiator, responder


def _rewrite(message, msg_type, **changes):
    _, body, tail = split_message(message, msg_type)
    body.update(changes)
    return encode_message(msg_type, body, tail)


@pytest.mark.parametrize("changes", [
    {"suites": [1]},
    {"caps": {"direct_ok": False, "relay_ok": True}},
    {"candidates": []},
])
def test_tampered_msg1_aborts(changes):
    config = Config()
    alice, bob = Identity.generate(), Identity.generate()
    from p2psf.candidates import Candidate
    initiator = Initiator(alice, bob.peer_id, [Candidate("host", "10.0.0.1", 5000)], config)
    responder = Responder(bob, config)
    msg2 = responder.handle_msg1(_rewrite(initiator.msg1, MSG1, **changes), [])
    with pytest.raises(HandshakeError) as err:
        initiator.handle_msg2(msg2)
    assert err.value.reason in ("transcript_mismatch", "downgrade_detected")


def test_tampering_detected_by_signature_even_if_ref_is_forged():
    """Removing the diagnostic echo check must not help the attacker."""
    _, _, initiator, responder = _setup()
    msg2 = responder.handle_msg1(
        _rewrite(initiator.msg1, MSG1, caps={"direct_ok": False, "relay_ok": True}), [])
    msg2 = _rewrite(msg2, MSG2, ref=initiator.ref)
    with pytest.raises(HandshakeError) as err:
        initiator.handle_msg2(msg2)
    assert err.value.reason == "bad_signature"


def test_version_downgrade_detected():
    config = Config(versions=(1, 2))
    _, _, initiator, responder = _setup(config, config)
    forged = _rewrite(initiator.msg1, MSG1, version=1, versions=[1])
    with pytest.raises(HandshakeError) as err:
        initiator.handle_msg2(responder.handle_msg1(forged, []))
    assert err.value.reason == "downgrade_detected"


def test_replayed_msg1_rejected():
    _, _, initiator, responder = _setup()
    responder.handle_msg1(initiator.msg1, [])
    with pytest.raises(HandshakeError) as err:
        responder.handle_msg1(initiator.msg1, [])
    assert err.value.reason == "replayed_msg1"


def test_replayed_msg2_rejected():
    alice, bob, first, responder = _setup()
    old_msg2 = responder.handle_msg1(first.msg1, [])
    first.handle_msg2(old_msg2)
    with pytest.raises(HandshakeError):  # same handshake object
        first.handle_msg2(old_msg2)
    second = Initiator(alice, bob.peer_id, [], Config())
    with pytest.raises(HandshakeError):  # a new handshake
        second.handle_msg2(old_msg2)


def test_replayed_msg3_rejected():
    alice, bob, first, responder = _setup()
    msg3, _ = first.handle_msg2(responder.handle_msg1(first.msg1, []))
    responder.handle_msg3(msg3)
    with pytest.raises(HandshakeError) as err:
        responder.handle_msg3(msg3)
    assert err.value.reason == "unexpected_message"
    second = Initiator(alice, bob.peer_id, [], Config())
    responder.handle_msg1(second.msg1, [])
    with pytest.raises(HandshakeError):
        responder.handle_msg3(msg3)


def test_stale_timestamp_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    old = Initiator(alice, bob.peer_id, [], Config(), now=lambda: time.time() - 200)
    with pytest.raises(HandshakeError) as err:
        Responder(bob, Config()).handle_msg1(old.msg1, [])
    assert err.value.reason == "stale_timestamp"


def test_msg1_for_another_peer_rejected():
    _, _, initiator, _ = _setup()
    other = Responder(Identity.generate(), Config())
    with pytest.raises(HandshakeError) as err:
        other.handle_msg1(initiator.msg1, [])
    assert err.value.reason == "wrong_target"


def test_full_mitm_with_attacker_identity_rejected():
    """Attacker answers msg1 with a perfectly valid msg2 under its own key."""
    _, bob, initiator, _ = _setup()
    mallory = Identity.generate()
    evil_responder = Responder(mallory, Config())
    # Mallory cannot use msg1 as is (wrong target), so it forges the check away.
    evil_responder.identity.peer_id = bob.peer_id
    msg2 = evil_responder.handle_msg1(initiator.msg1, [])
    with pytest.raises(HandshakeError) as err:
        initiator.handle_msg2(msg2)
    assert err.value.reason == "identity_mismatch"


@pytest.mark.parametrize("field", ["eph", "identity"])
def test_key_substitution_in_msg2_rejected(field):
    _, _, initiator, responder = _setup()
    msg2 = responder.handle_msg1(initiator.msg1, [])
    substitute = Identity.generate().public_bytes.hex() if field == "identity" else os.urandom(32).hex()
    with pytest.raises(HandshakeError) as err:
        initiator.handle_msg2(_rewrite(msg2, MSG2, **{field: substitute}))
    assert err.value.reason == "bad_signature"


def test_resigned_msg3_without_dh_secret_rejected():
    """Identity misbinding: re-signing msg3 under another key fails the MAC."""
    from p2psf import handshake as hs
    from p2psf.keyschedule import transcript_add

    _, _, initiator, responder = _setup()
    msg2 = responder.handle_msg1(initiator.msg1, [])
    msg3, _ = initiator.handle_msg2(msg2)
    mallory = Identity.generate()
    _, body, tail = split_message(msg3, hs.MSG3)
    body["identity"] = mallory.public_bytes.hex()
    forged_body = encode_message(hs.MSG3, body)
    th2 = responder._pending[initiator.ref].th2
    signature = mallory.sign(hs.SIG_CONTEXT_I + transcript_add(th2, forged_body))
    with pytest.raises(HandshakeError) as err:
        responder.handle_msg3(forged_body + signature + tail[64:])
    assert err.value.reason == "bad_mac"
    responder.handle_msg3(msg3)  # the genuine one still works


@pytest.mark.parametrize("data", [b"", b"\x01", b"\x01\x00\x02{}", b"\x01\xff\xff",
                                  b"\x01\x00\x04null", b"\x01\x13\x88" + b"[" * 5000])
def test_garbage_msg1_rejected_cleanly(data):
    with pytest.raises(HandshakeError):
        Responder(Identity.generate(), Config()).handle_msg1(data, [])
