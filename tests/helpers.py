"""Shared test helpers."""

from p2psf.config import Config
from p2psf.handshake import Initiator, Responder
from p2psf.identity import Identity
from p2psf.transport import SecureChannel


def run_handshake(config_i=None, config_r=None):
    config_i, config_r = config_i or Config(), config_r or Config()
    alice, bob = Identity.generate(), Identity.generate()
    initiator = Initiator(alice, bob.peer_id, [], config_i)
    responder = Responder(bob, config_r)
    msg2 = responder.handle_msg1(initiator.msg1, [])
    msg3, result_i = initiator.handle_msg2(msg2)
    result_r = responder.handle_msg3(msg3)
    return result_i, result_r


def channel_pair(**kwargs):
    a, b = run_handshake()
    return (SecureChannel(a.keys, a.version, a.suite, **kwargs),
            SecureChannel(b.keys, b.version, b.suite, **kwargs))
