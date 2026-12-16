import pytest
from cyberres.envelope import Command, Envelope, MalformedEnvelope, generate_keypair, sign_command, verify_envelope

PK, SK = generate_keypair()


def _cmd(**kw):
    base = dict(agent_id="planner", robot_id="r1", seq=1, issued_at=1.0, deadline=1.3, kind="goto", x=2.0, y=3.0, speed=1.0)
    base.update(kw)
    return Command(**base)


def test_sign_verify_roundtrip():
    env = sign_command(SK, _cmd())
    assert verify_envelope(PK, Envelope.from_wire(env.to_wire()))


def test_tampered_field_fails():
    env = sign_command(SK, _cmd())
    tampered = Envelope(_cmd(x=9.0), env.signature)
    assert not verify_envelope(PK, tampered)


def test_wrong_key_fails():
    other_pk, _ = generate_keypair()
    assert not verify_envelope(other_pk, sign_command(SK, _cmd()))


def test_truncated_signature_fails_cleanly():
    env = sign_command(SK, _cmd())
    assert not verify_envelope(PK, Envelope(env.command, env.signature[:-10]))


@pytest.mark.parametrize("bad", [b"not json", b'{"cmd": {}}', b'{"cmd": {"agent_id":"a"}, "sig": "!!"}'])
def test_malformed_wire_raises(bad):
    with pytest.raises(MalformedEnvelope):
        Envelope.from_wire(bad)
