"""Signed command envelopes using ML-DSA-65 (FIPS 204) via the pqcrypto package."""
from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import ml_dsa_65

DOMAIN_TAG = b"CYBERRES-CMD-v1\x00"
KIND_CHOICES = ("goto", "hold", "stop")
SIGNATURE_BYTES = ml_dsa_65.SIGNATURE_SIZE


class MalformedEnvelope(ValueError):
    """Raised when wire bytes cannot be parsed into an envelope."""


@dataclass(frozen=True)
class Command:
    agent_id: str
    robot_id: str
    seq: int
    issued_at: float  # sender clock, seconds
    deadline: float  # latest time execution may begin, sender clock
    kind: str
    x: float = 0.0
    y: float = 0.0
    speed: float = 0.0

    def canonical_bytes(self) -> bytes:
        body = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return DOMAIN_TAG + body.encode("utf-8")


@dataclass(frozen=True)
class Envelope:
    command: Command
    signature: bytes

    def to_wire(self) -> bytes:
        doc = {
            "cmd": asdict(self.command),
            "sig": base64.b64encode(self.signature).decode("ascii"),
        }
        return json.dumps(doc, sort_keys=True).encode("utf-8")

    @staticmethod
    def from_wire(data: bytes) -> "Envelope":
        try:
            doc = json.loads(data.decode("utf-8"))
            cmd = Command(**doc["cmd"])
            sig = base64.b64decode(doc["sig"], validate=True)
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise MalformedEnvelope(str(exc)) from exc
        return Envelope(cmd, sig)


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for ML-DSA-65."""
    return ml_dsa_65.keygen()


def sign_command(secret_key: bytes, cmd: Command) -> Envelope:
    return Envelope(cmd, ml_dsa_65.sign(secret_key, cmd.canonical_bytes()))


def verify_envelope(public_key: bytes, env: Envelope) -> bool:
    try:
        ml_dsa_65.verify(public_key, env.command.canonical_bytes(), env.signature)
    except (InvalidSignatureError, ValueError):
        return False
    return True
