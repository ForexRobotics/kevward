# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Signed statements (#361): the composite ML-DSA-65 + Ed25519 signature of
truthgate's docs/signing.md, and kevward's own statement format.

The signature is byte-for-byte truthgate's (``id-MLDSA65-Ed25519-SHA512``,
RFC 10073): public key ``mldsaPK (1952) || ed25519PK (32)``, signature
``mldsaSig (3309) || ed25519Sig (64)``, message
``M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)``; ML-DSA-65 signs
``M'`` with ``Label`` as its context, Ed25519 signs ``M'``. Both must verify.

The statement ``M`` is short text whose exact bytes are signed (never
re-serialised): first line ``kevward-signed/v1``, then ``name: value`` lines
in a fixed order, LF line ends. Verification needs ``cryptography>=48``
(``pip install kevward[policy]``); it is imported only here, lazily.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from datetime import datetime, timezone

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
MLDSA_PK, ED_PK = 1952, 32
MLDSA_SIG, ED_SIG = 3309, 64
PK_LEN, SIG_LEN = MLDSA_PK + ED_PK, MLDSA_SIG + ED_SIG
MAX_STATEMENT = 4096
FIRST_LINE = "kevward-signed/v1"
FINGERPRINT = re.compile(r"sha256:[0-9a-f]{64}")
CLOCK_SKEW_S = 300           # not_before may be this far in the future
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_NUM = re.compile(r"0|[1-9]\d{0,17}")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
FLEET = re.compile(r"fr-[a-z0-9]{16}")
HOST_ID = re.compile(r"[0-9a-f]{32}")

# Lines after the first, in order, per kind.
KINDS = {
    "policy": ("kind", "fleet", "host", "serial", "not_before", "not_after", "payload"),
}


class SignatureError(Exception):
    """A refused statement: ``reason`` is one of truthgate's names
    (``signature_*``) so the console can tell them apart; ``extra`` goes into
    the response next to it."""

    def __init__(self, reason: str, message: str, **extra):
        super().__init__(message)
        self.reason, self.message, self.extra = reason, message, extra


def supported() -> bool:
    """Can this kevward verify signatures (cryptography with ML-DSA)?"""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
    except Exception:  # noqa: BLE001 - ImportError, or an old cryptography
        return False
    return True


def fingerprint(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def m_prime(message: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("ctx longer than 255 bytes")
    return PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def verify(message: bytes, public_key: bytes, signature: bytes, ctx: bytes) -> bool:
    """Both halves of the composite signature; False on any mismatch."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    if len(public_key) != PK_LEN or len(signature) != SIG_LEN:
        return False
    mp = m_prime(message, ctx)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key[:MLDSA_PK]).verify(
            signature[:MLDSA_SIG], mp, LABEL)
        ed25519.Ed25519PublicKey.from_public_bytes(public_key[MLDSA_PK:]).verify(
            signature[MLDSA_SIG:], mp)
    except (InvalidSignature, ValueError):
        return False
    return True


def sign(message: bytes, mldsa_key, ed_key, ctx: bytes) -> bytes:
    """Make a composite signature (tests and local tooling; the console signs
    with its own implementation)."""
    mp = m_prime(message, ctx)
    return mldsa_key.sign(mp, LABEL) + ed_key.sign(mp)


def _b64(v, name: str, size: int) -> bytes:
    if not isinstance(v, str):
        raise SignatureError("signature_malformed", f"signed.{name} must be base64 text")
    try:
        raw = base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        raise SignatureError("signature_malformed", f"signed.{name} is not base64") from None
    if len(raw) != size:
        raise SignatureError("signature_malformed",
                             f"signed.{name} must be {size} bytes, not {len(raw)}")
    return raw


def unpack(signed) -> tuple[bytes, bytes, bytes]:
    """``{"statement", "public_key", "signature"}`` → bytes, or SignatureError."""
    if not isinstance(signed, dict) or set(signed) != {"statement", "public_key", "signature"}:
        raise SignatureError("signature_malformed",
                             'signed must be {"statement", "public_key", "signature"}')
    st = signed["statement"]
    if not isinstance(st, str):
        raise SignatureError("signature_malformed", "signed.statement must be text")
    statement = st.encode("utf-8")
    if len(statement) > MAX_STATEMENT:
        raise SignatureError("signature_malformed",
                             f"statement longer than {MAX_STATEMENT} bytes")
    return statement, _b64(signed["public_key"], "public_key", PK_LEN), \
        _b64(signed["signature"], "signature", SIG_LEN)


def parse_statement(statement: bytes, kind: str) -> dict:
    """Strict: LF only, the kind's lines in order, each once, known values."""
    try:
        text = statement.decode("ascii")
    except UnicodeDecodeError:
        raise SignatureError("signature_malformed", "statement is not ASCII") from None
    if not text.endswith("\n") or "\r" in text or "\t" in text:
        raise SignatureError("signature_malformed", "statement lines must end with LF "
                             "(no CR, no tabs), the last one included")
    lines = text[:-1].split("\n")
    if lines[0] != FIRST_LINE:
        raise SignatureError("signature_malformed", f"first line must be {FIRST_LINE}")
    names = KINDS.get(kind)
    pairs = []
    for ln in lines[1:]:
        m = re.fullmatch(r"([a-z_]+): (\S(?:.*\S)?)", ln)
        if not m:
            raise SignatureError("signature_malformed", f"bad statement line: {ln[:60]!r}")
        pairs.append((m.group(1), m.group(2)))
    if pairs and pairs[0][0] == "kind" and pairs[0][1] != kind:
        raise SignatureError("signature_wrong_kind",
                             f"statement is for {pairs[0][1]!r}, not {kind!r}")
    fields = dict(pairs)
    if names is None or tuple(n for n, _ in pairs) != names:
        raise SignatureError("signature_malformed", "statement lines must be exactly: "
                             + ", ".join(names or ()))
    for k in ("not_before", "not_after"):
        if not _TIME.fullmatch(fields[k]):
            raise SignatureError("signature_malformed", f"{k} must be YYYY-MM-DDTHH:MM:SSZ")
    if not _NUM.fullmatch(fields["serial"]):
        raise SignatureError("signature_malformed", "serial must be a decimal number")
    if not _HASH.fullmatch(fields["payload"]):
        raise SignatureError("signature_malformed", "payload must be sha256:<64 hex>")
    if not FLEET.fullmatch(fields["fleet"]):
        raise SignatureError("signature_malformed", "fleet must be fr-<16 [a-z0-9]>")
    if fields["host"] != "*" and not HOST_ID.fullmatch(fields["host"]):
        raise SignatureError("signature_malformed", "host must be * or a 32-hex host id")
    fields["serial"] = int(fields["serial"])
    return fields


def parse_time(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def clock_synchronized() -> bool | None:
    """The kernel's view (adjtimex: TIME_ERROR while unsynchronized), read
    without running anything; None when it cannot be read."""
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(512)      # struct timex, modes = 0
        state = libc.adjtimex(buf)
    except Exception:  # noqa: BLE001
        return None
    if state < 0:
        return None
    return state != 5                                 # TIME_ERROR


def check_time(fields: dict, now: datetime, clock=clock_synchronized) -> None:
    nb, na = parse_time(fields["not_before"]), parse_time(fields["not_after"])
    if (nb - now).total_seconds() <= CLOCK_SKEW_S and now <= na:
        return
    reason = "signature_not_yet_valid" if now < na else "signature_expired"
    synced = clock()
    hint = ("this host's clock is not synchronized and is outside the statement's "
            "validity period; check the host's clock" if synced is False else
            "the statement's validity period does not include this host's time")
    raise SignatureError(reason, hint, host_time=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                         not_before=fields["not_before"], not_after=fields["not_after"],
                         clock_synchronized=synced, hint=hint)
