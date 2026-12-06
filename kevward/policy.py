# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Signed policy (#361): settings the console may change on every host with
one signature, never with the gate key alone.

- The trust anchor is placed once, on the admin path:
  ``kevward setup --trusted-signer sha256:… --fleet fr-…`` writes
  ``/etc/kevward/signing.toml``.
- ssh-gate ``policy.apply`` (operate) carries a signed statement
  (``kevward-signed/v1``, ctx ``kevward/v1/policy``) whose ``payload`` line is
  the SHA-256 of the exact JSON bytes ``{"set": {...}}``.
- An accepted policy replaces ``/etc/kevward/policy.toml``, which is laid over
  config.toml for the keys in ``KEYS`` only. serial / signer / applied_at are
  in ``/var/lib/kevward/policy-state.json``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import signing as sg

ETC = Path("/etc/kevward")
SIGNING_FILE = ETC / "signing.toml"
POLICY_FILE = ETC / "policy.toml"
STATE_FILE = Path("/var/lib/kevward/policy-state.json")
HOST_ID_FILE = Path("/var/lib/kevward/host-id")
CTX = b"kevward/v1/policy"
KIND = "policy"
MAX_PAYLOAD = 16 * 1024
_VERSION = re.compile(r"\d+\.\d+\.\d+")

# Policy key -> (config table, config key, rule). Nothing else may be set.
# Never here: the trust anchor, ssh_gate.enabled / known_sources /
# truthgate_path, audit and firewall allowances, pqc.path / targets / enabled.
KEYS: dict[str, tuple[str, str, str]] = {
    "reboot.allow": ("policy", "allow_reboot", "bool"),
    "self_update.enabled": ("ssh_gate", "self_update", "bool"),
    "self_update.min_version": ("ssh_gate", "min_version", "version_up"),
    "pqc.remote_install": ("pqc", "remote_install", "bool"),
    "pqc.min_version": ("pqc", "min_version", "version_up"),
    "pqc.keep_days": ("pqc", "keep_days", "keep_days"),
    "report.lang": ("report", "lang", "lang"),
    "pqc.auto_install": ("pqc", "auto_install", "auto_install"),
    "pqc.install_deps": ("pqc", "install_deps", "bool"),
}
BY_CONFIG = {(t, k): name for name, (t, k, _r) in KEYS.items()}


class PolicyError(Exception):
    def __init__(self, code: str, reason: str, message: str, **extra):
        super().__init__(message)
        self.code, self.reason, self.message, self.extra = code, reason, message, extra


# --- files -----------------------------------------------------------------------

def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    raise TypeError(type(v).__name__)


def _write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    tmp.replace(path)


def read_signing(path: Path = SIGNING_FILE) -> dict:
    """``{"fleet": str|None, "signers": [fingerprint, ...]}``; empty when absent."""
    from .config import tomllib
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"fleet": None, "signers": []}
    except (OSError, ValueError):
        return {"fleet": None, "signers": [], "error": f"{path} is unreadable or not TOML"}
    signers = [s for s in data.get("signers", []) if isinstance(s, str)
               and sg.FINGERPRINT.fullmatch(s)]
    fleet = data.get("fleet") if isinstance(data.get("fleet"), str) \
        and sg.FLEET.fullmatch(data["fleet"]) else None
    return {"fleet": fleet, "signers": signers}


def write_signing(fleet: str | None, signers: list[str], path: Path = SIGNING_FILE) -> None:
    lines = ["# Written by `kevward setup` (#361): who may sign kevward policies here.",
             "# Change it with kevward setup --trusted-signer / --no-trusted-signer / --fleet."]
    if fleet:
        lines.append(f"fleet = {_toml_value(fleet)}")
    lines.append(f"signers = {_toml_value(signers)}")
    _write(path, "\n".join(lines) + "\n")


def host_id(path: Path = HOST_ID_FILE, create: bool = False) -> str | None:
    """kevward's own host identifier: 16 random bytes, hex (like truthgate's;
    not /etc/machine-id, which clones share)."""
    try:
        v = path.read_text().strip()
        if sg.HOST_ID.fullmatch(v):
            return v
    except OSError:
        pass
    if not create:
        return None
    v = secrets.token_hex(16)
    _write(path, v + "\n")
    return v


def read_state(path: Path = STATE_FILE) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def read_policy(path: Path = POLICY_FILE) -> dict:
    """The settings in policy.toml as ``{(table, key): value}`` (only KEYS)."""
    from .config import tomllib
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out = {}
    for table, items in data.items():
        if isinstance(items, dict):
            for k, v in items.items():
                if (table, k) in BY_CONFIG:
                    out[(table, k)] = v
    return out


def policy_text(values: dict, serial: int, signer: str, applied_at: str) -> str:
    lines = [f"# Written by a signed kevward policy (#361): serial {serial}, "
             f"signer {signer}, {applied_at}.",
             "# Do not edit: the next policy replaces this file. These keys win over",
             "# config.toml; `kevward setup --clear-policy` removes the file.", ""]
    tables: dict[str, list[str]] = {}
    for name, v in values.items():
        t, k, _r = KEYS[name]
        tables.setdefault(t, []).append(f"{k} = {_toml_value(v)}")
    for t in sorted(tables):
        lines += [f"[{t}]", *tables[t], ""]
    return "\n".join(lines)


# --- checking a policy -----------------------------------------------------------

def _vt(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def check_value(name: str, value, current) -> str | None:
    """Why ``value`` is refused for ``name`` (None = accepted)."""
    rule = KEYS[name][2]
    if rule == "bool":
        return None if isinstance(value, bool) else "must be true or false"
    if rule == "keep_days":
        ok = isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 3650
        return None if ok else "must be a whole number of days, 1-3650"
    if rule == "lang":
        from .reporting.i18n import SUPPORTED
        return None if value in SUPPORTED else f"must be one of {', '.join(SUPPORTED)}"
    if rule == "auto_install":
        if value is None or value == "":
            return None
        if not isinstance(value, str) or not _VERSION.fullmatch(value):
            return 'must be a version like 0.6.0, or null (off)'
        return None
    if rule == "version_up":
        if not isinstance(value, str) or not _VERSION.fullmatch(value):
            return "must be a version like 0.30.0"
        if current and _VERSION.fullmatch(str(current)) and _vt(value) < _vt(str(current)):
            return f"may only be raised (now {current})"
        return None
    return "unknown rule"


def normalise(wanted: dict) -> dict:
    """``pqc.auto_install: null`` is stored as "" (TOML has no null)."""
    return {k: ("" if k == "pqc.auto_install" and v is None else v) for k, v in wanted.items()}


def evaluate(cfg, wanted: dict) -> list[dict]:
    """Per key: ``{key, current, new, accepted, reason, source}``. Keys the
    current policy sets but the new one does not go back to config.toml's
    value (shown as ``new: null, revert: true``)."""
    rows = []
    for name, value in wanted.items():
        if name not in KEYS:
            rows.append({"key": name, "current": None, "new": value, "accepted": False,
                         "reason": "not a key a policy may set"})
            continue
        t, k, _r = KEYS[name]
        cur = getattr(getattr(cfg, t), k)
        why = check_value(name, value, cur)
        if why is None and name == "pqc.auto_install" and value:
            floor = wanted.get("pqc.min_version") or cfg.pqc.min_version
            if isinstance(floor, str) and _VERSION.fullmatch(floor) \
                    and _vt(value) < _vt(floor):
                why = f"is below pqc.min_version {floor}"
        rows.append({"key": name, "current": cur, "new": value, "accepted": why is None,
                     "reason": why, "source": cfg.policy_source.get(f"{t}.{k}", "config")})
    for dotted, src in sorted(cfg.policy_source.items()):
        if src != "policy":
            continue
        t, k = dotted.split(".", 1)
        name = BY_CONFIG.get((t, k))
        if name and name not in wanted:
            rows.append({"key": name, "current": getattr(getattr(cfg, t), k), "new": None,
                         "revert": True, "accepted": True, "reason": None,
                         "source": "policy"})
    return rows


def _payload(args: dict) -> tuple[bytes, dict]:
    p = args.get("payload")
    if not isinstance(p, str):
        raise PolicyError("bad_request", "payload_malformed",
                          'args.payload must be the base64 of the policy JSON {"set": {...}}')
    try:
        raw = base64.b64decode(p, validate=True)
    except (binascii.Error, ValueError):
        raise PolicyError("bad_request", "payload_malformed", "args.payload is not base64") \
            from None
    if len(raw) > MAX_PAYLOAD:
        raise PolicyError("bad_request", "payload_malformed",
                          f"payload larger than {MAX_PAYLOAD} bytes")
    return raw, None   # parsed after the hash is checked


def _parse_payload(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PolicyError("bad_request", "payload_malformed", "payload is not JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"set"} or not isinstance(doc["set"], dict):
        raise PolicyError("bad_request", "payload_malformed", 'payload must be {"set": {...}}')
    return doc["set"]


def verify_request(req_signed, raw_payload: bytes, *, trust: dict, host: str | None,
                   state: dict, now: datetime, clock=None, supported=None) -> dict:
    """Every check before anything is read from the payload; the statement's
    fields, or PolicyError(forbidden, signature_*)."""
    if not (supported or sg.supported)():
        raise PolicyError("precondition_failed", "signature_unsupported",
                          "this kevward cannot verify signatures: install "
                          "`kevward[policy]` (cryptography>=48)")
    try:
        statement, pk, sig = sg.unpack(req_signed)
        fp = sg.fingerprint(pk)
        if not trust["signers"]:
            raise sg.SignatureError("signature_key_not_trusted",
                                    "no trusted signer on this host: "
                                    "kevward setup --trusted-signer sha256:…")
        if fp not in trust["signers"]:
            raise sg.SignatureError("signature_key_not_trusted",
                                    f"{fp} is not a trusted signer here")
        if not sg.verify(statement, pk, sig, CTX):
            raise sg.SignatureError("signature_invalid", "the signature does not verify")
        f = sg.parse_statement(statement, KIND)
        if not trust["fleet"] or f["fleet"] != trust["fleet"]:
            raise sg.SignatureError("signature_wrong_fleet",
                                    f"statement is for fleet {f['fleet']}, this host is in "
                                    f"{trust['fleet'] or 'no fleet'}")
        if f["host"] != "*" and f["host"] != host:
            raise sg.SignatureError("signature_wrong_host",
                                    "statement is for another host")
        sg.check_time(f, now, **({"clock": clock} if clock else {}))
        last = int((state.get(KIND) or {}).get("serial") or 0)
        if f["serial"] <= last:
            raise sg.SignatureError("signature_replayed",
                                    f"serial {f['serial']} is not above {last}", last_serial=last)
        if f["payload"] != "sha256:" + hashlib.sha256(raw_payload).hexdigest():
            raise sg.SignatureError("signature_payload_mismatch",
                                    "payload does not match the statement")
    except sg.SignatureError as e:
        raise PolicyError("forbidden", e.reason, e.message, **e.extra) from None
    f["signer"] = fp
    return f


# --- the op ----------------------------------------------------------------------

def op_apply(cfg, args: dict, req_signed, *, now: datetime, changes_file: Path, client: str,
             signing_file: Path = SIGNING_FILE, policy_file: Path = POLICY_FILE,
             state_file: Path = STATE_FILE, host_id_file: Path = HOST_ID_FILE,
             clock=None, supported=None, record=None, ensure_starter=None) -> dict:
    dry = args.get("dry_run", False)
    if not isinstance(dry, bool):
        raise PolicyError("bad_request", "bad_request", "dry_run must be true or false")
    unknown = set(args) - {"payload", "dry_run"}
    if unknown:
        raise PolicyError("bad_request", "bad_request",
                          f"unknown args: {', '.join(sorted(unknown))}")
    raw, _ = _payload(args)
    trust = read_signing(signing_file)
    state = read_state(state_file)
    f = verify_request(req_signed, raw, trust=trust, host=host_id(host_id_file),
                       state=state, now=now, clock=clock, supported=supported)
    wanted = normalise(_parse_payload(raw))
    rows = evaluate(cfg, wanted)
    accepted = all(r["accepted"] for r in rows)
    base = {"dry_run": dry, "serial": f["serial"], "signer": f["signer"],
            "fleet": f["fleet"], "keys": rows, "accepted": accepted}
    if dry:
        return base
    if not accepted:
        bad = [r["key"] for r in rows if not r["accepted"]]
        raise PolicyError("bad_request", "policy_rejected_keys",
                          "the policy sets keys this host refuses: " + ", ".join(bad),
                          keys=rows)
    applied_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    text = policy_text(wanted, f["serial"], f["signer"], applied_at)
    _validate(cfg, wanted)
    _write(policy_file, text)
    state[KIND] = {"serial": f["serial"], "signer": f["signer"], "applied_at": applied_at,
                   "payload": f["payload"], "not_after": f["not_after"]}
    _write(state_file, json.dumps(state, ensure_ascii=False) + "\n")
    changed = [{"key": r["key"], "old": r["current"], "new": r["new"]}
               for r in rows if r.get("revert") or r["current"] != r["new"]]
    (record or _record)(changes_file, {"time": now.isoformat(timespec="seconds"),
                                       "client": client, "kind": "policy.apply",
                                       "signed": True, "signer": f["signer"],
                                       "serial": f["serial"], "changes": changed})
    out = {**base, "applied": True, "applied_at": applied_at, "changes": changed,
           "policy_file": str(policy_file)}
    if wanted.get("pqc.auto_install"):
        # bring this host to the wanted state now, not only tomorrow (#363)
        try:
            out["pqc_ensure"] = (ensure_starter or _start_ensure)(policy_file.parent)
        except Exception as e:  # noqa: BLE001 - the policy is applied either way
            out["pqc_ensure"] = {"started": False, "error": str(e)[:200]}
    return out


def _start_ensure(etc: Path) -> dict:
    from .gate_pqc import start_ensure

    return start_ensure(config_path=etc / "config.toml")


def _validate(cfg, wanted: dict) -> None:
    """The settings must load: same dataclass checks as config.toml."""
    from .config import Config

    data: dict = {}
    for name, v in wanted.items():
        t, k, _r = KEYS[name]
        data.setdefault(t, {})[k] = v
    try:
        Config.from_dict(data)
    except (TypeError, ValueError) as e:
        raise PolicyError("bad_request", "policy_rejected_keys", f"invalid value: {e}") \
            from None


def _record(changes_file: Path, rec: dict) -> None:
    from .gate_ops import _record as rec_

    rec_(changes_file, rec)
    try:
        import syslog

        syslog.openlog("kevward-policy", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE, f"signed policy serial {rec['serial']} by "
                      f"{rec['signer']}: " + ", ".join(
                          f"{c['key']}={c['new']}" for c in rec["changes"]) or "no change")
    except Exception:  # noqa: BLE001
        pass


def capability(cfg, *, signing_file: Path = SIGNING_FILE, state_file: Path = STATE_FILE,
               host_id_file: Path = HOST_ID_FILE, supported=None, clock=None) -> dict:
    """``gate.capabilities`` → ``policy``. Cheap; never raises."""
    trust = read_signing(signing_file)
    st = (read_state(state_file).get(KIND) or {})
    keys = {}
    for name, (t, k, _r) in KEYS.items():
        keys[name] = {"value": getattr(getattr(cfg, t), k),
                      "source": cfg.policy_source.get(f"{t}.{k}", "config")}
    return {"serial": st.get("serial"), "signer": st.get("signer"),
            "applied_at": st.get("applied_at"), "fleet": trust["fleet"],
            "host_id": host_id(host_id_file), "trusted_signers": trust["signers"],
            "accepting": bool(trust["signers"]) and bool(trust["fleet"]),
            "signing_supported": (supported or sg.supported)(),
            "clock_synchronized": (clock or sg.clock_synchronized)(),
            "policy_error": cfg.policy_error, "keys": keys}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
