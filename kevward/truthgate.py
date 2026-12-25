# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Relay of ``truthgate.*`` ssh-gate ops, and ``gate.capabilities`` (#219).

FR Security Centre manages truthgate through kevward's ssh-gate: same keys,
same envelope. kevward does not parse truthgate's requests. It passes the
exact request bytes to ``<truthgate_path> ssh-gate --role <role>`` and returns
its one-line response. truthgate's own gate decides what each role may do.

Before running the binary (as root for the operate role), the file and every
parent directory must be root-owned and not group/world-writable. The child
gets a clean environment with who-is-calling variables, its own process
group, and SIGTERM then SIGKILL on timeout. stderr is discarded.
"""

from __future__ import annotations

import json
import os
import pwd
import stat
from pathlib import Path

from .ssh_gate import GateError

PREFIX = "truthgate."
MAX_RESPONSE = 4 * 1024 * 1024
KILL_GRACE_S = 5.0
_PATH_ENV = "/usr/sbin:/usr/bin:/sbin:/bin"


class RawResponse(dict):
    """truthgate's response, kept byte for byte for the wire."""

    def __init__(self, data: dict, line: bytes):
        super().__init__(data)
        self.line = line


def _safe(st: os.stat_result, what: str, owner: int, product: str = "truthgate") -> None:
    if st.st_uid != owner:
        raise GateError("forbidden", f"{product}: {what} is not owned by root")
    if st.st_mode & 0o022:
        raise GateError("forbidden", f"{product}: {what} is group/world-writable")


def checked_path(path: str, owner: int = 0, product: str = "truthgate") -> str:
    """The real path of a trustworthy binary (truthgate's, or another
    product's such as pqc-compass, #356), or GateError: ``not_installed`` when
    nothing is there, ``forbidden`` when it is not safe to run as root. Checks
    the configured path's directories and, after resolving symlinks, the
    target and its directories."""
    p = Path(path)
    if not p.is_absolute():
        raise GateError("forbidden", f"{product}: the path must be absolute")
    if not os.path.lexists(p):
        raise GateError("not_installed", f"{product} is not installed on this host")
    real = Path(os.path.realpath(p))
    try:
        st = os.stat(real)
    except OSError:
        raise GateError("not_installed", f"{product} is not installed on this host") from None
    if not stat.S_ISREG(st.st_mode):
        raise GateError("forbidden", f"{product}: not a regular file")
    _safe(st, str(real), owner, product)
    seen = set()
    for d in [*p.parents, *real.parents]:
        if d in seen:
            continue
        seen.add(d)
        _safe(os.stat(d), f"directory {d}", owner, product)
    return str(real)


def gate_user() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def relay(raw: bytes, role: str, cfg, *, client: str, key: str | None,
          timeout: float | None = None, runner=None, check=None) -> RawResponse:
    """Run truthgate's gate with ``raw`` on stdin; its response, checked."""
    from .util import run_bytes

    exe = (check or checked_path)(cfg.ssh_gate.truthgate_path)
    env = {"PATH": _PATH_ENV, "LANG": "C.UTF-8",
           "TRUTHGATE_GATE_CLIENT": client or "", "TRUTHGATE_GATE_ROLE": role}
    if key:
        env["TRUTHGATE_GATE_KEY_ID"] = key
    limit = timeout if timeout is not None else cfg.ssh_gate.truthgate_timeout_s
    r = (runner or run_bytes)([exe, "ssh-gate", "--role", role], raw, limit, env,
                              kill_grace=KILL_GRACE_S)
    if r.timed_out:
        raise GateError("timeout", f"truthgate did not answer within {limit:g}s")
    out = r.out
    if len(out) > MAX_RESPONSE:
        raise GateError("internal", "bad response from truthgate (too large)")
    line = out[:-1] if out.endswith(b"\n") else out
    if not line or b"\n" in line:
        raise GateError("internal", "bad response from truthgate")
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise GateError("internal", "bad response from truthgate") from None
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        raise GateError("internal", "bad response from truthgate")
    return RawResponse(data, line + b"\n")


def truthgate_access(getgrnam=None, uid=None, groups=None) -> dict | None:
    """Can this (non-root) gate process open truthgate's agent socket?
    None when there is no truthgate group or when running as root (#401)."""
    import grp

    from .setup import TRUTHGATE_GROUP

    try:
        gid = (getgrnam or grp.getgrnam)(TRUTHGATE_GROUP).gr_gid
    except KeyError:
        return None
    if (os.getuid() if uid is None else uid) == 0:
        return None
    member = gid in (os.getgroups() if groups is None else groups) \
        or (groups is None and os.getgid() == gid)
    out = {"group": TRUTHGATE_GROUP, "member": member}
    if not member:
        out["hint"] = ("this console user is not in the truthgate group, so truthgate "
                       "reads answer agent_error no_access; run kevward setup again "
                       "with --console-user (as root), then reconnect")
    return out


def capabilities(role: str, cfg, ops: list[str], *, client: str, key: str | None,
                 runner=None, check=None, changes_file=None, client_status=None,
                 pqc_opts=None, pqc_status_opts=None, policy_opts=None) -> dict:
    """``gate.capabilities``: kevward's ops for this role, and truthgate's
    capabilities when it is installed and answers in time (else omitted)."""
    from . import __version__
    from .reporting.i18n import SUPPORTED
    from .ssh_gate import PROTOCOL

    products: dict = {"kevward": {"version": __version__, "ops": ops,
                                  # report.get {"format":"html","lang":...}
                                  "report_langs": list(SUPPORTED),
                                  # config.schema {"lang":...} (#436)
                                  "schema_langs": list(SUPPORTED)}}
    try:
        r = relay(b'{"op":"truthgate.capabilities"}', role, cfg, client=client, key=key,
                  timeout=cfg.ssh_gate.truthgate_capabilities_timeout_s,
                  runner=runner, check=check)
        if r.get("ok") and isinstance(r.get("data"), dict):
            products["truthgate"] = r["data"]
    except GateError:
        pass
    try:   # #455: Unheard Bell, only when installed at a safe path and answering
        from .integrations.unheardbell import capability as ub_cap

        ub = ub_cap(role, cfg, client=client, key=key)
        if ub is not None:
            products["unheardbell"] = ub
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        pass
    try:   # #356: PQC Compass, only when installed at a safe path
        from .integrations.pqc import capability

        pq = capability(cfg, role, **(pqc_opts or {}))
        if pq is not None:
            products["pqc_compass"] = pq
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        pass
    out = {"protocol": PROTOCOL, "role": role, "gate_user": gate_user(),
           "products": products}
    try:   # #401: the read role reaches truthgate's agent only in its group
        acc = truthgate_access()
        if acc is not None:
            out["truthgate_access"] = acc
    except Exception:  # noqa: BLE001
        pass
    try:   # #361: signed policy: trust anchor, last serial, where each key comes from
        from .policy import capability as policy_cap

        out["policy"] = policy_cap(cfg, **(policy_opts or {}))
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        pass
    try:   # #359: may the console install PQC Compass here (even before it is)?
        from .gate_pqc import install_status

        out["pqc"] = install_status(cfg, truthgate_caps=products.get("truthgate"),
                                    **(pqc_status_opts or {}))
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        pass
    try:   # #285: is the console's current address exempt here?
        from . import gate_sources as gs

        if client_status is not None:
            out["client"] = client_status(client)
        else:
            seen = gs.seen_sources(gs.all_changes(changes_file)) if changes_file else set()
            out["client"] = gs.address_status(client, cfg, seen=seen)
        from .exempt import slot_of
        from .ssh_gate import _KEY
        out["client"]["exempt_slot"] = slot_of(_KEY)   # #291
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        out["client"] = {"address": client or None}
    return out
