# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""`kevward ssh-gate`: the forced command for console / collection keys (#185).

Used as the ``command="..."`` of an authorized_keys line, it replaces the
shell for that key. One connection carries one JSON request on stdin; one
line of JSON comes back on stdout, in the same envelope as stille-pro
``dispatch``::

    {"ok": true, "data": {...}}
    {"ok": false, "error": "<message>", "code": "<code>"}

It restricts what comes *in*; it never connects anywhere. Off unless the
host's own config has ``[ssh_gate] enabled = true`` (not writable through the
gate). Roles come only from the forced command line:

- ``read``    (no sudo): version, report.get, config.get, config.schema
- ``operate`` (``sudo -n`` with an exact-match sudoers line): + config.set

``config.set`` only touches keys on an allowlist that cannot weaken detection
or protection and are not paths; it checks the caller's view of the file
(sha256), validates the candidate with kevward's own loader, keeps a backup,
replaces the file atomically, logs to syslog and to a change log that the
report shows for 7 days.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import json
import math
import os
import platform
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import DEFAULT_PATHS, TOP_LEVEL_KEYS, Config, _fields, _tables, tomllib

PROTOCOL = 1
MAX_REQUEST = 256 * 1024
READ_TIMEOUT_S = 10
KEEP_BACKUPS = 10
CHANGES_FILE = Path("/var/lib/kevward/ssh-gate-changes.jsonl")
CHANGE_NOTICE_DAYS = 7

ROLES = ("read", "operate")
READ_OPS = ("version", "report.get", "config.get", "config.schema",
            "reboot.status", "schedule.status", "plan", "job.get", "gate.capabilities",
            "gate.selfpaths", "defense.status", "pqc.report", "cve.check", "remediate.list",
            "upgrade.check", "jails.plan")
OPERATE_OPS = READ_OPS + ("config.set", "self.update", "reboot.schedule", "reboot.cancel",
                          "remediate.apply",
                          "schedule.install", "apply.start", "report.refresh",
                          "client.exempt", "client.exempt_clear",
                          "pqc.install", "pqc.uninstall", "pqc.refresh",
                          "upgrade.check.refresh", "jails.apply", "jails.enable",
                          "policy.apply")

# self.update (#190)
SELF_UPDATE_SINCE = "0.17.0"     # default rollback floor: first release with the op
VENV_PREFIX = Path("/opt/kevward")
UPDATE_TIMEOUT_S = 300
UPDATE_LOCK = Path("/var/lib/kevward/self-update.lock")
INDEX_URL = "https://pypi.org/simple"
_VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")

# Keys ssh-gate may write (phase 1): none of them can weaken detection or
# protection, and none is a path.
WRITABLE = {
    "report.lang",
    "trends.version_budget_s",
    "trends.max_version_checks",
    "trends.fetch_workers",
    "apt.install_timeout_s",
    "pqc.keep_days",
}

# Why the rest is read-only, for config.schema (and the console's form).
_WEAKENING = {
    "audit.allowed_outbound", "audit.allowed_forced_commands", "firewall.allow",
    "firewall.block", "firewall.persist", "update.check", "apt.php_release_check",
    "apt.security_origins", "policy.apply_security", "policy.apply_minor",
    "policy.allow_reboot", "policy.reboot_window_start", "policy.services",
    "policy.overrides",
}
_PATHS = {"report_dir", "ssh_gate.truthgate_path", "pqc.path", "backup.path"}


class GateError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def ok(data: dict) -> dict:
    return {"ok": True, "data": data}


def fail(code: str, message: str) -> dict:
    return {"ok": False, "error": message, "code": code}


def dumps(resp: dict) -> str:
    """One line of JSON, UTF-8 not escaped (the stille-pro envelope). A
    relayed truthgate response goes out byte for byte (#219)."""
    line = getattr(resp, "line", None)
    if isinstance(line, bytes):
        return line.decode("utf-8")
    return json.dumps(resp, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"


# --- config.schema ------------------------------------------------------------

def _readonly_reason(key: str) -> str:
    if key in WRITABLE:
        return ""
    if key in _PATHS:
        return "path: never writable through ssh-gate"
    if key.startswith("ssh_gate."):
        return "ssh-gate's own settings: change them on the host"
    if key in _WEAKENING:
        return "can weaken detection or protection: change it on the host"
    if key.startswith("pqc."):
        return "what PQC Compass scans or what runs as root: change it on the host"
    if key.startswith("backup."):
        return "what runs as root or when backups count as stale: change it on the host"
    return "not writable through ssh-gate (phase 1)"


def _field_help(cls: type) -> dict[str, str]:
    """Comment lines directly above each dataclass field. Best effort."""
    try:
        src = inspect.getsource(cls)
    except (OSError, TypeError):
        return {}
    out: dict[str, str] = {}
    comment: list[str] = []
    for line in src.splitlines():
        s = line.strip()
        if s.startswith("#"):
            comment.append(s.lstrip("#").strip())
            continue
        m = re.match(r"(\w+)\s*:", s)
        if m and comment:
            out[m.group(1)] = " ".join(comment)
        comment = []
    return out


def _type_name(value) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list[str]"
    if isinstance(value, dict):
        return "table"
    if isinstance(value, Path):
        return "path"
    return "str" if value is None else type(value).__name__


def schema(lang: str | None = None) -> dict:
    """``config.schema``; ``lang`` translates ``help`` only (#436)."""
    from .config_help_i18n import translate

    keys = []
    for tname, cls in _tables().items():
        inst = cls()
        helps = _field_help(cls)
        for f in _fields(cls):
            default = getattr(inst, f)
            key = f"{tname}.{f}"
            keys.append({
                "key": key, "table": tname, "name": f, "type": _type_name(default),
                "default": default, "help": translate(helps.get(f, ""), lang),
                "writable": key in WRITABLE, "readonly_reason": _readonly_reason(key),
            })
    for k in TOP_LEVEL_KEYS:
        default = getattr(Config(), k)
        keys.append({"key": k, "table": "", "name": k, "type": _type_name(default),
                     "default": str(default), "help": "", "writable": False,
                     "readonly_reason": _readonly_reason(k)})
    return {"protocol": PROTOCOL, "keys": keys}


# --- TOML writer (the stdlib has none; kevward takes no dependency) -----------

_BARE = re.compile(r"^[A-Za-z0-9_-]+$")


def _key(k: str) -> str:
    return k if _BARE.match(k) else json.dumps(k, ensure_ascii=False)


def _value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isnan(v) or math.isinf(v):
            raise GateError("bad_request", "nan/inf is not allowed")
        return repr(v)
    if isinstance(v, str):
        # JSON string escapes are valid TOML basic-string escapes.
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_value(x) for x in v) + "]"
    raise GateError("bad_request", f"unsupported value type: {type(v).__name__}")


def to_toml(data: dict) -> str:
    """Serialize the subset of TOML kevward's config uses. Pure."""
    lines: list[str] = ["# Written by `kevward ssh-gate` (#185); comments are not kept,",
                        "# the previous file is in config.toml.bak-<time>.", ""]
    tables: list[tuple[str, dict]] = []
    for k, v in data.items():
        if isinstance(v, dict):
            tables.append((_key(k), v))
        else:
            lines.append(f"{_key(k)} = {_value(v)}")

    def emit(name: str, tbl: dict) -> None:
        sub: list[tuple[str, dict]] = []
        lines.append(f"\n[{name}]")
        for k, v in tbl.items():
            if isinstance(v, dict):
                sub.append((f"{name}.{_key(k)}", v))
            else:
                lines.append(f"{_key(k)} = {_value(v)}")
        for n, t in sub:
            emit(n, t)

    for name, tbl in tables:
        emit(name, tbl)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


# --- ops -----------------------------------------------------------------------

def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def config_path(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit)
    for p in DEFAULT_PATHS:
        if p.is_file():
            return p
    return DEFAULT_PATHS[0]


def _effective(cfg: Config) -> dict:
    out = {}
    for tname in _tables():
        out[tname] = dataclasses.asdict(getattr(cfg, tname))
    out["report_dir"] = str(cfg.report_dir)
    return out


def install_info(prefix: Path | None = None) -> dict:
    """How this kevward is installed: the /opt/kevward venv or something else."""
    prefix = prefix or VENV_PREFIX
    here = Path(sys.prefix).resolve()
    is_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if is_venv and here == prefix.resolve() and (prefix / "bin" / "python").exists():
        return {"method": "venv", "prefix": str(prefix)}
    return {"method": "other", "prefix": str(here)}


def op_version(role: str, cfg: Config | None = None) -> dict:
    gate = cfg.ssh_gate if cfg else None
    return {"kevward": __version__, "python": platform.python_version(),
            "protocol": PROTOCOL, "role": role,
            "ops": list(OPERATE_OPS if role == "operate" else READ_OPS),
            "install": install_info(),
            "self_update": bool(gate and gate.self_update),
            "min_version": (gate.min_version if gate and gate.min_version
                            else SELF_UPDATE_SINCE)}


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _pip_tail(text: str, n: int = 40) -> str:
    return "\n".join((text or "").strip().splitlines()[-n:])


def op_self_update(cfg: Config, args: dict, *, changes_file: Path, client: str,
                   now: datetime, runner=None, prefix: Path | None = None,
                   lock_path: Path | None = None, config_path: Path | None = None,
                   in_unit: bool | None = None) -> dict:
    """pip install kevward==<version> into the /opt/kevward venv (#190)."""
    from .util import run as _run

    runner = runner or _run
    prefix = prefix or VENV_PREFIX
    want = args.get("version")
    if not isinstance(want, str) or not _VERSION.fullmatch(want):
        raise GateError("bad_request", "args.version must be a release version like 0.17.0")
    if not cfg.ssh_gate.self_update:
        raise GateError("forbidden", "self.update is not enabled on this host "
                        "([ssh_gate] self_update = true in the host's config)")
    floor = cfg.ssh_gate.min_version or SELF_UPDATE_SINCE
    if _vtuple(want) < _vtuple(floor):
        raise GateError("forbidden", f"{want} is below this host's minimum {floor} "
                        "([ssh_gate] min_version)")
    inst = install_info(prefix)
    if inst["method"] != "venv":
        raise GateError("forbidden", f"not a venv install in {prefix} "
                        f"(running from {inst['prefix']}); update it by hand")
    old = __version__
    if want == old:
        # Nothing to install, but still bring the host in line with this
        # version (#235): "update to the version you have" is the safe way to
        # re-apply its post-update steps.
        post = _post_update(runner, prefix, {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                             "LANG": "C.UTF-8", "HOME": "/root"})
        return {"old": old, "new": old, "downgrade": False, "unchanged": True,
                "duration_s": 0.0, "pip_tail": "", "post": post}
    if in_unit is None:
        in_unit = _truthgate_present(cfg)
    if in_unit:
        # truthgate protects /opt/kevward (12/5): only a unit bound to a
        # self_update window may write it, so the update runs in its own unit,
        # which opens that window itself (tgwindow.SelfUpdateWindow).
        res = _install_in_unit(want, config_path=config_path, runner=runner)
    else:
        res = install_release(want, runner=runner, prefix=prefix, lock_path=lock_path)
    out, duration, post = res.pop("_out", ""), res["duration_s"], res["post"]
    downgrade = _vtuple(want) < _vtuple(old)
    record = {"time": now.isoformat(timespec="seconds"), "client": client,
              "kind": "self.update", "old": old, "new": want, "downgrade": downgrade}
    try:
        changes_file.parent.mkdir(parents=True, exist_ok=True)
        with open(changes_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(stamp(record), ensure_ascii=False) + "\n")
    except OSError:
        pass  # syslog still has it
    result = {"old": old, "new": want, "downgrade": downgrade, "duration_s": duration,
              "pip_tail": res.get("pip_tail") or _pip_tail(out), "post": post}
    for k in ("window", "unit"):              # the self.update unit and its window
        if k in res:
            result[k] = res[k]
    return result


def _truthgate_present(cfg: Config) -> bool:
    try:
        from .updaters import truthgate_status

        return bool(truthgate_status(cfg).get("installed"))
    except Exception:  # noqa: BLE001
        return False


def install_release(want: str, *, runner=None, prefix: Path | None = None,
                    lock_path: Path | None = None) -> dict:
    """pip install kevward==want into the venv, check it, byte-compile, run
    its ``setup --refresh``. Raises GateError. Used in-process, or inside the
    self.update unit (``kevward self-update-run``)."""
    from .util import run as _run

    runner = runner or _run
    prefix = prefix or VENV_PREFIX
    import fcntl

    lock_path = lock_path or UPDATE_LOCK
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise GateError("conflict", "another self.update is running") from None
        t0 = time.monotonic()
        py = str(prefix / "bin" / "python")
        # --isolated: ignore PIP_* variables and user/site pip config; the
        # environment is also replaced. Only the validated version is used.
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "HOME": "/root", "PIP_CONFIG_FILE": "/dev/null"}
        r = runner([py, "-I", "-m", "pip", "install", "--isolated", "--no-input",
                    "--disable-pip-version-check", "--index-url", INDEX_URL,
                    f"kevward=={want}"], timeout=UPDATE_TIMEOUT_S, env=env,
                   clean_env=True)
        out = (r.out or "") + ("\n" + r.err if r.err else "")
        if r.rc == 124:
            raise GateError("internal", f"pip timed out after {UPDATE_TIMEOUT_S}s")
        if r.rc != 0:
            if ("No matching distribution found" in out
                    or "Could not find a version that satisfies" in out):
                raise GateError("not_found", f"kevward {want} is not on PyPI")
            raise GateError("internal", "pip failed: " + _pip_tail(out, 15))
        # The new code runs through the venv's python, never the bin/kevward pip
        # has just written: truthgate's self_update window lets this unit write
        # /opt/kevward but not run what it wrote until the window closes (12/6).
        # -I: no PYTHON* variables, no cwd / script dir on sys.path.
        chk = runner(kevward_cmd(prefix, "--version"), timeout=30, env=env, clean_env=True)
        got = (chk.out or "").strip().split()[-1:] or [""]
        if chk.rc != 0 or got[0] != want:
            raise GateError("internal", f"installed, but `kevward --version` says "
                            f"{(chk.out or chk.err).strip()[:80]!r}, not {want}")
        # Byte-compile now, inside the update (and truthgate's window), so
        # runs never need to write .pyc into the package (#228).
        runner([py, "-I", "-m", "compileall", "-q", "-x", r"/tests?/",
                *[str(p) for p in sorted(prefix.glob("lib/python3*/site-packages/kevward"))]],
               timeout=120, env=env, clean_env=True)
        duration = round(time.monotonic() - t0, 1)
        post = _post_update(runner, prefix, env)
    return {"duration_s": duration, "pip_tail": _pip_tail(out), "post": post, "_out": out}


SELF_UPDATE_WAIT_S = UPDATE_TIMEOUT_S + 120 + 60    # pip + compileall/refresh + window


def _install_in_unit(want: str, *, config_path: Path | None, runner=None) -> dict:
    """Run ``kevward self-update-run`` in a transient unit and wait for it."""
    import secrets

    from .gate_apply import _launcher_exe
    from .util import run as _run

    runner = runner or _run
    unit = (f"kevward-self-update-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            f"-{secrets.token_hex(3)}.service")
    argv = ["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--wait", "--pipe",
            "--description=kevward self.update (ssh-gate)", _launcher_exe(),
            "self-update-run", "--version", want]
    if config_path:
        argv += ["-c", str(config_path)]
    r = runner(argv, timeout=SELF_UPDATE_WAIT_S + 30)
    line = next((ln for ln in reversed((r.out or "").splitlines())
                 if ln.strip().startswith("{")), "")
    try:
        doc = json.loads(line)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        raise GateError("internal", f"self.update unit {unit} failed (rc {r.rc}): "
                        + ((r.err or r.out or "").strip()[-200:] or "no output"))
    if not doc.get("ok"):
        raise GateError(doc.get("code") or "internal", str(doc.get("error") or "failed"))
    data = dict(doc.get("data") or {})
    data.setdefault("window", None)
    data["unit"] = unit
    return data



def kevward_cmd(prefix: Path, *args: str) -> list[str]:
    """Run the venv's kevward without executing ``bin/kevward``:
    ``<prefix>/bin/python -I -m kevward.cli ...``. Every release that can be a
    self.update target (>= 0.17.0) has ``if __name__ == "__main__"`` in cli.py;
    there is no ``kevward/__main__.py`` in them, so not ``-m kevward``."""
    return [str(prefix / "bin" / "python"), "-I", "-m", "kevward.cli", *args]


def _post_update(runner, prefix: Path, env: dict) -> dict:
    """Run the *new* version's ``setup --refresh`` (#235), so fixes to
    kevward's managed unit drop-ins reach the host with the update itself.
    Its failure is reported, never fatal: the update already succeeded."""
    r = runner(kevward_cmd(prefix, "setup", "--refresh", "--json"),
               timeout=60, env=env, clean_env=True)
    try:
        resp = json.loads((r.out or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        resp = None
    if isinstance(resp, dict) and resp.get("ok"):
        acts = (resp.get("data") or {}).get("actions") or []
        return {"refresh": "ok", "messages": [m for a in acts for m in a.get("messages", [])]}
    err = (resp or {}).get("error") if isinstance(resp, dict) else None
    return {"refresh": "failed",
            "error": (err or (r.err or r.out or f"exit {r.rc}").strip())[:300]}


def defense_view(att: dict) -> dict:
    """The firewall / fail2ban part of a report's ``attackers`` (#353). Pure."""
    att = att or {}
    f2b = att.get("fail2ban") or {}
    return {
        "firewall": {
            "state": att.get("firewall_state"),
            "sizes": att.get("firewall_sizes"),
            "expiry": att.get("firewall_expiry"),
            "drops": att.get("firewall"),
            "drops_since": att.get("firewall_since"),
            "saved_at": att.get("firewall_saved_at"),
            "refresh": att.get("firewall_refresh"),
        },
        "fail2ban": {
            "available": f2b.get("available"),
            "banned_now": f2b.get("live_total"),
            "banned_by_jail": {j: len(v) for j, v in (f2b.get("live_by_jail") or {}).items()},
            "sshd": f2b.get("sshd"),
        },
    }


def op_defense_status(cfg: Config, args: dict, role: str, *, live=None) -> dict:
    """``defense.status`` (#353): kevward's blocklist and fail2ban at a glance.
    read: from the last report (written by root each morning / report.refresh).
    operate with ``{"live": true}``: read now (root)."""
    want_live = bool(args.get("live"))
    if want_live and role != "operate":
        raise GateError("forbidden", "live defense.status needs the operate role")
    if want_live:
        from . import firewall as fw
        from .integrations import fail2ban

        att = (live or (lambda: {
            "firewall_state": fw.table_state(),
            "firewall_sizes": fw.set_sizes(),
            "firewall_expiry": fw.evidence_expiry(cfg.firewall.ttl_days),
            "firewall": {k: list(v) for k, v in fw.drop_counters().items()},
            "firewall_since": fw.counters_since(),
            "firewall_saved_at": fw.saved_at(),
            "fail2ban": fail2ban.collect(),
        }))()
        view = defense_view(att)
        view["source"] = "live"
        view["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return view
    p = cfg.report_dir / "report.json"
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise GateError("not_found", f"no report yet ({p})") from None
    except (OSError, ValueError) as e:
        raise GateError("internal", f"cannot read {p}: {e}") from None
    view = defense_view(doc.get("attackers") or {})
    view["source"] = "report"
    view["generated_at"] = doc.get("generated_at")
    return view


def op_report_get(cfg: Config, args: dict) -> dict:
    from .reporting.i18n import SUPPORTED

    fmt = args.get("format", "html")
    files = {"html": "report.html", "json": "last-run.json", "data": "report.json"}
    if fmt not in files:
        raise GateError("bad_request", "format must be 'html', 'json' (last run) or "
                        "'data' (the report's content, report.json)")
    lang = args.get("lang")
    if lang is not None:
        # The HTML in another language (report.<lang>.html, written with every
        # report since 0.27.0). JSON is language-neutral, so lang is HTML-only.
        if fmt != "html":
            raise GateError("bad_request", "lang applies to format 'html' only")
        if not isinstance(lang, str) or lang not in SUPPORTED:
            raise GateError("bad_request", "lang must be one of: " + ", ".join(SUPPORTED))
    name = files[fmt] if lang is None else f"report.{lang}.html"
    p = cfg.report_dir / name
    if lang is not None and not p.exists() and lang == cfg.report.lang:
        p = cfg.report_dir / files[fmt]    # written before 0.27.0: the main one is it
    try:
        raw = p.read_bytes()
        mtime = p.stat().st_mtime
    except FileNotFoundError:
        raise GateError("not_found", f"no report yet: {p}") from None
    except OSError as e:
        raise GateError("internal", f"cannot read {p}: {e.strerror}") from None
    text = raw.decode("utf-8", errors="replace")
    content: object = text
    if fmt in ("json", "data"):
        try:
            content = json.loads(text)
        except ValueError:
            raise GateError("internal", f"{p} is not valid JSON") from None
    out_lang = (lang or cfg.report.lang) if fmt == "html" else None
    return {"format": fmt, "lang": out_lang, "path": str(p), "sha256": _sha(raw),
            "mtime": datetime.fromtimestamp(mtime, timezone.utc).isoformat(timespec="seconds"),
            "content": content}


def op_config_get(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raw = b""
    except OSError as e:
        raise GateError("internal", f"cannot read {path}: {e.strerror}") from None
    cfg = Config.load(path) if raw else Config()
    return {"path": str(path), "exists": bool(raw), "sha256": _sha(raw),
            "text": raw.decode("utf-8", errors="replace"),
            "effective": _effective(cfg), "load_error": cfg.load_error,
            "warnings": cfg.warnings}


def _check_value(key: str, value):
    tname, name = key.split(".", 1)
    default = getattr(_tables()[tname](), name)
    if isinstance(default, bool):
        good = isinstance(value, bool)
    elif isinstance(default, int):
        good = isinstance(value, int) and not isinstance(value, bool)
    elif isinstance(default, float):
        good = isinstance(value, (int, float)) and not isinstance(value, bool)
    elif isinstance(default, str):
        good = isinstance(value, str) and len(value) <= 256
    else:
        good = False
    if not good:
        raise GateError("bad_request", f"{key}: expected {_type_name(default)}")
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise GateError("bad_request", f"{key}: nan/inf is not allowed")
    return float(value) if isinstance(default, float) else value


def _atomic_write(path: Path, text: str) -> None:
    st = path.stat() if path.exists() else None
    fd, tmp = tempfile.mkstemp(prefix=".config.toml.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, (st.st_mode & 0o7777) if st else 0o644)
        if st is not None:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except PermissionError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _prune_backups(path: Path, keep: int = KEEP_BACKUPS) -> None:
    baks = sorted(path.parent.glob(path.name + ".bak-*"))
    for old in baks[:-keep]:
        try:
            old.unlink()
        except OSError:
            pass


def validate_candidate(path: Path, text: str) -> Config:
    """Load ``text`` with kevward's own loader from a temp file next to
    ``path``; GateError(bad_request) on a load error or #186 warnings."""
    fd, cand = tempfile.mkstemp(prefix=".config.candidate.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        cfg = Config.load(cand)
    finally:
        try:
            os.unlink(cand)
        except OSError:
            pass
    if cfg.load_error or cfg.warnings:
        raise GateError("bad_request", "candidate config rejected: "
                        + (cfg.load_error or "; ".join(cfg.warnings)))
    return cfg


def replace_config(path: Path, raw: bytes, text: str, now: datetime) -> Path | None:
    """Back up the old bytes (keep the last 10) and atomically write ``text``."""
    backup = None
    if raw:
        backup = path.with_name(f"{path.name}.bak-{now.strftime('%Y%m%dT%H%M%SZ')}")
        backup.write_bytes(raw)
        try:
            os.chmod(backup, path.stat().st_mode & 0o7777)
        except OSError:
            pass
        _prune_backups(path)
    _atomic_write(path, text)
    return backup


def op_config_set(path: Path, args: dict, *, changes_file: Path, client: str,
                  now: datetime) -> dict:
    sets = args.get("set")
    expect = args.get("expect_sha256")
    if not isinstance(sets, dict) or not sets:
        raise GateError("bad_request", "args.set must be a non-empty object")
    if not isinstance(expect, str) or not re.fullmatch(r"[0-9a-f]{64}", expect):
        raise GateError("bad_request", "args.expect_sha256 must be the sha256 from config.get")
    for key in sets:
        if not isinstance(key, str) or key not in WRITABLE:
            reason = _readonly_reason(key) if isinstance(key, str) else "bad key"
            raise GateError("forbidden", f"{key}: {reason}")
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raw = b""
    if _sha(raw) != expect:
        raise GateError("conflict", "the config changed since config.get; read it again")
    try:
        data = tomllib.loads(raw.decode("utf-8")) if raw else {}
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        raise GateError("bad_request", "the current config is not valid TOML; "
                        "fix it on the host first") from None
    current = Config.from_dict(data)
    if current.warnings:
        raise GateError("bad_request", "the current config has ignored settings; fix "
                        "them on the host first: " + "; ".join(current.warnings))
    changed: dict[str, dict] = {}
    for key, value in sets.items():
        value = _check_value(key, value)
        tname, name = key.split(".", 1)
        tbl = data.setdefault(tname, {})
        old = tbl.get(name, getattr(getattr(current, tname), name))
        tbl[name] = value
        changed[key] = {"old": old, "new": value}
    text = to_toml(data)
    # Validate the candidate with kevward's own loader before it is live.
    cfg = validate_candidate(path, text)
    for key, ch in changed.items():
        tname, name = key.split(".", 1)
        eff = getattr(getattr(cfg, tname), name)
        if eff != ch["new"]:
            raise GateError("bad_request", f"{key}: {ch['new']!r} would be stored as "
                            f"{eff!r} (out of range)")
    backup = replace_config(path, raw, text, now)
    record = {"time": now.isoformat(timespec="seconds"), "client": client,
              "path": str(path), "changes": changed,
              "backup": str(backup) if backup else None}
    try:
        changes_file.parent.mkdir(parents=True, exist_ok=True)
        with open(changes_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(stamp(record), ensure_ascii=False, default=str) + "\n")
    except OSError:
        pass  # syslog still has it
    return {"path": str(path), "sha256": _sha(text.encode()), "changes": changed,
            "backup": str(backup) if backup else None}


# --- dispatch --------------------------------------------------------------------

def handle(raw: bytes, role: str, *, path: Path, changes_file: Path = CHANGES_FILE,
           client: str = "", now: datetime | None = None,
           update_opts: dict | None = None, op_opts: dict | None = None) -> dict:
    """One request -> one response. Never raises.

    ``op_opts`` (tests only) is passed to the phase 2 ops: ``runner`` for
    reboot.schedule/cancel, ``paths`` for schedule.install, and ``compute`` /
    ``launcher`` / ``busy`` / ``jobs_dir`` / ``unit_active`` for plan, apply.start
    and job.get.
    """
    now = now or datetime.now(timezone.utc)
    try:
        if role not in ROLES:
            raise GateError("forbidden", f"unknown role: {role!r}")
        if len(raw) > MAX_REQUEST:
            raise GateError("too_large", f"request larger than {MAX_REQUEST} bytes")
        cfg = Config.load(path) if path.is_file() else Config()
        if cfg.load_error or not cfg.ssh_gate.enabled:
            raise GateError("forbidden", "ssh-gate is disabled on this host "
                            "([ssh_gate] enabled = true in the host's config)")
        try:
            req = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise GateError("bad_request", "request is not valid JSON") from None
        if not isinstance(req, dict) or not isinstance(req.get("op"), str):
            raise GateError("bad_request", 'request must be {"op": "...", "args": {...}}')
        op, args = req["op"], req.get("args", {})
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise GateError("bad_request", "args must be an object")
        o = op_opts or {}
        if op.startswith("truthgate."):
            # Relayed unparsed; truthgate decides what each role may do (#219).
            from .truthgate import relay
            return relay(raw, role, cfg, client=client, key=_KEY,
                         runner=o.get("tg_runner"), check=o.get("tg_check"))
        if op.startswith("backup."):
            # Relayed unparsed to Unheard Bell, which decides per role (#455).
            from .integrations.unheardbell import relay as ub_relay
            return ub_relay(raw, role, cfg, client=client, key=_KEY,
                            runner=o.get("ub_runner"), check=o.get("ub_check"))
        allowed = OPERATE_OPS if role == "operate" else READ_OPS
        if op not in OPERATE_OPS:
            raise GateError("unknown_op", f"unknown op: {op!r}")
        if op not in allowed:
            raise GateError("forbidden", f"{op} needs the operate role")
        if op == "version":
            return ok(op_version(role, cfg))
        if op == "gate.selfpaths":
            from .selfpaths import selfpaths
            return ok(selfpaths())
        if op == "gate.capabilities":
            from .truthgate import capabilities
            return ok(capabilities(role, cfg, list(allowed), client=client, key=_KEY,
                                   runner=o.get("tg_runner"), check=o.get("tg_check"),
                                   changes_file=changes_file,
                                   client_status=o.get("client_status"),
                                   pqc_opts=o.get("pqc_cap"),
                                   pqc_status_opts=o.get("pqc_status"),
                                   policy_opts={"signing_file": path.parent / "signing.toml",
                                                **o.get("policy_cap", {})}))
        if op == "policy.apply":
            from . import policy as pol

            try:
                return ok(pol.op_apply(cfg, args, req.get("signed"), now=now,
                                       changes_file=changes_file, client=client,
                                       signing_file=path.parent / "signing.toml",
                                       policy_file=path.parent / "policy.toml",
                                       **o.get("policy", {})))
            except pol.PolicyError as e:
                # truthgate's shape: code, then reason and its details (#361)
                return {**fail(e.code, e.message), "reason": e.reason, **e.extra}
        if op == "report.get":
            return ok(op_report_get(cfg, args))
        if op == "remediate.list":   # known fixes that apply here (#416)
            from .remediate import op_list
            return ok(op_list(o.get("remediate_host")))
        if op == "remediate.apply":
            from .gate_apply import op_remediate_apply
            return ok(op_remediate_apply(cfg, args, config_path=path,
                                         changes_file=changes_file, client=client, now=now,
                                         **{k: o[k] for k in ("jobs_dir", "launcher", "busy")
                                            if k in o},
                                         host=o.get("remediate_host")))
        if op == "upgrade.check":   # OS upgrade diagnosis (#449)
            from .gate_upgrade import op_check
            return ok(op_check(args, **({"state_dir": o["upgrade_state_dir"]}
                                        if "upgrade_state_dir" in o else {})))
        if op == "upgrade.check.refresh":
            from .gate_upgrade import op_refresh
            return ok(op_refresh(cfg, args, changes_file=changes_file, client=client,
                                 now=now, config_path=path, runner=o.get("runner")))
        if op in ("jails.plan", "jails.apply", "jails.enable"):   # #477
            from . import gate_jails as gj
            kw = {k: o[k] for k in ("planner", "applier") if k in o}
            if op == "jails.plan":
                return ok(gj.op_plan(cfg, **({"planner": o["planner"]} if "planner" in o
                                             else {})))
            if op == "jails.apply":
                return ok(gj.op_apply(cfg, changes_file=changes_file, client=client,
                                      now=now, **kw))
            return ok(gj.op_enable(cfg, args, path=path, changes_file=changes_file,
                                   client=client, now=now, **kw))
        if op == "cve.check":   # read-only verdicts per CVE id (#413)
            from .cve_check import op_cve_check
            return ok(op_cve_check(args, o.get("cve_host")))
        if op == "defense.status":
            return ok(op_defense_status(cfg, args, role, **(op_opts or {}).get(
                "defense", {})))
        if op == "config.get":
            return ok(op_config_get(path))
        if op == "config.schema":
            from .reporting.i18n import SUPPORTED
            lang = args.get("lang")
            if lang is not None and (not isinstance(lang, str) or lang not in SUPPORTED):
                raise GateError("bad_request", "lang must be one of: " + ", ".join(SUPPORTED))
            return ok(schema(lang))
        if op == "self.update":
            return ok(op_self_update(cfg, args, changes_file=changes_file, client=client,
                                     now=now, config_path=path, **(update_opts or {})))
        if op in ("plan", "apply.start", "job.get"):
            return ok(_apply_ops(op, cfg, args, path=path, changes_file=changes_file,
                                 client=client, now=now, opts=op_opts or {}))
        if op == "report.refresh":
            from .gate_ops import op_report_refresh
            o = op_opts or {}
            return ok(op_report_refresh(cfg, changes_file=changes_file, client=client,
                                        now=now, runner=o.get("runner"),
                                        paths=o.get("paths")))
        if op.startswith("pqc."):
            return ok(_pqc_ops(op, cfg, args, path=path, changes_file=changes_file,
                               client=client, now=now, opts=o.get("pqc", {})))
        if op in ("client.exempt", "client.exempt_clear"):
            from . import exempt as ex
            o = op_opts or {}
            fn = ex.op_exempt if op == "client.exempt" else ex.op_exempt_clear
            kw = {k: o[k] for k in ("runner", "f2b_dir", "slots_file") if k in o}
            return ok(fn(client=client, key=_KEY, now=now, changes_file=changes_file, **kw))
        if op.startswith(("reboot.", "schedule.")):
            return ok(_phase2(op, cfg, args, changes_file=changes_file, client=client,
                              now=now, opts=op_opts or {}))
        return ok(op_config_set(path, args, changes_file=changes_file, client=client,
                                now=now))
    except GateError as e:
        return fail(e.code, e.message)
    except Exception as e:  # never a traceback on the wire
        return fail("internal", f"{type(e).__name__}: {str(e).splitlines()[0][:200]}"
                    if str(e) else type(e).__name__)


def _pqc_ops(op: str, cfg: Config, args: dict, *, path: Path, changes_file: Path,
             client: str, now: datetime, opts: dict) -> dict:
    """PQC Compass (#356). ``opts`` (tests only) goes to the op."""
    from . import gate_pqc as gp

    if op == "pqc.report":
        return gp.op_report(cfg, args, **opts)
    if op == "pqc.install":
        return gp.op_install(cfg, args, changes_file=changes_file, client=client, now=now,
                             **opts)
    if op == "pqc.uninstall":
        return gp.op_uninstall(cfg, args, changes_file=changes_file, client=client, now=now,
                               **opts)
    return gp.op_refresh(cfg, changes_file=changes_file, client=client, now=now,
                         config_path=path, **opts)


def _apply_ops(op: str, cfg: Config, args: dict, *, path: Path, changes_file: Path,
               client: str, now: datetime, opts: dict) -> dict:
    from . import gate_apply as ga

    jobs = {"jobs_dir": opts["jobs_dir"]} if "jobs_dir" in opts else {}
    if op == "plan":
        return ga.op_plan(cfg, compute=opts.get("compute"))
    if op == "job.get":
        return ga.op_job_get(args, unit_active=opts.get("unit_active"), **jobs)
    return ga.op_apply_start(cfg, args, config_path=path, changes_file=changes_file,
                             client=client, now=now, compute=opts.get("compute"),
                             launcher=opts.get("launcher"), busy=opts.get("busy"), **jobs)


def _phase2(op: str, cfg: Config, args: dict, *, changes_file: Path, client: str,
            now: datetime, opts: dict) -> dict:
    from . import gate_ops as g

    kw = {"changes_file": changes_file}
    if op == "reboot.status":
        return g.op_reboot_status(**kw)
    if op == "schedule.status":
        return g.op_schedule_status()
    kw.update(client=client, now=now)
    if op == "reboot.schedule":
        return g.op_reboot_schedule(cfg, args, runner=opts.get("runner"), **kw)
    if op == "reboot.cancel":
        return g.op_reboot_cancel(runner=opts.get("runner"), **kw)
    return g.op_schedule_install(paths=opts.get("paths"), **kw)


def _log(role: str, raw: bytes, resp: dict, client: str) -> None:
    try:
        import syslog

        try:
            op = json.loads(raw.decode("utf-8")).get("op", "?")
        except Exception:
            op = "?"
        status = "ok" if resp.get("ok") else f"refused:{resp.get('code')}"
        extra = ""
        data = resp.get("data") if resp.get("ok") else None
        if not isinstance(op, str) or op.startswith(("truthgate.", "backup.")):
            data = None  # op name and status only: truthgate / unheardbell keep their logs
        if isinstance(data, dict) and "changes" in data:
            extra = " changes=" + json.dumps(data["changes"], ensure_ascii=False,
                                             default=str)
        elif isinstance(data, dict) and "new" in data and "old" in data:
            extra = f" update={data['old']}->{data['new']}"
        elif isinstance(data, dict) and isinstance(data.get("scheduled"), dict) \
                and "replaced" in data:
            extra = f" reboot_at={data['scheduled'].get('at')}"
        elif isinstance(data, dict) and "job_id" in data and "unit" in data:
            extra = f" job={data['job_id']} plan={str(data.get('plan_hash'))[:12]}"
        elif isinstance(data, dict) and isinstance(data.get("cancelled"), dict):
            extra = f" reboot_cancelled={data['cancelled'].get('at')}"
        orig = os.environ.get("SSH_ORIGINAL_COMMAND", "")
        syslog.openlog("kevward-ssh-gate", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE if resp.get("ok") else syslog.LOG_WARNING,
                      f"role={role} op={op} {status} client={client or '-'} "
                      f"key={_KEY or '-'}"
                      + (f" original_command={orig[:120]!r}" if orig else "") + extra)
    except Exception:
        pass


def _read_stdin(limit: int = MAX_REQUEST + 1, timeout: int = READ_TIMEOUT_S) -> bytes:
    import signal

    def _alarm(*_a):
        raise TimeoutError

    old = signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(timeout)
    try:
        return sys.stdin.buffer.read(limit)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def _ssh_ip(value: str) -> str:
    return (value.split() or [""])[0]


def _ancestor_ssh_connection(start: int, proc: Path = Path("/proc"),
                             max_depth: int = 8) -> str:
    """SSH_CONNECTION from the nearest ancestor that has it. sudo's env_reset
    drops it for the operate role, but sudo's parent (the sshd session's
    forced command) still has it. Reading another process's environ needs the
    same uid or root, which the operate role is. "" if not found."""
    pid = start
    for _ in range(max_depth):
        if pid <= 1:
            return ""
        try:
            env = (proc / str(pid) / "environ").read_bytes().split(b"\0")
        except OSError:
            env = []
        for item in env:
            if item.startswith(b"SSH_CONNECTION="):
                return _ssh_ip(item[15:].decode("ascii", "replace"))
        try:
            stat = (proc / str(pid) / "stat").read_text()
            pid = int(stat.rsplit(")", 1)[1].split()[1])  # field 4: ppid
        except (OSError, ValueError, IndexError):
            return ""
    return ""


def client_address(environ=None, ppid: int | None = None, proc: Path = Path("/proc")) -> str:
    """The SSH client's IP for logs and the change log (#214).

    1. ``SSH_CONNECTION`` (read role; operate when sudoers keeps it, as
       ``kevward setup`` writes since 0.19.1)
    2. the same variable of an ancestor process (operate under a sudoers line
       without env_keep)
    3. a reason instead of a bare "unknown"
    """
    environ = os.environ if environ is None else environ
    ip = _ssh_ip(environ.get("SSH_CONNECTION", ""))
    if ip:
        return ip
    ip = _ancestor_ssh_connection(os.getppid() if ppid is None else ppid, proc)
    if ip:
        return ip
    if environ.get("SUDO_USER"):
        return f"unknown (sudo from {environ['SUDO_USER']}, SSH_CONNECTION not passed)"
    return "local"


#: ``--key-name`` on a gate key's forced command (#223): sshd does not tell a
#: forced command which key was used, so ``kevward setup`` names each key.
KEY_NAME = re.compile(r"^[a-z0-9._-]{1,40}$")
_KEY: str | None = None


def stamp(rec: dict) -> dict:
    """Add the calling key's name to a change-log record (#223), if known."""
    if _KEY and "key" not in rec:
        rec["key"] = _KEY
    return rec


def main(role: str, config: str | None = None, key_name: str | None = None) -> int:
    global _KEY
    _KEY = key_name if key_name and KEY_NAME.match(key_name) else None
    client = client_address()
    try:
        raw = _read_stdin()
    except TimeoutError:
        resp = fail("bad_request", f"no request within {READ_TIMEOUT_S}s")
        raw = b""
    else:
        resp = handle(raw, role, path=config_path(config), client=client)
    _log(role, raw, resp, client)
    sys.stdout.write(dumps(resp))
    sys.stdout.flush()
    return 0 if resp.get("ok") else 2


# --- report notice --------------------------------------------------------------

def recent_changes(changes_file: Path = CHANGES_FILE, days: int = CHANGE_NOTICE_DAYS,
                   now: float | None = None) -> list[dict]:
    """Change-log records from the last ``days`` days (for the report)."""
    now = now if now is not None else time.time()
    out = []
    try:
        lines = changes_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for ln in lines:
        try:
            rec = json.loads(ln)
            t = datetime.fromisoformat(rec["time"]).timestamp()
        except (ValueError, KeyError, TypeError):
            continue
        if now - t <= days * 86400:
            out.append(rec)
    return out
