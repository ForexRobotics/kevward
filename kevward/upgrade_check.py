# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Before an OS release upgrade: what would change on this host (#449).

Read-only. Nothing is installed, removed or written outside
``/var/lib/kevward/upgrade-check`` (the cached package indexes of the target
releases and, with ``save``, the result). The target releases' versions come
from their own Packages indexes on the host's Ubuntu mirror, not from a table
in kevward, so a point release or a late version change is seen as it is.

Each item has ``status`` ``action`` (must be dealt with before upgrading),
``warn`` (look at it), ``ok`` or ``unknown`` (could not tell), and a ``code``
with ``args`` so a console can word it in its own language; ``text`` is the
English line.
"""

from __future__ import annotations

import glob
import json
import lzma
import os
import re
import shutil
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__

STATE_DIR = Path("/var/lib/kevward/upgrade-check")
SCHEMA_VERSION = 1
INDEX_TTL = timedelta(days=7)

#: Ubuntu LTS releases in order. An upgrade goes one LTS at a time.
UBUNTU_LTS = (("20.04", "focal"), ("22.04", "jammy"), ("24.04", "noble"),
              ("26.04", "resolute"))
#: The first LTS with OpenSSL 3.5 (ML-KEM) — PQC Compass's os-upgrade-for-pq.
DEFAULT_TARGET = "26.04"

#: Software whose version change matters, and how to read it from the archive:
#: name → (target metapackage, installed-package regex giving the version, kind)
#: kind "data": the data must be migrated when the major version changes.
SOFTWARE = {
    "PHP": ("php", r"^php(\d+\.\d+)-(?:cli|fpm|common)$", "app"),
    "Python": ("python3", None, "app"),
    "PostgreSQL": ("postgresql", r"^postgresql-(\d+)$", "data"),
    "MySQL": ("mysql-server", r"^mysql-server-(?:core-)?(\d+\.\d+)$", "data"),
    "MariaDB": ("mariadb-server", r"^mariadb-server(?:-core)?-(\d+\.\d+)$", "data"),
    "nginx": ("nginx", None, "service"),
    "Apache": ("apache2", None, "service"),
    "Postfix": ("postfix", None, "service"),
    "Dovecot": ("dovecot-core", None, "service"),
    "OpenSSL": ("openssl", None, "lib"),
    "OpenSSH": ("openssh-server", None, "service"),
    "Node.js": ("nodejs", None, "app"),
    "Redis": ("redis-server", None, "service"),
    "BIND": ("bind9", None, "service"),
}
#: Kernel packages are replaced by the new release's: never "disappearing".
_KERNEL = re.compile(r"^linux-(image|headers|modules|tools|cloud-tools|objects|signatures)-")
#: kevward's own and PQC Compass's virtualenvs are not "built by hand".
_OWN_OPT = {"kevward", "pqc-compass"}
DISK_MIN_ROOT = 5 * 1024 ** 3        # do-release-upgrade typically needs a few GiB
DISK_WARN_ROOT = 10 * 1024 ** 3
DISK_MIN_BOOT = 300 * 1024 ** 2


@dataclass
class Env:
    """Where to look; tests point it at a temporary tree."""
    root: str = "/"
    runner: object = None
    fetch: object = None                 # url -> bytes | None
    state_dir: Path = STATE_DIR
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    arch: str = ""

    def path(self, p: str) -> str:
        return os.path.join(self.root, p.lstrip("/"))

    def run(self, argv, timeout=120):
        if self.runner is not None:
            return self.runner(argv, timeout=timeout)
        from .util import run
        return run(argv, timeout=timeout)


def item(id_: str, status: str, code: str, text: str, details=None, **args) -> dict:
    return {"id": id_, "status": status, "code": code, "args": args, "text": text,
            "details": details or []}


def _fetch(url: str, timeout: float = 60) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": f"kevward/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.read(64 * 1024 * 1024)
    except Exception:  # noqa: BLE001
        return None


# --- versions -------------------------------------------------------------------------

def upstream(version: str) -> str:
    """``2:8.3+93`` → ``8.3+93`` → the upstream part ``8.3``; ``16+257`` → ``16``."""
    v = version.split(":", 1)[-1]
    v = re.split(r"[-+~]", v, maxsplit=1)[0]
    return v


def major_minor(version: str, parts: int = 2) -> str:
    return ".".join(upstream(version).split(".")[:parts])


# --- the host -------------------------------------------------------------------------

def os_info(env: Env) -> dict:
    from .util import parse_os_release
    try:
        text = open(env.path("/etc/os-release")).read()
    except OSError:
        return {}
    d = parse_os_release(text)
    return {"id": d.get("ID", "").lower(), "version": d.get("VERSION_ID", ""),
            "codename": d.get("VERSION_CODENAME", ""), "name": d.get("PRETTY_NAME", "")}


def upgrade_path(version: str, target: str) -> list[tuple[str, str]] | None:
    """LTS steps from ``version`` to ``target``; None when either is not a known LTS."""
    vs = [v for v, _ in UBUNTU_LTS]
    if version not in vs or target not in vs:
        return None
    i, j = vs.index(version), vs.index(target)
    return list(UBUNTU_LTS[i + 1:j + 1])


def installed(env: Env) -> dict[str, str]:
    fmt = "${Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
    r = env.run(["dpkg-query", "-W", "-f", fmt], timeout=60)
    out = {}
    for ln in (r.out or "").splitlines():
        p = ln.split("\t")
        if len(p) >= 3 and p[2].startswith("ii"):
            out[p[0].split(":", 1)[0]] = p[1]
    return out


def _sources(env: Env) -> list[dict]:
    """apt sources as {uri, suites, components} (one-line and deb822 formats)."""
    out = []
    files = [env.path("/etc/apt/sources.list")] + sorted(
        glob.glob(env.path("/etc/apt/sources.list.d/*.list")))
    for f in files:
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for ln in lines:
            ln = ln.split("#", 1)[0].strip()
            if not ln.startswith("deb "):
                continue
            ln = re.sub(r"\[[^\]]*\]", "", ln)
            p = ln.split()
            if len(p) >= 3:
                out.append({"uri": p[1].rstrip("/"), "suites": [p[2]],
                            "components": p[3:], "file": "/" + os.path.relpath(f, env.root)})
    for f in sorted(glob.glob(env.path("/etc/apt/sources.list.d/*.sources"))):
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        for block in re.split(r"\n\s*\n", text):
            kv = {}
            for ln in block.splitlines():
                if ":" in ln and not ln.startswith(("#", " ")):
                    k, v = ln.split(":", 1)
                    kv[k.strip().lower()] = v.strip()
            if "deb" not in kv.get("types", "deb").split() or "uris" not in kv:
                continue
            if kv.get("enabled", "yes").lower() == "no":
                continue
            for uri in kv["uris"].split():
                out.append({"uri": uri.rstrip("/"), "suites": kv.get("suites", "").split(),
                            "components": kv.get("components", "").split(),
                            "file": "/" + os.path.relpath(f, env.root)})
    return out


_ORIGINS: dict[tuple[str, str], str | None] = {}


def _origin(env: Env, uri: str) -> str | None:
    """``Origin:`` of the repository, from apt's own lists (InRelease / Release)."""
    key = (env.root, uri)
    if key not in _ORIGINS:
        stem = re.sub(r"^\w+://", "", uri).rstrip("/").replace("/", "_")
        val = None
        for f in sorted(glob.glob(env.path(f"/var/lib/apt/lists/{stem}_dists_*Release"))):
            try:
                m = re.search(r"^Origin:\s*(.+)$", open(f, errors="replace").read(8192), re.M)
            except OSError:
                continue
            if m:
                val = m.group(1).strip()
                break
        _ORIGINS[key] = val
    return _ORIGINS[key]


def _is_ubuntu_archive(uri: str, env: Env | None = None) -> bool:
    """By the repository's Origin when apt has it (a mirror under any name),
    else by the host name: ``download.docker.com/linux/ubuntu`` is not Ubuntu."""
    if env is not None:
        o = _origin(env, uri)
        if o is not None:
            return o == "Ubuntu"
    return bool(re.search(r"^\w+://([\w.-]+\.)?ubuntu\.com/", uri + "/"))


def mirror(env: Env, codename: str) -> str:
    for s in _sources(env):
        if _is_ubuntu_archive(s["uri"], env) and codename in s["suites"] \
                and "security" not in s["uri"]:
            return s["uri"]
    return "http://archive.ubuntu.com/ubuntu"


def third_party(env: Env, codename: str) -> list[dict]:
    seen, out = set(), []
    for s in _sources(env):
        if _is_ubuntu_archive(s["uri"], env):
            continue
        key = (s["uri"], tuple(s["suites"]))
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def _arch(env: Env) -> str:
    if env.arch:
        return env.arch
    r = env.run(["dpkg", "--print-architecture"], timeout=15)
    return (r.out or "amd64").strip() or "amd64"


def parse_packages(text: str) -> dict[str, str]:
    out, name = {}, None
    for ln in text.splitlines():
        if ln.startswith("Package: "):
            name = ln[9:].strip()
        elif ln.startswith("Version: ") and name:
            out[name] = ln[9:].strip()
            name = None
    return out


def target_index(env: Env, base: str, codename: str, arch: str) -> dict[str, str] | None:
    """name → newest version in ``codename`` and ``codename-updates`` (main, universe).
    Cached for a week; None when it could not be fetched."""
    cache = env.state_dir / f"{codename}-{arch}.json"
    try:
        d = json.loads(cache.read_text())
        if env.now - datetime.fromisoformat(d["fetched"]) < INDEX_TTL and d.get("base") == base:
            return d["packages"]
    except (OSError, ValueError, KeyError):
        pass
    fetch = env.fetch or _fetch
    pkgs: dict[str, str] = {}
    got = False
    for suite in (codename, f"{codename}-updates"):
        for comp in ("main", "universe"):
            raw = fetch(f"{base}/dists/{suite}/{comp}/binary-{arch}/Packages.xz")
            if raw is None:
                continue
            try:
                text = lzma.decompress(raw).decode("utf-8", "replace")
            except lzma.LZMAError:
                continue
            got = True
            pkgs.update(parse_packages(text))      # -updates comes second: newer wins
    if not got:
        return None
    try:
        env.state_dir.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"fetched": env.now.isoformat(), "base": base,
                                     "packages": pkgs}))
    except OSError:
        pass
    return pkgs


# --- the items --------------------------------------------------------------------------

def check_path(info: dict, target: str, env: Env) -> tuple[dict, list[tuple[str, str]]]:
    if info.get("id") != "ubuntu":
        return item("path", "unknown", "unsupported_os", f"{info.get('name') or 'This OS'} is "
                    "not supported yet (Ubuntu LTS only)", os=info.get("id", "")), []
    steps = upgrade_path(info.get("version", ""), target)
    if steps is None:
        return item("path", "unknown", "unknown_release", f"No LTS path from "
                    f"{info.get('version')} to {target}", version=info.get("version", ""),
                    target=target), []
    if not steps:
        return item("path", "ok", "already_there", f"Already on {info['version']}",
                    version=info["version"]), []
    hops = " → ".join([info["version"]] + [v for v, _ in steps])
    prompt = ""
    try:
        m = re.search(r"^\s*Prompt\s*=\s*(\w+)",
                      open(env.path("/etc/update-manager/release-upgrades")).read(), re.M)
        prompt = m.group(1).lower() if m else ""
    except OSError:
        pass
    details = [f"{v} ({c})" for v, c in steps]
    if prompt == "never":
        return item("path", "action", "upgrades_disabled", f"{hops}: release upgrades are "
                    "turned off (Prompt=never in /etc/update-manager/release-upgrades)",
                    details, steps=len(steps), path=hops), steps
    status = "warn" if len(steps) > 1 else "ok"
    return item("path", status, "lts_path", f"{hops}: {len(steps)} upgrade(s), one LTS at a "
                "time with do-release-upgrade", details, steps=len(steps), path=hops), steps


def _current_version(name: str, inst: dict[str, str]) -> str | None:
    meta, rx, _ = SOFTWARE[name]
    if rx:
        vers = sorted({m.group(1) for p in inst if (m := re.match(rx, p))},
                      key=lambda v: [int(x) for x in v.split(".")])
        if vers:
            return vers[-1]
        return None
    if meta in inst:
        return major_minor(inst[meta])
    return None


def _target_version(name: str, idx: dict[str, str]) -> str | None:
    meta, rx, _ = SOFTWARE[name]
    v = idx.get(meta)
    if v is None:
        return None
    if name == "PostgreSQL":
        return upstream(v).split(".")[0]
    return major_minor(v)


def check_software(inst: dict[str, str], steps, indexes: dict[str, dict | None]) -> list[dict]:
    out = []
    for name, (_meta, _, kind) in SOFTWARE.items():
        cur = _current_version(name, inst)
        if cur is None:
            continue
        chain, prev = [cur], cur
        unknown = False
        for _v, c in steps:
            idx = indexes.get(c)
            if idx is None:
                unknown = True
                break
            tv = _target_version(name, idx) or prev
            chain.append(tv)
            prev = tv
        if unknown:
            out.append(item(f"software.{name}", "unknown", "index_unavailable",
                            f"{name} {cur}: the target release's package list could not be "
                            "read", name=name, current=cur))
            continue
        if chain[-1] == cur:
            out.append(item(f"software.{name}", "ok", "version_same", f"{name} stays {cur}",
                            name=name, current=cur))
            continue
        path = " → ".join(dict.fromkeys(chain))
        if kind == "data":
            out.append(item(f"software.{name}", "action", "data_migration",
                            f"{name} {path}: the data must be migrated (dump/restore or the "
                            "tool's upgrade command); back it up first", name=name,
                            current=cur, target=chain[-1], path=path))
        else:
            out.append(item(f"software.{name}", "warn", "version_change",
                            f"{name} {path}", name=name, current=cur, target=chain[-1],
                            path=path, kind=kind))
    return out


def check_disappearing(inst: dict[str, str], final: dict | None, tp_pkgs: set[str]) -> dict:
    if final is None:
        return item("packages.removed", "unknown", "index_unavailable",
                    "The target release's package list could not be read")
    gone = sorted(p for p in inst if p not in final and p not in tp_pkgs
                  and not _KERNEL.match(p))
    if not gone:
        return item("packages.removed", "ok", "none_removed",
                    "Every Ubuntu package installed here exists in the target release")
    return item("packages.removed", "warn", "packages_removed",
                f"{len(gone)} installed package(s) do not exist in the target release "
                "(the upgrade removes or replaces them)", gone[:50], count=len(gone))


def _apt_lists_names(env: Env, uri: str) -> set[str]:
    """Package names apt knows from one repository (its lists files)."""
    host = re.sub(r"^\w+://", "", uri).replace("/", "_")
    names = set()
    for f in glob.glob(env.path(f"/var/lib/apt/lists/{host}_*Packages")):
        try:
            names |= set(parse_packages(open(f, errors="replace").read()))
        except OSError:
            continue
    return names


def check_third_party(env: Env, inst: dict[str, str], codename: str, steps) -> \
        tuple[list[dict], set[str]]:
    out, all_names = [], set()
    fetch = env.fetch or _fetch
    finals = [c for _, c in steps]
    for s in third_party(env, codename):
        names = _apt_lists_names(env, s["uri"]) & set(inst)
        all_names |= names
        suites = [x for x in s["suites"] if codename in x]
        if not suites:
            continue                 # flat or codename-less repository: cannot tell
        missing = []
        for c in finals:
            ok = any(fetch(f"{s['uri']}/dists/{x.replace(codename, c)}/Release")
                     is not None for x in suites)
            if not ok:
                missing.append(c)
        used = sorted(names)
        args = dict(uri=s["uri"], file=s["file"], packages=len(used))
        if missing:
            out.append(item(f"repo.{s['uri']}", "action" if used else "warn",
                            "repo_missing_target", f"{s['uri']} has no {', '.join(missing)} "
                            f"suite; {len(used)} installed package(s) come from it",
                            used[:30], missing=missing, **args))
        else:
            out.append(item(f"repo.{s['uri']}", "warn", "repo_disabled_on_upgrade",
                            f"{s['uri']}: do-release-upgrade disables it; re-enable it for "
                            f"the new release afterwards ({len(used)} package(s))",
                            used[:30], **args))
    return out, all_names


def check_local(env: Env) -> list[dict]:
    out = []
    held = [x for x in (env.run(["apt-mark", "showhold"], timeout=30).out or "").split() if x]
    out.append(item("local.held", "action" if held else "ok",
                    "packages_held" if held else "none_held",
                    f"{len(held)} package(s) held with apt-mark" if held
                    else "No package is held", held, count=len(held)))
    dkms = sorted({os.path.basename(p) for p in glob.glob(env.path("/var/lib/dkms/*"))
                   if os.path.isdir(p)})
    out.append(item("local.dkms", "warn" if dkms else "ok",
                    "dkms_modules" if dkms else "no_dkms",
                    f"DKMS module(s) {', '.join(dkms)} must rebuild for the new kernel" if dkms
                    else "No DKMS module", dkms, count=len(dkms)))
    pip = sorted({re.sub(r"-[^-]+\.(dist|egg)-info$", "", os.path.basename(p)) for p in
                  glob.glob(env.path("/usr/local/lib/python3*/dist-packages/*.dist-info"))
                  + glob.glob(env.path("/usr/local/lib/python3*/dist-packages/*.egg-info"))})
    out.append(item("local.pip", "warn" if pip else "ok", "system_pip" if pip else "no_pip",
                    f"{len(pip)} item(s) pip-installed into the system Python "
                    "(/usr/local/lib/python3*/dist-packages); the new Python will not see them"
                    if pip else "Nothing pip-installed into the system Python", pip[:30],
                    count=len(pip)))
    local = sorted(os.path.basename(p) for p in glob.glob(env.path("/usr/local/bin/*")))
    opt = sorted(os.path.basename(p) for p in glob.glob(env.path("/opt/*"))
                 if os.path.basename(p) not in _OWN_OPT)
    built = [f"/usr/local/bin/{x}" for x in local] + [f"/opt/{x}" for x in opt]
    out.append(item("local.built", "warn" if built else "ok",
                    "local_software" if built else "no_local_software",
                    f"{len(built)} thing(s) installed by hand in /usr/local/bin or /opt: "
                    "check they still run on the new libraries" if built
                    else "Nothing installed by hand in /usr/local/bin or /opt",
                    built[:40], count=len(built)))
    return out


def check_conffiles(env: Env) -> dict:
    r = env.run(["dpkg", "--verify"], timeout=300)
    files = []
    for ln in (r.out or "").splitlines():
        p = ln.split()
        if len(p) >= 3 and p[1] == "c" and p[2].startswith("/etc/"):
            files.append(p[2])
    files = sorted(set(files))
    if not files:
        return item("conffiles", "ok", "no_modified_conffiles",
                    "No package configuration file has been changed")
    return item("conffiles", "warn", "modified_conffiles",
                f"{len(files)} configuration file(s) changed from the package's: the upgrade "
                "asks what to keep (keep yours unless the release notes say otherwise)",
                files[:60], count=len(files))


def check_disk(env: Env) -> list[dict]:
    out = []
    try:
        free = shutil.disk_usage(env.path("/")).free
    except OSError:
        free = None
    if free is None:
        out.append(item("disk.root", "unknown", "disk_unknown", "Free space on / unknown"))
    else:
        gib = round(free / 1024 ** 3, 1)
        st = "action" if free < DISK_MIN_ROOT else "warn" if free < DISK_WARN_ROOT else "ok"
        out.append(item("disk.root", st, "disk_free", f"{gib} GiB free on /", free_gib=gib,
                        need_gib=DISK_MIN_ROOT // 1024 ** 3))
    if os.path.ismount(env.path("/boot")) and env.root == "/":
        free = shutil.disk_usage("/boot").free
        mib = free // 1024 ** 2
        out.append(item("disk.boot", "action" if free < DISK_MIN_BOOT else "ok",
                        "boot_free", f"{mib} MiB free on /boot", free_mib=mib,
                        need_mib=DISK_MIN_BOOT // 1024 ** 2))
    return out


def check_reboot(cfg, env: Env) -> dict:
    window = getattr(getattr(cfg, "policy", None), "reboot_window_start", "") if cfg else ""
    lock = ""
    try:
        from .updaters import is_lockdown, truthgate_status
        st = truthgate_status(cfg) if cfg else {}
        if is_lockdown(st.get("mode")):
            lock = st.get("mode") or ""
    except Exception:  # noqa: BLE001
        pass
    if lock:
        return item("reboot", "action", "truthgate_lockdown",
                    f"truthgate is in {lock}: the upgrade needs a protected maintenance window "
                    "and truthgate must learn the new release", mode=lock, window=window)
    return item("reboot", "warn", "reboot_needed",
                "Each upgrade ends with a reboot" + (f" (reboot window {window})"
                                                     if window else ""), window=window)


def check_apps(env: Env, steps, indexes) -> list[dict]:
    """composer.json PHP requirements against the target release's PHP."""
    final = indexes.get(steps[-1][1]) if steps else None
    php = _target_version("PHP", final) if final else None
    if not php:
        return []
    out = []
    for cj in sorted(set(glob.glob(env.path("/var/www/*/composer.json"))
                         + glob.glob(env.path("/var/www/*/*/composer.json"))
                         + glob.glob(env.path("/srv/*/composer.json"))
                         + glob.glob(env.path("/home/*/*/composer.json")))):
        if "/vendor/" in cj:
            continue
        try:
            d = json.load(open(cj))
        except (OSError, ValueError):
            continue
        req = (d.get("require") or {}).get("php")
        if not isinstance(req, str):
            continue
        ok = php_allows(req, php)
        rel = "/" + os.path.relpath(os.path.dirname(cj), env.root)
        laravel = (d.get("require") or {}).get("laravel/framework", "")
        out.append(item(f"app.{rel}", "ok" if ok else "action" if ok is False else "unknown",
                        "php_requirement_met" if ok else "php_requirement_unmet" if ok is False
                        else "php_requirement_unknown",
                        f"{rel}: requires PHP {req}; the target release has PHP {php}"
                        + (f" (laravel/framework {laravel})" if laravel else ""),
                        project=rel, require=req, php=php, laravel=laravel))
    return out


def php_allows(req: str, php: str) -> bool | None:
    """Rough composer constraint check for a PHP ``major.minor``; None = cannot tell."""
    v = [int(x) for x in php.split(".")]
    alts = [a.strip() for a in re.split(r"\|\|?", req)]
    seen = False
    for alt in alts:
        ok = True
        for part in re.split(r"[\s,]+", alt):
            m = re.fullmatch(r"(\^|~|>=|>|<=|<|==|=)?v?(\d+)(?:\.(\d+|\*))?(?:\.(\d+|\*))?",
                             part)
            if not part:
                continue
            if not m:
                return None
            seen = True
            op, a, b = m.group(1) or "=", int(m.group(2)), m.group(3)
            b = 0 if b in (None, "*") else int(b)
            lo = [a, b]
            if op == "^":
                ok &= lo <= v < [a + 1, 0]
            elif op == "~":
                ok &= lo <= v < ([a + 1, 0] if m.group(4) is None else [a, b + 1])
            elif op == ">=":
                ok &= v >= lo
            elif op == ">":
                ok &= v > lo
            elif op == "<=":
                ok &= v <= lo
            elif op == "<":
                ok &= v < lo
            else:
                ok &= v[:1] == [a] if m.group(3) in (None, "*") else v == lo
        if ok and seen:
            return True
    return False if seen else None


def check_services(env: Env) -> dict:
    r = env.run(["systemctl", "list-units", "--type=service", "--state=running",
                 "--no-legend", "--plain"], timeout=30)
    units = sorted({ln.split()[0] for ln in (r.out or "").splitlines() if ln.strip()})
    return item("services", "ok", "running_services",
                f"{len(units)} service(s) running now: check them after each upgrade "
                "(systemctl --failed, and the application itself)", units, count=len(units))


def check_backup(env: Env, cfg=None, status=None) -> dict:
    """Unheard Bell's status when it is installed (#455); otherwise whether any
    backup tool is there at all."""
    from .integrations import unheardbell as ub

    if cfg is not None:
        st = status(cfg) if status else (ub.status(cfg) if env.root == "/" else None)
        if st is not None:
            s, code, args = ub.summary(st, cfg)
            text = {"backup_recent": "Unheard Bell backed up every product in the last "
                                     f"{args.get('max_age_h')} h",
                    "backup_stale": "No recent Unheard Bell backup of "
                                    f"{', '.join(args.get('products', []))}: run "
                                    "`unheardbell run` before upgrading",
                    "backup_no_products": "Unheard Bell backs up no product yet"}.get(
                        code, code)
            return item("backup", s, code, text, **args)
    if shutil.which("restic") or shutil.which("unheardbell") \
            or os.path.exists(env.path("/etc/unheardbell")):
        return item("backup", "warn", "backup_unverified", "A backup tool is installed; "
                    "confirm a recent backup of the databases and /etc before upgrading")
    return item("backup", "action", "backup_missing", "No backup tool found: take a backup "
                "(or a VPS snapshot) of the databases, /etc and the applications first")


# --- the whole -------------------------------------------------------------------------

_RANK = {"action": 3, "warn": 2, "unknown": 1, "ok": 0}


def overall(items: list[dict], steps) -> dict:
    n = {k: sum(1 for i in items if i["status"] == k) for k in _RANK}
    data = any(i["code"] == "data_migration" for i in items)
    big = len(steps) > 1 or data or n["action"] > 2
    level = "large" if big else "medium" if n["action"] or n["warn"] > 3 else "small"
    return {"effort": level if steps else "none", "risk": level if steps else "none",
            "action": n["action"], "warn": n["warn"], "unknown": n["unknown"], "ok": n["ok"]}


def diagnose(cfg=None, *, target: str = DEFAULT_TARGET, env: Env | None = None,
             offline: bool = False) -> dict:
    env = env or Env()
    info = os_info(env)
    path_item, steps = check_path(info, target, env)
    items = [path_item]
    indexes: dict[str, dict | None] = {}
    if steps:
        inst = installed(env)
        arch = _arch(env)
        base = mirror(env, info.get("codename", ""))
        for _, c in steps:
            indexes[c] = None if offline else target_index(env, base, c, arch)
        tp_items, tp_pkgs = ([], set()) if offline else \
            check_third_party(env, inst, info.get("codename", ""), steps)
        items += check_software(inst, steps, indexes)
        items.append(check_disappearing(inst, indexes.get(steps[-1][1]), tp_pkgs))
        items += tp_items
        items += check_apps(env, steps, indexes)
        items += check_local(env)
        items.append(check_conffiles(env))
        items += check_disk(env)
        items.append(check_reboot(cfg, env))
        items.append(check_backup(env, cfg))
        items.append(check_services(env))
    items.sort(key=lambda i: -_RANK[i["status"]])
    return {"schema_version": SCHEMA_VERSION, "kevward": __version__,
            "generated": env.now.isoformat(timespec="seconds"),
            "host": info, "target": target,
            "path": [{"version": v, "codename": c} for v, c in steps],
            "overall": overall(items, steps), "items": items,
            "note": "Read-only diagnosis; kevward does not run the upgrade."}


def _write(p: Path, result: dict) -> None:
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, ensure_ascii=False, indent=1))
    os.replace(tmp, p)


def save(result: dict, state_dir: Path = STATE_DIR) -> Path:
    """latest.json (or after.json), plus a per-release baseline for --after (#464)."""
    state_dir.mkdir(parents=True, exist_ok=True)
    if result.get("mode") == "after":
        p = state_dir / "after.json"
        _write(p, result)
        return p
    p = state_dir / "latest.json"
    _write(p, result)
    ver = (result.get("host") or {}).get("version")
    if ver and re.fullmatch(r"[0-9.]+", ver):
        _write(state_dir / f"baseline-{ver}.json", result)
    return p


def baseline(state_dir: Path, current_version: str) -> dict | None:
    """The newest saved diagnosis from an older release than ``current_version``."""
    best = None
    for f in state_dir.glob("baseline-*.json"):
        ver = f.stem.split("-", 1)[1]
        if ver == current_version:
            continue
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if best is None or d.get("generated", "") > best.get("generated", ""):
            best = d
    return best


def _running(env: Env) -> set[str]:
    r = env.run(["systemctl", "list-units", "--type=service", "--state=running",
                 "--no-legend", "--plain"], timeout=30)
    return {ln.split()[0] for ln in (r.out or "").splitlines() if ln.strip()}


def after(cfg=None, *, env: Env | None = None, base: dict | None = None) -> dict:
    """After an upgrade: compare with the diagnosis saved before it (#464). Read-only."""
    env = env or Env()
    info = os_info(env)
    base = base if base is not None else baseline(env.state_dir, info.get("version", ""))
    items = []
    if not base:
        items.append(item("after.baseline", "unknown", "no_baseline",
                          "No diagnosis saved before the upgrade (run `kevward upgrade-check "
                          "--save` before upgrading next time)"))
    else:
        was = (base.get("host") or {}).get("version", "")
        if was == info.get("version"):
            items.append(item("after.version", "warn", "not_upgraded",
                              f"Still {was}: the release has not changed", version=was))
        else:
            items.append(item("after.version", "ok", "upgraded",
                              f"Upgraded {was} → {info.get('version')}", previous=was,
                              current=info.get("version", "")))
        before = set()
        for i in base.get("items") or []:
            if i.get("id") == "services":
                before = set(i.get("details") or [])
        now = _running(env)
        gone = sorted(u for u in before - now if "@" not in u or u.split("@")[0] + "@" not in
                      {x.split("@")[0] + "@" for x in now})
        items.append(item("after.services", "action" if gone else "ok",
                          "services_stopped" if gone else "services_running",
                          f"{len(gone)} service(s) that ran before the upgrade are not running"
                          if gone else f"All {len(before)} services that ran before are "
                          "running", gone, count=len(gone)))
    r = env.run(["systemctl", "--failed", "--type=service", "--no-legend", "--plain"],
                timeout=30)
    failed = sorted({ln.split()[0].lstrip("●") or ln.split()[1]
                     for ln in (r.out or "").splitlines() if ln.strip()})
    items.append(item("after.failed", "action" if failed else "ok",
                      "units_failed" if failed else "no_failed_units",
                      f"{len(failed)} failed unit(s)" if failed else "No failed unit",
                      failed, count=len(failed)))
    disabled = []
    for f in [env.path("/etc/apt/sources.list")] + sorted(
            glob.glob(env.path("/etc/apt/sources.list.d/*"))):
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        if re.search(r"disabled on upgrade to", text, re.I) or (
                f.endswith(".distUpgrade")):
            disabled.append("/" + os.path.relpath(f, env.root))
    items.append(item("after.repos", "warn" if disabled else "ok",
                      "repos_disabled" if disabled else "no_repos_disabled",
                      f"{len(disabled)} repository file(s) the upgrade disabled: re-enable "
                      "them for the new release if still needed" if disabled
                      else "No repository was disabled by the upgrade", disabled,
                      count=len(disabled)))
    items.append(item("after.pqc", "unknown", "pqc_recheck",
                      "Run PQC Compass again (ssh-gate pqc.refresh) and check that key "
                      "exchange reaches X25519MLKEM768"))
    items.sort(key=lambda i: -_RANK[i["status"]])
    n = {k: sum(1 for i in items if i["status"] == k) for k in _RANK}
    return {"schema_version": SCHEMA_VERSION, "mode": "after", "kevward": __version__,
            "generated": env.now.isoformat(timespec="seconds"), "host": info,
            "baseline_generated": (base or {}).get("generated"),
            "overall": {"action": n["action"], "warn": n["warn"], "unknown": n["unknown"],
                        "ok": n["ok"]}, "items": items,
            "note": "Read-only check after an upgrade; compares with the saved diagnosis."}


def render_text(result: dict) -> str:
    mark = {"action": "要対応 ACTION", "warn": "注意 WARN", "unknown": "? UNKNOWN", "ok": "OK"}
    h, o = result["host"], result["overall"]
    if result.get("mode") == "after":
        lines = [f"{h.get('name') or h.get('id')}: after the upgrade "
                 f"(action {o['action']}, warn {o['warn']}, unknown {o['unknown']}, "
                 f"ok {o['ok']})"]
    else:
        lines = [f"{h.get('name') or h.get('id')} → {result['target']}: "
                 f"effort {o['effort']}, risk {o['risk']} "
                 f"(action {o['action']}, warn {o['warn']}, unknown {o['unknown']}, "
                 f"ok {o['ok']})"]
    for i in result["items"]:
        lines.append(f"[{mark[i['status']]}] {i['text']}")
        for d in i["details"][:10]:
            lines.append(f"      {d}")
        if len(i["details"]) > 10:
            lines.append(f"      … {len(i['details']) - 10} more")
    lines.append(result["note"])
    return "\n".join(lines)
