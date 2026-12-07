# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#361: signed policies — composite signature, statement, policy.apply,
the policy.toml overlay, capabilities and the setup trust anchor."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa  # noqa: E402

from kevward import policy as pol  # noqa: E402
from kevward import setup as su  # noqa: E402
from kevward import signing as sg  # noqa: E402
from kevward import ssh_gate as g  # noqa: E402
from kevward.config import Config  # noqa: E402

NOW = datetime(2026, 12, 7, 3, 0, 0, tzinfo=timezone.utc)
FLEET = "fr-0123456789abcdef"
HOST = "a" * 32


class Key:
    def __init__(self):
        self.m = mldsa.MLDSA65PrivateKey.generate()
        self.e = ed25519.Ed25519PrivateKey.generate()
        self.pk = self.m.public_key().public_bytes_raw() + self.e.public_key().public_bytes_raw()
        self.fp = sg.fingerprint(self.pk)

    def sign(self, statement: bytes, ctx: bytes = pol.CTX) -> bytes:
        return sg.sign(statement, self.m, self.e, ctx)


KEY = Key()


def t(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def statement(payload: bytes, *, serial=1, fleet=FLEET, host="*", kind="policy",
              nb=NOW - timedelta(minutes=5), na=NOW + timedelta(hours=1)) -> bytes:
    return (f"kevward-signed/v1\nkind: {kind}\nfleet: {fleet}\nhost: {host}\n"
            f"serial: {serial}\nnot_before: {t(nb)}\nnot_after: {t(na)}\n"
            f"payload: sha256:{hashlib.sha256(payload).hexdigest()}\n").encode()


def request(settings: dict, *, key=KEY, dry_run=None, st=None, sig=None, payload=None,
            **st_kw) -> bytes:
    payload = payload if payload is not None else json.dumps({"set": settings}).encode()
    st = st if st is not None else statement(payload, **st_kw)
    sig = sig if sig is not None else key.sign(st)
    args = {"payload": base64.b64encode(payload).decode()}
    if dry_run is not None:
        args["dry_run"] = dry_run
    return json.dumps({"op": "policy.apply", "args": args, "signed": {
        "statement": st.decode(), "public_key": base64.b64encode(key.pk).decode(),
        "signature": base64.b64encode(sig).decode()}}).encode()


@pytest.fixture
def host(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "config.toml").write_text("[ssh_gate]\nenabled = true\n\n[pqc]\nkeep_days = 10\n")
    pol.write_signing(FLEET, [KEY.fp], etc / "signing.toml")
    state = tmp_path / "state"
    state.mkdir()
    (state / "host-id").write_text(HOST + "\n")
    opts = {"state_file": state / "policy-state.json", "host_id_file": state / "host-id",
            "clock": lambda: True}
    return etc, state, opts


def call(host, raw, role="operate", now=NOW):
    etc, state, opts = host
    return g.handle(raw, role, path=etc / "config.toml", changes_file=state / "ch.jsonl",
                    now=now, client="203.0.113.5", op_opts={
                        "policy": opts,
                        "policy_cap": {k: v for k, v in opts.items() if k != "clock"}
                        | {"clock": lambda: True}})


# --- the signature -----------------------------------------------------------------

def test_composite_layout_and_checks():
    st = b"kevward-signed/v1\nkind: policy\n"
    sig = KEY.sign(st)
    assert len(KEY.pk) == 1984 and len(sig) == 3373
    assert KEY.fp.startswith("sha256:") and len(KEY.fp) == 71
    assert sg.verify(st, KEY.pk, sig, pol.CTX)
    assert not sg.verify(st, KEY.pk, sig, b"truthgate/v1/policy")    # another ctx
    assert not sg.verify(st + b"x", KEY.pk, sig, pol.CTX)
    for i in (10, 3309 + 10):                                         # each half
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not sg.verify(st, KEY.pk, bytes(bad), pol.CTX)
    assert sg.m_prime(b"M", b"c").startswith(sg.PREFIX + sg.LABEL + b"\x01c")


def test_statement_is_strict():
    p = b'{"set": {}}'
    ok = statement(p)
    assert sg.parse_statement(ok, "policy")["serial"] == 1
    for bad in (ok.replace(b"\n", b"\r\n"), ok[:-1], ok.replace(b"serial: 1", b"serial: 01"),
                ok.replace(b"kevward-signed/v1", b"truthgate-signed/v1"),
                ok.replace(b"fleet: ", b"fleet:  "),
                b"\n".join(ok.split(b"\n")[:3] + [ok.split(b"\n")[4], ok.split(b"\n")[3]]
                           + ok.split(b"\n")[5:]),                    # out of order
                ok + b"extra: 1\n"):
        with pytest.raises(sg.SignatureError) as e:
            sg.parse_statement(bad, "policy")
        assert e.value.reason == "signature_malformed"
    with pytest.raises(sg.SignatureError) as e:
        sg.parse_statement(statement(p, kind="instruction"), "policy")
    assert e.value.reason == "signature_wrong_kind"


# --- policy.apply ------------------------------------------------------------------

def test_apply_writes_policy_and_overlays_config(host):
    etc, state, _ = host
    r = call(host, request({"reboot.allow": True, "pqc.remote_install": True,
                            "pqc.keep_days": 20}))
    assert r["ok"], r
    d = r["data"]
    assert d["applied"] and d["serial"] == 1 and d["signer"] == KEY.fp
    assert {c["key"]: (c["old"], c["new"]) for c in d["changes"]} == {
        "reboot.allow": (False, True), "pqc.remote_install": (False, True),
        "pqc.keep_days": (10, 20)}
    text = (etc / "policy.toml").read_text()
    assert "serial 1" in text and KEY.fp in text
    c = Config.load(etc / "config.toml")
    assert c.policy.allow_reboot and c.pqc.remote_install and c.pqc.keep_days == 20
    assert c.policy_source["pqc.keep_days"] == "policy"
    assert c.policy_source["ssh_gate.self_update"] == "default"
    st = json.loads((state / "policy-state.json").read_text())["policy"]
    assert st["serial"] == 1 and st["signer"] == KEY.fp
    rec = json.loads((state / "ch.jsonl").read_text().splitlines()[-1])
    assert rec["kind"] == "policy.apply" and rec["signed"] is True and rec["serial"] == 1
    # replayed
    r = call(host, request({"reboot.allow": True}))
    assert r["code"] == "forbidden" and r["reason"] == "signature_replayed"
    # the next one replaces the whole policy: keep_days goes back to config.toml
    r = call(host, request({"reboot.allow": True}, serial=2))
    assert r["ok"]
    rev = {c["key"]: c for c in r["data"]["changes"]}
    assert rev["pqc.keep_days"]["new"] is None and rev["pqc.remote_install"]["new"] is None
    c = Config.load(etc / "config.toml")
    assert c.pqc.keep_days == 10 and c.pqc.remote_install is False and c.policy.allow_reboot


def test_dry_run_reports_each_key_and_writes_nothing(host):
    etc, state, _ = host
    r = call(host, request({"reboot.allow": True, "pqc.min_version": "0.5.0",
                            "ssh_gate.enabled": False}, dry_run=True))
    assert r["ok"], r
    rows = {k["key"]: k for k in r["data"]["keys"]}
    assert rows["reboot.allow"] == {"key": "reboot.allow", "current": False, "new": True,
                                    "accepted": True, "reason": None, "source": "default"}
    assert rows["pqc.min_version"]["accepted"] is False
    assert "raised" in rows["pqc.min_version"]["reason"]
    assert rows["ssh_gate.enabled"]["accepted"] is False
    assert r["data"]["accepted"] is False and r["data"]["dry_run"] is True
    assert not (etc / "policy.toml").exists() and not (state / "policy-state.json").exists()
    # the same policy for real is refused as a whole
    r = call(host, request({"reboot.allow": True, "ssh_gate.enabled": False}))
    assert r["code"] == "bad_request" and r["reason"] == "policy_rejected_keys"
    assert not (etc / "policy.toml").exists()


@pytest.mark.parametrize("kw,reason", [
    ({"fleet": "fr-ffffffffffffffff"}, "signature_wrong_fleet"),
    ({"host": "b" * 32}, "signature_wrong_host"),
    ({"na": NOW - timedelta(seconds=1)}, "signature_expired"),
    ({"nb": NOW + timedelta(seconds=301)}, "signature_not_yet_valid"),
])
def test_statement_refusals(host, kw, reason):
    r = call(host, request({"reboot.allow": True}, **kw))
    assert r["ok"] is False and r["code"] == "forbidden" and r["reason"] == reason, r
    if "time" in reason or reason.endswith("expired") or reason.endswith("valid"):
        assert r["host_time"] == "2026-12-07T03:00:00Z" and r["clock_synchronized"] is True


def test_clock_skew_and_exact_host(host):
    assert call(host, request({"reboot.allow": True}, nb=NOW + timedelta(seconds=300)))["ok"]
    assert call(host, request({"reboot.allow": True}, host=HOST, serial=2))["ok"]


def test_key_and_signature_refusals(host):
    other = Key()
    r = call(host, request({"reboot.allow": True}, key=other))
    assert r["reason"] == "signature_key_not_trusted"
    p = json.dumps({"set": {"reboot.allow": True}}).encode()
    st = statement(p)
    r = call(host, request({}, payload=p, st=st, sig=other.sign(st)))
    assert r["reason"] == "signature_invalid"          # trusted key, foreign signature
    r = call(host, request({}, payload=p, st=st, sig=KEY.sign(st, b"kevward/v1/other")))
    assert r["reason"] == "signature_invalid"
    r = call(host, request({}, payload=json.dumps({"set": {"reboot.allow": False}}).encode(),
                           st=st))
    assert r["reason"] == "signature_payload_mismatch"
    raw = json.loads(request({"reboot.allow": True}))
    raw["signed"]["public_key"] = base64.b64encode(b"x" * 10).decode()
    r = call(host, json.dumps(raw).encode())
    assert r["reason"] == "signature_malformed"
    del raw["signed"]
    assert call(host, json.dumps(raw).encode())["reason"] == "signature_malformed"


def test_no_trust_anchor_and_read_role(host):
    etc, _, _ = host
    assert call(host, request({"reboot.allow": True}), role="read")["code"] == "forbidden"
    pol.write_signing(FLEET, [], etc / "signing.toml")
    r = call(host, request({"reboot.allow": True}))
    assert r["reason"] == "signature_key_not_trusted" and "--trusted-signer" in r["error"]


def test_unsupported_without_cryptography(host):
    etc, state, opts = host
    raw = request({"reboot.allow": True})
    r = g.handle(raw, "operate", path=etc / "config.toml", changes_file=state / "c", now=NOW,
                 op_opts={"policy": {**opts, "supported": lambda: False}})
    assert r["code"] == "precondition_failed" and r["reason"] == "signature_unsupported"


def test_bad_policy_file_never_breaks_config(tmp_path):
    (tmp_path / "config.toml").write_text("[report]\nlang = \"ja\"\n")
    (tmp_path / "policy.toml").write_text("[ssh_gate]\nenabled = true\nknown_sources = "
                                          "[\"0.0.0.0/0\"]\n[policy]\nallow_reboot = true\n")
    c = Config.load(tmp_path / "config.toml")
    assert c.policy.allow_reboot is True                       # a policy key
    assert c.ssh_gate.enabled is False and c.ssh_gate.known_sources == []   # never
    (tmp_path / "policy.toml").write_text("[pqc]\nkeep_days = 0\n")
    c = Config.load(tmp_path / "config.toml")
    assert c.load_error is None and c.pqc.keep_days == 30 and c.report.lang == "ja"
    assert "ignored" in c.policy_error


def test_capabilities_policy_block(host):
    etc, state, opts = host
    call(host, request({"pqc.keep_days": 20}))
    r = call(host, b'{"op":"gate.capabilities"}', role="read")
    p = r["data"]["policy"]
    assert p["serial"] == 1 and p["signer"] == KEY.fp and p["fleet"] == FLEET
    assert p["host_id"] == HOST and p["trusted_signers"] == [KEY.fp] and p["accepting"]
    assert p["signing_supported"] is True
    assert p["keys"]["pqc.keep_days"] == {"value": 20, "source": "policy"}
    assert p["keys"]["reboot.allow"] == {"value": False, "source": "default"}
    assert "policy.apply" not in r["data"]["products"]["kevward"]["ops"]   # read role


# --- setup: the trust anchor ---------------------------------------------------------

def test_setup_trust_anchor(tmp_path):
    etc = tmp_path / "etc"
    (etc / "kevward").mkdir(parents=True)
    env = su.Env(etc=etc, prefix=tmp_path / "opt", changes_file=tmp_path / "c.jsonl",
                 state_dir=tmp_path / "state", now=NOW, is_root=lambda: True,
                 signing_supported=lambda: True)
    other = "sha256:" + "1" * 64
    d = su.setup(trusted_signers=[KEY.fp], fleet=FLEET, dry_run=True, env=env)
    assert {a["kind"] for a in d["actions"]} == {"signing", "host_id"}
    assert not (etc / "kevward" / "signing.toml").exists()
    d = su.setup(trusted_signers=[KEY.fp], fleet=FLEET, env=env)
    assert d["signing"]["accepting"] and len(d["signing"]["host_id"]) == 32
    hid = d["signing"]["host_id"]
    d = su.setup(trusted_signers=[KEY.fp, other], env=env)          # rotation: add
    assert d["signing"]["trusted_signers"] == [KEY.fp, other]
    assert d["signing"]["host_id"] == hid and d["signing"]["fleet"] == FLEET
    d = su.setup(no_trusted_signer=KEY.fp, env=env)                 # drop the old key
    assert d["signing"]["trusted_signers"] == [other]
    (etc / "kevward" / "policy.toml").write_text("[policy]\nallow_reboot = true\n")
    d = su.setup(no_trusted_signer="all", env=env)
    assert d["signing"]["accepting"] is False
    assert (etc / "kevward" / "policy.toml").exists()                # stays
    d = su.setup(clear_policy=True, env=env)
    assert not (etc / "kevward" / "policy.toml").exists()
    for bad in ({"trusted_signers": ["sha256:xyz"]}, {"fleet": "FR-1"}):
        with pytest.raises(g.GateError):
            su.setup(env=env, **bad)


def test_setup_installs_cryptography_when_missing(tmp_path):
    from kevward.util import Cmd

    etc = tmp_path / "etc"
    (etc / "kevward").mkdir(parents=True)
    calls = []
    env = su.Env(etc=etc, prefix=tmp_path / "opt", changes_file=tmp_path / "c.jsonl",
                 state_dir=tmp_path / "state", now=NOW, is_root=lambda: True,
                 signing_supported=lambda: False,
                 runner=lambda a, timeout=120, **k: calls.append(a) or Cmd(0, "", ""))
    d = su.setup(trusted_signers=[KEY.fp], fleet=FLEET, env=env)
    pkg = next(a for a in d["actions"] if a["kind"] == "package")
    assert pkg["action"] == "create" and pkg["requirement"] == "cryptography>=48"
    assert calls[0][-1] == "cryptography>=48" and "--isolated" in calls[0]
    assert calls[0][0] == str(tmp_path / "opt" / "bin" / "python")


def test_auto_install_policy_starts_ensure(host):
    etc, state, opts = host
    started = []
    opts["ensure_starter"] = lambda etc_dir: started.append(etc_dir) or {"started": True,
                                                                          "unit": "u"}
    r = call(host, request({"pqc.auto_install": "0.6.0", "pqc.install_deps": True}))
    assert r["ok"], r
    assert r["data"]["pqc_ensure"] == {"started": True, "unit": "u"} and started == [etc]
    c = Config.load(etc / "config.toml")
    assert c.pqc.auto_install == "0.6.0" and c.pqc.install_deps is True
    r = call(host, request({"pqc.auto_install": None}, serial=2))
    assert r["ok"] and "pqc_ensure" not in r["data"] and len(started) == 1
    assert Config.load(etc / "config.toml").pqc.auto_install == ""
