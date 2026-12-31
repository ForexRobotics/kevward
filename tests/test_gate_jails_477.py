# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""ssh-gate ops for fail2ban jails (#477)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from kevward import jails as jl
from kevward import ssh_gate as g

FACTS = {"services": {"nginx": True, "apache2": False, "postfix": True, "fail2ban": True},
         "logs": [jl.NGINX_ERR, jl.NGINX_ACC, jl.MAIL_LOG, jl.F2B_LOG],
         "nginx_auth_basic": False, "php": True}

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)
BASE = "[ssh_gate]\nenabled = true\n"


@pytest.fixture
def env(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(BASE)
    applied = []

    def planner(cfg):
        return jl.plan(list(cfg.fail2ban.jails), FACTS, {}, {})

    def applier(lines):
        applied.append([p.jail for p in lines if p.state == "enable"])
        return {"written": applied[-1], "removed": [], "errors": []}

    return {"path": path, "changes": tmp_path / "changes.jsonl", "applied": applied,
            "opts": {"planner": planner, "applier": applier}}


def call(env, req, role="operate"):
    return g.handle(json.dumps(req).encode(), role, path=env["path"],
                    changes_file=env["changes"], client="203.0.113.5", now=NOW,
                    op_opts=env["opts"])


def test_plan_is_read(env):
    r = call(env, {"op": "jails.plan"}, role="read")
    assert r["ok"] and r["data"]["jails"] == ["sshd", "recidive"]
    st = {x["jail"]: x["state"] for x in r["data"]["plan"]}
    assert st["recidive"] == "enable" and st["postfix"] == "available"
    assert "host only" in r["data"]["disable"]


def test_apply_and_enable_need_operate(env):
    assert call(env, {"op": "jails.apply"}, role="read")["code"] == "forbidden"
    assert call(env, {"op": "jails.enable", "args": {"jails": ["postfix"]}},
                role="read")["code"] == "forbidden"
    assert call(env, {"op": "jails.disable", "args": {"jails": ["postfix"]}})["ok"] is False


def test_apply(env):
    r = call(env, {"op": "jails.apply"})
    assert r["ok"] and r["data"]["written"] == ["recidive"]
    rec = json.loads(env["changes"].read_text().splitlines()[-1])
    assert rec["kind"] == "jails.apply" and rec["client"] == "203.0.113.5"


def test_enable_adds_and_applies(env):
    r = call(env, {"op": "jails.enable", "args": {"jails": ["postfix", "nginx-botsearch"]}})
    assert r["ok"], r
    text = env["path"].read_text()
    assert "postfix" in text and "nginx-botsearch" in text and "enabled = true" in text
    assert set(env["applied"][-1]) >= {"recidive", "postfix", "nginx-botsearch"}
    rec = json.loads(env["changes"].read_text().splitlines()[-1])
    assert rec["kind"] == "jails.enable" and rec["enable"] == ["postfix", "nginx-botsearch"]


def test_enable_refuses(env):
    for jails, word in ((["sshd"], "manages"), (["made-up"], "manages"),
                        (["apache-noscript"], "does not fit"), ([], "non-empty"),
                        ("postfix", "non-empty")):
        r = call(env, {"op": "jails.enable", "args": {"jails": jails}})
        assert r["code"] == "bad_request" and word in r["error"], (jails, r)
    assert env["path"].read_text() == BASE and not env["applied"]


def test_jails_not_writable_by_config_set(env):
    raw = env["path"].read_bytes()
    import hashlib

    r = call(env, {"op": "config.set", "args": {
        "set": {"fail2ban.jails": ["sshd"]},
        "expect_sha256": hashlib.sha256(raw).hexdigest()}})
    assert r["code"] == "forbidden"
