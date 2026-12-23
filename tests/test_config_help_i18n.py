# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#436: config.schema help in ja / de."""

import json
import re

import pytest

from kevward import config_help_i18n as h
from kevward import ssh_gate as g
from kevward.reporting.i18n import SUPPORTED

# What must survive translation verbatim: `code`, "values", [lists], #issues,
# {"json": ...}, and dates.
KEEP = re.compile(r'`[^`]+`|"[^"]*"|\[[^\]]*\]|#\d+|\{.*\}|\d{4}-\d\d-\d\d')


def english_helps():
    return {k["help"] for k in g.schema()["keys"] if k["help"]}


@pytest.mark.parametrize("lang", [x for x in SUPPORTED if x != "en"])
def test_every_help_is_translated(lang):
    """A new key (or a changed comment in config.py) needs its translation here."""
    missing = sorted(english_helps() - set(h.CATALOGS[lang]))
    assert not missing, f"config.schema help missing in {lang}: {missing}"


@pytest.mark.parametrize("lang", [x for x in SUPPORTED if x != "en"])
def test_no_stale_translations(lang):
    stale = sorted(set(h.CATALOGS[lang]) - english_helps())
    assert not stale, f"translations for help text that no longer exists: {stale}"


@pytest.mark.parametrize("lang", [x for x in SUPPORTED if x != "en"])
def test_names_values_and_issues_kept(lang):
    for en, tr in h.CATALOGS[lang].items():
        for tok in KEEP.findall(en):
            assert tok in tr, (lang, tok, tr)


def test_schema_lang_translates_help_only():
    en = {k["key"]: k for k in g.schema()["keys"]}
    ja = {k["key"]: k for k in g.schema("ja")["keys"]}
    assert en.keys() == ja.keys()
    for key, k in en.items():
        assert {f: v for f, v in k.items() if f != "help"} == \
            {f: v for f, v in ja[key].items() if f != "help"}
    assert ja["report.lang"]["help"].startswith("レポートの枠")
    assert g.schema("en") == g.schema()


def test_untranslated_falls_back_to_english():
    assert h.translate("Some new help.", "ja") == "Some new help."


def test_gate_op_lang(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(f'report_dir = "{tmp_path}"\n[ssh_gate]\nenabled = true\n')

    def call(args):
        req = json.dumps({"op": "config.schema", "args": args}).encode()
        return g.handle(req, "read", path=path, changes_file=tmp_path / "c.jsonl",
                        client="203.0.113.5")

    keys = {k["key"]: k for k in call({"lang": "de"})["data"]["keys"]}
    assert keys["report.lang"]["help"].startswith("Sprache des Berichtsrahmens")
    r = call({"lang": "fr"})
    assert not r["ok"] and r["code"] == "bad_request"
