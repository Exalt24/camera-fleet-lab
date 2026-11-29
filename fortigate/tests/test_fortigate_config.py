"""Tests for fortigate/lab/fortigate_config.py against an in-memory stand-in for the FortiOS CLI.

The stand-in stores `set` lines per table and entry, answers `show full-configuration <table>` in FortiOS text, can reject chosen
entries, and counts what was sent. It is written from the CLI reference, so these tests prove the applier's own logic (read first,
send only the difference, read back, report a refusal, change nothing on a second run), not FortiOS's behaviour. The property test
runs that over many seeded starting states with refusals.
"""
from __future__ import annotations

import importlib.util
import os
import random
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
FORTIGATE = HERE.parent
sys.path.insert(0, str(FORTIGATE))
TARGET = Path(os.environ.get("FORTIGATE_CONFIG_PATH") or FORTIGATE / "lab" / "fortigate_config.py")
spec = importlib.util.spec_from_file_location("fortigate_config_under_test", TARGET)
fc = importlib.util.module_from_spec(spec)
sys.modules["fortigate_config_under_test"] = fc
spec.loader.exec_module(fc)
import fortireview  # noqa: E402


class StandInFortiOS:
    def __init__(self, preset=None, reject=(), silent=()):
        self.tables: dict = {}
        self.reject = set(reject)
        self.silent = set(silent)      # entries the device accepts without error and does not store
        self.sent: list = []
        self.shows = 0
        for path, name, settings in preset or []:
            self.tables.setdefault(path, {})[name] = {k: list(v) for k, v in settings.items()}

    def run(self, text: str) -> str:
        text = text.strip()
        if text.startswith("show full-configuration "):
            self.shows += 1
            return self._show(text[len("show full-configuration "):].strip())
        cfg = fortireview.parse_config(text)
        out = ""
        for path, table in list(cfg.root.settings["__tables__"].items()):
            self.sent.append((path, [e.name for e in table.entries] or [None]))
            entries = table.entries or []
            if not entries and table.settings:
                self.tables.setdefault(path, {}).setdefault(None, {}).update({k: list(v) for k, v in table.settings.items()})
            for e in entries:
                if (path, e.name) in self.reject:
                    out += "Command fail. Return code -651\n"
                    continue
                if (path, e.name) in self.silent:
                    continue
                tgt = self.tables.setdefault(path, {}).setdefault(e.name, {})
                for k, v in e.settings.items():
                    tgt[k] = ["ENC", "x"] if k == "password" else list(v)
        return out or "lab-fgt # "

    def _show(self, path: str) -> str:
        t = self.tables.get(path)
        if not t:
            return ""
        lines = [f"config {path}"]
        for name, s in t.items():
            if name is None:
                lines += [f"    set {k} " + " ".join(f'"{x}"' for x in v) for k, v in s.items()]
                continue
            lines.append(f'    edit "{name}"' if not str(name).isdigit() else f"    edit {name}")
            lines += [f"        set {k} " + " ".join(f'"{x}"' for x in v) for k, v in s.items()]
            lines.append("    next")
        lines.append("end")
        return "\n".join(lines)


def quiet(*a, **k):
    pass


def test_render_quotes_names_and_leaves_numbers_bare():
    text = fc.render_entry("firewall policy", "1", {"srcintf": ["cameras"], "action": ["accept"], "logtraffic": ["all"]})
    assert 'set srcintf "cameras"' in text and "set action accept" in text and "edit 1" in text


def test_render_all_is_valid_for_the_reviewer_reader():
    cfg = fortireview.parse_config(fc.render_all())
    assert len(cfg.entries("firewall policy")) == 5 and not cfg.unparsed


def test_a_first_run_changes_every_entry_and_a_second_run_changes_none():
    dev = StandInFortiOS()
    first = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert first["changed"] == len(fc.DESIRED) and first["failed"] == []
    sent_before = len(dev.sent)
    second = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert second == {"changed": 0, "unchanged": len(fc.DESIRED), "failed": []}
    assert len(dev.sent) == sent_before


def test_the_second_run_sends_nothing_at_all():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    dev.sent.clear()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert dev.sent == []


def test_only_the_drifted_entry_is_resent():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    dev.tables["firewall policy"]["3"]["nat"] = ["disable"]
    dev.sent.clear()
    res = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert res["changed"] == 1 and dev.sent == [("firewall policy", ["3"])]
    assert dev.tables["firewall policy"]["3"]["nat"] == ["enable"]


def test_a_refused_entry_is_reported_with_its_table_and_name():
    dev = StandInFortiOS(reject={("firewall policy", "5")})
    res = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert [f["entry"] for f in res["failed"]] == ["5"] and res["failed"][0]["table"] == "firewall policy"


def test_an_entry_the_device_accepts_but_does_not_keep_is_caught_by_the_readback():
    dev = StandInFortiOS(silent={("firewall policy", "2")})
    res = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert [f["entry"] for f in res["failed"]] == ["2"] and "fail" not in res["failed"][0]["output"].lower()


def test_a_refused_entry_does_not_stop_the_others():
    dev = StandInFortiOS(reject={("firewall address", "recorder")})
    res = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert res["changed"] == len(fc.DESIRED) - 1


def test_multi_value_settings_compare_without_regard_to_order():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    dev.tables["firewall service group"]["web-basic"]["member"] = ["PING", "DNS", "HTTPS", "HTTP"]
    assert fc.apply(dev, secrets={"password": "x"}, log=quiet)["changed"] == 0


def test_a_missing_key_counts_as_a_difference():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    del dev.tables["firewall policy"]["1"]["logtraffic"]
    assert fc.apply(dev, secrets={"password": "x"}, log=quiet)["changed"] == 1


def test_a_write_only_password_is_not_compared_and_not_sent_again():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "first"}, log=quiet)
    dev.sent.clear()
    fc.apply(dev, secrets={"password": "second"}, log=quiet)
    assert dev.sent == []


def test_the_password_value_never_appears_in_the_log():
    dev = StandInFortiOS()
    lines = []
    fc.apply(dev, secrets={"password": "S3cretValue"}, log=lines.append)
    assert not any("S3cretValue" in ln for ln in lines)


def test_a_singleton_table_is_read_and_compared():
    dev = StandInFortiOS(preset=[("system global", None, {"hostname": ["lab-fgt"], "admintimeout": ["10"], "admin-telnet": ["disable"], "strong-crypto": ["enable"]})])
    res = fc.apply(dev, desired=[d for d in fc.DESIRED if d[0] == "system global"], log=quiet)
    assert res == {"changed": 0, "unchanged": 1, "failed": []}


def test_the_lab_config_passes_its_own_reviewer_once_applied():
    dev = StandInFortiOS()
    fc.apply(dev, secrets={"password": "x"}, log=quiet)
    text = "".join(dev._show(p) + "\n" for p in dev.tables)
    # the policy list and objects are the clean sample's; only the interface list differs from the saved file
    found = [f for f in fortireview.review_text(text) if f.rule in ("FR001", "FR002", "FR003", "FR004", "FR011", "FR013")]
    assert found == []


def test_the_desired_policies_end_with_an_explicit_logged_deny():
    last = [d for d in fc.DESIRED if d[0] == "firewall policy"][-1][2]
    assert last["action"] == ["deny"] and last["logtraffic"] == ["all"] and last["srcaddr"] == ["all"]


def test_every_accept_policy_logs_and_outbound_ones_use_source_nat():
    for path, name, s in fc.DESIRED:
        if path == "firewall policy" and s["action"] == ["accept"]:
            assert s["logtraffic"] == ["all"]
            if s["dstintf"] == ["port2"]:
                assert s["nat"] == ["enable"]


def test_the_desired_auditor_profile_is_read_only():
    prof = [d for d in fc.DESIRED if d[0] == "system accprofile"][0][2]
    assert prof and all(v == ["read"] for v in prof.values())


@pytest.mark.parametrize("seed", range(40))
def test_property_apply_converges_and_a_rerun_changes_nothing(seed):
    rng = random.Random(seed)
    preset = []
    for path, name, s in fc.DESIRED:
        r = rng.random()
        if r < 0.3:
            preset.append((path, name, s))                                   # already correct
        elif r < 0.5:
            drift = {k: (["wrong"] if rng.random() < 0.5 else v) for k, v in s.items()}
            preset.append((path, name, drift))                               # present but drifted
    refuse = {(p, n) for p, n, _ in fc.DESIRED if rng.random() < 0.1 and p != "system global"}
    dev = StandInFortiOS(preset=preset, reject=refuse)
    first = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert first["changed"] + first["unchanged"] + len(first["failed"]) == len(fc.DESIRED)
    refused_and_needed = {(f["table"], f["entry"]) for f in first["failed"]}
    assert refused_and_needed <= refuse
    dev.reject = set()
    dev.sent.clear()
    second = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert second["failed"] == []
    third = fc.apply(dev, secrets={"password": "x"}, log=quiet)
    assert third["changed"] == 0 and third["failed"] == []
    for path, name, s in fc.DESIRED:
        have = dev.tables[path][name]
        for k, v in s.items():
            if k != "password":
                assert sorted(have[k]) == sorted(v), (path, name, k)
