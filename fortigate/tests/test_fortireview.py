"""Tests for fortigate/fortireview.py.

The reviewer is checked against sample configurations written from Fortinet's documentation: one clean (no finding allowed) and
three with planted faults (each planted fault found, nothing else reported). Small inline configurations pin the parser and the
corners of every rule. Hostile, empty and garbled input must not raise.

The module under test is loaded from the path in FORTIREVIEW_PATH when it is set, so run_mutations.py can point the same tests at
a copy with one guard broken and require a red run.
    python -m pytest fortigate/tests -q
"""
from __future__ import annotations

import importlib.util
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
FORTIGATE = HERE.parent
TARGET = Path(os.environ.get("FORTIREVIEW_PATH") or FORTIGATE / "fortireview.py")
SAMPLES = FORTIGATE / "samples"
EXPECTED = json.loads((SAMPLES / "EXPECTED.json").read_text(encoding="utf-8"))

spec = importlib.util.spec_from_file_location("fortireview_under_test", TARGET)
fr = importlib.util.module_from_spec(spec)
sys.modules["fortireview_under_test"] = fr
spec.loader.exec_module(fr)

OBJECTS = """
config system interface
    edit "port2"
        set role wan
        set allowaccess ping
    next
    edit "cameras"
        set allowaccess ping
    next
    edit "office"
        set allowaccess ping
    next
    edit "guest"
        set allowaccess ping
    next
    edit "servers"
        set allowaccess ping
    next
end
config firewall address
    edit "cam-net"
        set subnet 10.10.10.0 255.255.255.0
    next
    edit "cam-host"
        set subnet 10.10.10.11 255.255.255.255
    next
    edit "office-net"
        set subnet 10.10.20.0 255.255.255.0
    next
    edit "recorder"
        set subnet 10.10.40.10 255.255.255.255
    next
end
"""
FINAL_DENY = """
    edit 99
        set name "deny-all"
        set srcintf "any"
        set dstintf "any"
        set action deny
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
"""


def pol(pid, src="office", dst="port2", sa="office-net", da="recorder", svc="HTTPS", action="accept", log="all", extra="", sched="always"):
    return f"""
    edit {pid}
        set name "p{pid}"
        set srcintf {src}
        set dstintf {dst}
        set action {action}
        set srcaddr {sa}
        set dstaddr {da}
        set schedule "{sched}"
        set service {svc}
        set logtraffic {log}
{extra}
    next
"""


def conf(*policies, objects=OBJECTS, tail=FINAL_DENY, extra=""):
    return objects + extra + "config firewall policy\n" + "".join(policies) + tail + "end\n"



def run(text):
    return fr.review_text(text)


def rules(found, rule):
    return [f for f in found if f.rule == rule]


def P(pid, **kw):
    for k in ("src", "dst", "sa", "da", "svc"):
        if k in kw and not kw[k].startswith('"'):
            kw[k] = " ".join(f'"{x}"' for x in kw[k].split())
    for k, d in (("src", "office"), ("dst", "port2"), ("sa", "office-net"), ("da", "recorder"), ("svc", "HTTPS")):
        kw.setdefault(k, f'"{d}"')
    return pol(pid, **kw)


# --- the reader ------------------------------------------------------------------------------------------------------------

def test_tokenize_keeps_quoted_strings_together():
    assert fr.tokenize('set name "cam to rec"') == ["set", "name", "cam to rec"]


def test_tokenize_unbalanced_quote_does_not_raise():
    assert fr.tokenize('set name "oops') == ["set", "name", "oops"]


def test_tokenize_empty_quoted_string_is_a_token():
    assert fr.tokenize('set comments ""') == ["set", "comments", ""]


def test_a_multi_value_setting_is_a_list():
    cfg = fr.parse_config('config firewall policy\n edit 1\n  set srcaddr "a" "b"\n next\nend\n')
    assert cfg.entries("firewall policy")[0].get("srcaddr") == ["a", "b"]


def test_unset_removes_a_setting():
    cfg = fr.parse_config('config firewall policy\n edit 1\n  set comments "x"\n  unset comments\n next\nend\n')
    assert cfg.entries("firewall policy")[0].get("comments") is None


def test_append_adds_values():
    cfg = fr.parse_config('config system zone\n edit z\n  set interface "a"\n  append interface "b"\n next\nend\n')
    assert cfg.entries("system zone")[0].get("interface") == ["a", "b"]


def test_a_nested_config_block_stays_inside_its_entry():
    text = 'config system interface\n edit "p1"\n  config ipv6\n   set ip6-address ::1/128\n  end\n  set vdom "root"\n next\nend\n'
    cfg = fr.parse_config(text)
    e = cfg.entries("system interface")[0]
    assert e.get("vdom") == ["root"] and "ipv6" in e.tables


def test_a_vdom_export_is_read_inside_its_vdom():
    text = 'config vdom\nedit root\nconfig firewall policy\n edit 1\n  set action accept\n next\nend\nnext\nend\n'
    assert len(fr.parse_config(text).entries("firewall policy")) == 1


def test_a_table_without_edit_keeps_settings_directly():
    cfg = fr.parse_config('config system global\n set admin-telnet enable\nend\n')
    assert cfg.single("system global").settings["admin-telnet"] == ["enable"]


def test_a_missing_end_is_noted_not_fatal():
    cfg = fr.parse_config('config system global\n set hostname "x"\n')
    assert any("missing" in n for n in cfg.notes)


def test_an_unknown_line_is_listed_as_unparsed():
    found = run("???\n" + conf(P(1)))
    assert any(f.rule == "FR000" and f.text == "???" for f in found)


def test_comment_header_lines_are_ignored():
    assert not [f for f in run("#config-version=FGVM64-7.4.8\n" + conf(P(1))) if f.rule == "FR000"]


def test_empty_input_gives_no_findings_and_no_error():
    assert run("") == []


def test_oversized_input_is_refused_with_a_note():
    big = "#" + "x" * (fr.MAX_BYTES + 10)
    assert any("larger" in f.message for f in run(big))


def test_a_very_long_line_is_listed_not_parsed():
    assert any(f.rule == "FR000" for f in run("set " + "a" * (fr.MAX_LINE + 5) + "\n" + conf(P(1))))


def test_deeply_nested_config_does_not_raise():
    run("config a\n" * 50 + "end\n" * 50)


@pytest.mark.parametrize("seed", range(30))
def test_random_damage_to_a_real_sample_never_raises(seed):
    rng = random.Random(seed)
    text = list((SAMPLES / "fault-shadow.conf").read_text(encoding="utf-8"))
    for _ in range(rng.randint(1, 40)):
        i = rng.randrange(len(text))
        text[i] = rng.choice(['"', "\n", "\x00", "end", "config ", " ", "set ", "é"])
    run("".join(text))


# --- FR001 any-any accept --------------------------------------------------------------------------------------------------

def test_fr001_flags_any_any_any_accept():
    found = run(conf(P(1, sa="all", da="all", svc="ALL")))
    assert len(rules(found, "FR001")) == 1 and rules(found, "FR001")[0].severity == "high"


def test_fr001_is_critical_from_the_wan_side():
    found = run(conf(P(1, src="port2", dst="office", sa="all", da="all", svc="ALL")))
    assert rules(found, "FR001")[0].severity == "critical"


def test_fr001_is_critical_from_any_interface():
    found = run(conf(P(1, src="any", sa="all", da="all", svc="ALL")))
    assert rules(found, "FR001")[0].severity == "critical"


def test_fr001_treats_a_zero_subnet_object_as_all():
    extra = 'config firewall address\n edit "everything"\n  set subnet 0.0.0.0 0.0.0.0\n next\nend\n'
    found = run(conf(P(1, sa="everything", da="all", svc="ALL"), extra=extra))
    assert rules(found, "FR001")


def test_fr001_sees_all_through_a_group():
    extra = 'config firewall addrgrp\n edit "g"\n  set member "cam-net" "all"\n next\nend\n'
    found = run(conf(P(1, sa="g", da="all", svc="ALL"), extra=extra))
    assert rules(found, "FR001")


def test_fr001_sees_ALL_through_a_service_group():
    extra = 'config firewall service group\n edit "sg"\n  set member "ALL"\n next\nend\n'
    found = run(conf(P(1, sa="all", da="all", svc="sg"), extra=extra))
    assert rules(found, "FR001")


def test_fr001_ignores_a_named_service():
    assert not rules(run(conf(P(1, sa="all", da="all", svc="HTTPS"))), "FR001")


def test_fr001_ignores_a_deny():
    assert not rules(run(conf(P(1, sa="all", da="all", svc="ALL", action="deny"))), "FR001")


def test_fr001_ignores_a_disabled_policy():
    assert not rules(run(conf(P(1, sa="all", da="all", svc="ALL", extra="        set status disable"))), "FR001")


def test_fr001_ignores_a_negated_source():
    assert not rules(run(conf(P(1, sa="all", da="all", svc="ALL", extra="        set srcaddr-negate enable"))), "FR001")


# --- FR002 logging ---------------------------------------------------------------------------------------------------------

def test_fr002_flags_logging_disabled():
    assert rules(run(conf(P(1, log="disable"))), "FR002")[0].severity == "medium"


def test_fr002_flags_utm_logging_without_a_profile_on_an_accept():
    found = run(conf(P(1, log="utm")))
    assert rules(found, "FR002")[0].severity == "low"


def test_fr002_accepts_utm_logging_with_a_profile():
    assert not rules(run(conf(P(1, log="utm", extra='        set av-profile "default"'))), "FR002")


def test_fr002_accepts_log_all():
    assert not rules(run(conf(P(1, log="all"))), "FR002")


def test_fr002_ignores_a_disabled_policy():
    assert not rules(run(conf(P(1, log="disable", extra="        set status disable"))), "FR002")


def test_fr002_flags_a_deny_that_does_not_log():
    assert rules(run(conf(P(1, action="deny", log="disable"))), "FR002")


# --- FR003 final deny ------------------------------------------------------------------------------------------------------

def test_fr003_passes_with_a_logged_final_deny():
    assert not rules(run(conf(P(1))), "FR003")


def test_fr003_flags_a_missing_final_deny():
    assert rules(run(conf(P(1), tail="")), "FR003")


def test_fr003_flags_a_final_deny_that_does_not_log():
    assert rules(run(conf(P(1), tail=FINAL_DENY.replace("logtraffic all", "logtraffic disable"))), "FR003")


def test_fr003_flags_a_final_deny_narrower_than_everything():
    assert rules(run(conf(P(1), tail=FINAL_DENY.replace('"ALL"', '"HTTPS"'))), "FR003")


def test_fr003_flags_a_final_policy_that_accepts():
    assert rules(run(conf(P(1), tail=FINAL_DENY.replace("action deny", "action accept"))), "FR003")


def test_fr003_is_silent_when_there_are_no_policies():
    assert not rules(run(OBJECTS), "FR003")


# --- FR004 shadowing -------------------------------------------------------------------------------------------------------

def test_fr004_an_accept_above_shadows_a_deny():
    found = run(conf(P(1, da="all", svc="ALL"), P(2, action="deny")))
    f = rules(found, "FR004")
    assert len(f) == 1 and f[0].severity == "high" and "policy 1" in f[0].message


def test_fr004_a_deny_above_shadows_an_accept():
    found = run(conf(P(1, da="all", svc="ALL", action="deny"), P(2)))
    assert rules(found, "FR004")[0].severity == "medium"


def test_fr004_two_accepts_are_redundant_low():
    found = run(conf(P(1, da="all", svc="ALL"), P(2)))
    assert rules(found, "FR004")[0].severity == "low"


def test_fr004_a_narrow_policy_above_a_broad_one_is_fine():
    assert not rules(run(conf(P(1), P(2, da="all", svc="ALL"))), "FR004")


def test_fr004_different_schedule_does_not_shadow():
    sched = 'config firewall schedule recurring\n edit "hours"\n  set start 06:00\n  set end 23:00\n next\nend\n'
    found = run(conf(P(1, sched="hours", da="all", svc="ALL"), P(2), extra=sched))
    assert not rules(found, "FR004")


def test_fr004_always_covers_a_named_schedule():
    sched = 'config firewall schedule recurring\n edit "hours"\n  set start 06:00\n  set end 23:00\n next\nend\n'
    found = run(conf(P(1, da="all", svc="ALL"), P(2, sched="hours"), extra=sched))
    assert rules(found, "FR004")


def test_fr004_a_subnet_covers_a_host_inside_it():
    found = run(conf(P(1, sa="cam-net", src="cameras", da="all", svc="ALL"), P(2, sa="cam-host", src="cameras")))
    assert rules(found, "FR004")


def test_fr004_a_host_does_not_cover_its_subnet():
    found = run(conf(P(1, sa="cam-host", src="cameras", da="all", svc="ALL"), P(2, sa="cam-net", src="cameras")))
    assert not rules(found, "FR004")


def test_fr004_an_ip_range_is_covered_by_a_subnet():
    extra = 'config firewall address\n edit "r"\n  set type iprange\n  set start-ip 10.10.20.5\n  set end-ip 10.10.20.9\n next\nend\n'
    found = run(conf(P(1, da="all", svc="ALL"), P(2, sa="r"), extra=extra))
    assert rules(found, "FR004")


def test_fr004_an_interface_in_a_zone_is_covered_by_the_zone():
    zone = 'config system zone\n edit "inside"\n  set interface "office" "servers"\n next\nend\n'
    found = run(conf(P(1, src="inside", da="all", svc="ALL"), P(2, src="office"), extra=zone))
    assert rules(found, "FR004")


def test_fr004_any_interface_covers_a_named_one():
    found = run(conf(P(1, src="any", dst="any", da="all", svc="ALL"), P(2)))
    assert rules(found, "FR004")


def test_fr004_a_service_group_covers_its_member():
    extra = 'config firewall service group\n edit "web"\n  set member "HTTP" "HTTPS"\n next\nend\n'
    found = run(conf(P(1, da="all", svc="web"), P(2, svc="HTTPS"), extra=extra))
    assert rules(found, "FR004")


def test_fr004_a_disabled_policy_above_shadows_nothing():
    found = run(conf(P(1, da="all", svc="ALL", extra="        set status disable"), P(2)))
    assert not rules(found, "FR004")


def test_fr004_a_negated_policy_is_not_compared():
    found = run(conf(P(1, da="all", svc="ALL", extra="        set dstaddr-negate enable"), P(2)))
    assert not rules(found, "FR004")


def test_fr004_a_different_source_interface_is_not_shadowed():
    found = run(conf(P(1, src="guest", da="all", svc="ALL"), P(2, src="office")))
    assert not rules(found, "FR004")


def test_fr004_reports_each_shadowed_policy_once():
    found = run(conf(P(1, da="all", svc="ALL"), P(2), P(3)))
    assert len(rules(found, "FR004")) == 2


# --- FR005 http and telnet -------------------------------------------------------------------------------------------------

def test_fr005_flags_http_in_allowaccess():
    text = OBJECTS.replace('edit "guest"\n        set allowaccess ping', 'edit "guest"\n        set allowaccess ping http')
    assert rules(run(conf(P(1), objects=text)), "FR005")


def test_fr005_flags_telnet_in_allowaccess():
    text = OBJECTS.replace('edit "guest"\n        set allowaccess ping', 'edit "guest"\n        set allowaccess ping telnet')
    assert rules(run(conf(P(1), objects=text)), "FR005")


def test_fr005_does_not_flag_https_as_http():
    text = OBJECTS.replace('edit "guest"\n        set allowaccess ping', 'edit "guest"\n        set allowaccess ping https ssh')
    assert not rules(run(conf(P(1), objects=text)), "FR005")


def test_fr005_flags_global_admin_telnet():
    assert rules(run(conf(P(1), extra="config system global\n set admin-telnet enable\nend\n")), "FR005")


def test_fr005_passes_when_admin_telnet_is_disabled():
    assert not rules(run(conf(P(1), extra="config system global\n set admin-telnet disable\nend\n")), "FR005")


# --- FR006 trusted hosts ---------------------------------------------------------------------------------------------------

ADMIN_NO_TRUST = 'config system admin\n edit "bob"\n  set accprofile "super_admin"\n next\nend\n'


def test_fr006_flags_an_admin_with_no_trusted_host():
    assert rules(run(conf(P(1), extra=ADMIN_NO_TRUST)), "FR006")


def test_fr006_flags_an_open_trusted_host():
    x = ADMIN_NO_TRUST.replace("next", "  set trusthost1 0.0.0.0 0.0.0.0\n next")
    assert rules(run(conf(P(1), extra=x)), "FR006")


def test_fr006_passes_a_limited_trusted_host():
    x = ADMIN_NO_TRUST.replace("next", "  set trusthost1 10.0.2.0 255.255.255.0\n next")
    assert not rules(run(conf(P(1), extra=x)), "FR006")


def test_fr006_reads_a_later_trusthost_slot():
    x = ADMIN_NO_TRUST.replace("next", "  set trusthost3 10.0.2.0 255.255.255.0\n next")
    assert not rules(run(conf(P(1), extra=x)), "FR006")


# --- FR007 management on the WAN -------------------------------------------------------------------------------------------

def test_fr007_flags_ssh_on_a_wan_role_interface():
    text = OBJECTS.replace('set role wan\n        set allowaccess ping', 'set role wan\n        set allowaccess ping ssh')
    assert rules(run(conf(P(1), objects=text)), "FR007")


def test_fr007_ping_alone_on_the_wan_is_fine():
    assert not rules(run(conf(P(1))), "FR007")


def test_fr007_a_lan_interface_with_ssh_is_not_a_wan_finding():
    text = OBJECTS.replace('edit "guest"\n        set allowaccess ping', 'edit "guest"\n        set allowaccess ping ssh')
    assert not rules(run(conf(P(1), objects=text)), "FR007")


def test_fr007_recognises_a_wan_by_name():
    text = 'config system interface\n edit "wan1"\n  set allowaccess https\n next\nend\n'
    assert rules(run(conf(P(1), objects=text)), "FR007")


# --- FR008 SNMP -------------------------------------------------------------------------------------------------------------

def test_fr008_flags_the_public_community():
    assert rules(run(conf(P(1), extra='config system snmp community\n edit 1\n  set name "public"\n next\nend\n')), "FR008")


def test_fr008_passes_a_random_community():
    assert not rules(run(conf(P(1), extra='config system snmp community\n edit 1\n  set name "k3j9x-long"\n next\nend\n')), "FR008")


# --- FR009 to FR014 ----------------------------------------------------------------------------------------------------------

def test_fr009_flags_a_disabled_policy():
    assert rules(run(conf(P(1, extra="        set status disable"))), "FR009")


def test_fr010_flags_a_zero_object_under_another_name():
    extra = 'config firewall address\n edit "everything"\n  set subnet 0.0.0.0 0.0.0.0\n next\nend\n'
    assert rules(run(conf(P(1), extra=extra)), "FR010")


def test_fr010_does_not_flag_a_real_subnet():
    assert not rules(run(conf(P(1))), "FR010")


def test_fr011_flags_service_all_between_named_hosts():
    assert rules(run(conf(P(1, svc="ALL"))), "FR011")


def test_fr011_leaves_any_any_to_fr001():
    found = run(conf(P(1, sa="all", da="all", svc="ALL")))
    assert rules(found, "FR001") and not rules(found, "FR011")


def test_fr012_flags_an_unused_address():
    assert any("cam-net" in f.message for f in rules(run(conf(P(1))), "FR012"))


def test_fr012_counts_a_group_member_as_used():
    extra = 'config firewall addrgrp\n edit "g"\n  set member "cam-net"\n next\nend\n'
    found = run(conf(P(1, sa="g"), extra=extra))
    assert not any("cam-net" in f.message for f in rules(found, "FR012"))


def test_fr013_flags_an_undefined_address():
    assert rules(run(conf(P(1, sa="nope"))), "FR013")


def test_fr013_accepts_all_and_defined_names():
    assert not rules(run(conf(P(1, sa="all", da="recorder"))), "FR013")


def test_fr014_flags_a_long_admin_timeout():
    assert rules(run(conf(P(1), extra="config system global\n set admintimeout 120\nend\n")), "FR014")


def test_fr014_passes_a_short_admin_timeout():
    assert not rules(run(conf(P(1), extra="config system global\n set admintimeout 10\nend\n")), "FR014")


def test_fr014_flags_strong_crypto_disabled():
    assert rules(run(conf(P(1), extra="config system global\n set strong-crypto disable\nend\n")), "FR014")


def test_fr014_survives_a_non_numeric_timeout():
    run(conf(P(1), extra="config system global\n set admintimeout soon\nend\n"))


# --- samples and the command line ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_sample_gives_exactly_the_expected_findings(name):
    found = fr.review_file(SAMPLES / name)
    assert sorted([f.rule, f.line] for f in found) == EXPECTED[name]


def test_the_clean_sample_has_no_finding_at_all():
    assert fr.review_file(SAMPLES / "clean-edge.conf") == []


def test_every_rule_fires_somewhere_in_the_samples():
    seen = {f.rule for n in EXPECTED for f in fr.review_file(SAMPLES / n)}
    assert {f"FR{n:03d}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 14)} <= seen


def test_every_finding_carries_a_fix_and_a_line():
    for n in EXPECTED:
        for f in fr.review_file(SAMPLES / n):
            assert f.fix and f.line > 0 and f.severity in fr.SEVERITIES


def test_the_rule_list_has_fourteen_functions():
    assert len(fr.RULES) == 14 and [r.__name__ for r in fr.RULES] == [f"check_FR{n:03d}" for n in range(1, 15)]


def run_cli(*args):
    return subprocess.run([sys.executable, str(TARGET), *args], capture_output=True, text=True, encoding="utf-8", timeout=60)


def test_cli_exits_one_on_a_finding_and_zero_on_a_clean_file():
    assert run_cli(str(SAMPLES / "fault-mgmt.conf")).returncode == 1
    assert run_cli(str(SAMPLES / "clean-edge.conf")).returncode == 0


def test_cli_fail_on_critical_ignores_lower_findings():
    assert run_cli(str(SAMPLES / "fault-shadow.conf"), "--fail-on", "critical").returncode == 0


def test_cli_json_output_parses():
    out = run_cli(str(SAMPLES / "fault-any-any.conf"), "--format", "json")
    data = json.loads(out.stdout)
    assert any(f["rule"] == "FR001" for f in data[str(SAMPLES / "fault-any-any.conf")])


def test_fr004_a_negated_later_policy_is_not_compared():
    found = run(conf(P(1, da="all", svc="ALL"), P(2, extra="        set srcaddr-negate enable")))
    assert not [f for f in rules(found, "FR004") if "policy 2" in f.message]


def test_an_end_with_no_next_closes_the_entry_and_the_table():
    text = 'config system interface\n edit "a"\n  set role wan\nend\nconfig firewall policy\n edit 1\n  set action accept\n next\nend\n'
    assert len(fr.parse_config(text).entries("firewall policy")) == 1
