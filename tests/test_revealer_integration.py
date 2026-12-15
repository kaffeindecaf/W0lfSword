import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_worse_query_engine_wiring():
    makefile = (ROOT / "Makefile").read_text()
    engine = (ROOT / "scripts" / "build_libengine.sh").read_text()
    for text in (makefile, engine):
        assert "kexploit/worse_query_escape.m" in text
        assert "kexploit/worse_query_policy.c" in text
    tweak = (ROOT / "TweakExploit.m").read_text()
    assert '#include "kexploit/worse_query_escape.h"' in tweak
    assert "worse_query_probe(WORSE_QUERY_DEFAULT_GROUP)" in tweak


def test_worse_query_hub_probe_and_entitlement():
    controller = (ROOT / "pocs" / "hub_shell" / "HubController.m").read_text()
    assert '#import "kexploit/worse_query_escape.h"' in controller
    assert "worse_query_probe(WORSE_QUERY_DEFAULT_GROUP)" in controller
    assert "worse_query_group_available" in controller
    header = (ROOT / "kexploit" / "worse_query_escape.h").read_text()
    assert '"group.com.kaffeindecaf.w0lfsword"' in header
    script = (ROOT / "scripts" / "build_hub_ipa.sh").read_text()
    assert "com.apple.security.application-groups" in script
    assert "group.com.kaffeindecaf.w0lfsword" in script


def test_airlift_port_files_and_gate_override():
    assert (ROOT / "scripts" / "airlift_poc.py").is_file()
    host = (ROOT / "pocs" / "airlift" / "host.m").read_text()
    assert "AIRLIFT_ALLOW_UNTESTED_BUILD" in host
    assert "24A437" in host
    makefile = (ROOT / "pocs" / "airlift" / "Makefile").read_text()
    assert "AirTrafficHost" in makefile
    cli = (ROOT / "W0lfSword").read_text()
    assert '"airlift|' in cli
    assert "cmd_airlift" in cli
    assert "airlift)" in cli


def test_lightshield_catalog_and_template():
    catalog = json.loads((ROOT / "tweaks" / "catalog.json").read_text())
    row = next((t for t in catalog["tweaks"] if t["id"] == "lightshield"), None)
    assert row is not None
    assert row["status"] == "available"
    assert row["substrate_target"] == "com.apple.WebKit"
    template = (ROOT / "tweaks" / row["dylib_template"]).read_text()
    assert "%hook _WKProcessPoolConfiguration" in template
    assert "setJITEnabled" in template
    assert "CFPreferencesCopyAppValue" in template


def test_authd_nday_poc_and_cve_rows():
    for name in ("poc_authd_ruleskip.c", "poc.sh", "README.md"):
        assert (ROOT / "pocs" / "authd_nday" / name).is_file()
    tsv = (ROOT / "research" / "cve_catalog.tsv").read_text()
    for row_id in ("worse_query", "airlift", "CVE-2026-112430"):
        assert f"\n{row_id}\t" in tsv
    doc = (ROOT / "research" / "revealer_projects.md").read_text()
    for row_id in ("worse_query", "airlift", "CVE-2026-112430"):
        assert row_id in doc


def test_serotonin_reference_port_present():
    assert (ROOT / "pocs" / "serotonin" / "README.md").is_file()
    src = (ROOT / "pocs" / "serotonin" / "launchd_namecache_swap.c").read_text()
    assert "serotonin_switch_sys_bin" in src
    assert "off_namecache_nc_vp" in src


def test_cli_matrix_and_selector_include_worse_query():
    cli = (ROOT / "W0lfSword").read_text()
    assert "|worse_query|" in cli
    assert 'chain_candidate B worse_query' in cli
    assert "|airlift|" in cli
