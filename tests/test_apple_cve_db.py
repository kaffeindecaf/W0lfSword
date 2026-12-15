import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "apple_cve_db.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("apple_cve_db", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


db = _load_module()


ROOT_README = """# Apple CVE List
* data source: https://support.apple.com/en-us/HT201222

## ITW
| Index | CVE ID | Module             |
|:-----:|:------:|:------------------ |
| 1 | CVE-2024-0001 | Kernel |
"""

README_2024 = """# Apple CVE 2024
* data source: https://support.apple.com/en-us/HT201222

## ITW
| Index | CVE ID | Module             |
|:-----:|:------:|:------------------ |
| 1 | CVE-2024-0002 | WebKit |
"""

README_2025 = """# Apple CVE 2025
* data source: https://support.apple.com/en-us/HT201222

## ITW
| Index | CVE ID | Module             |
|:-----:|:------:|:------------------ |
| 1 | CVE-2025-0001 | ImageIO |
"""


ROWS_2024 = [
    {
        "id": "CVE-2024-0001",
        "available": ["macOS Sonoma", "iOS 17"],
        "bugzilla": "12345",
        "credit": "Alice",
        "description": "memory corruption in kernel",
        "impact": "attacker may execute code",
        "links": ["https://support.apple.com/en-us/111111"],
        "module": "Kernel",
        "rsr": "",
        "update": "January 15, 2024",
    },
    {
        "id": "CVE-2024-0001",
        "available": ["macOS Sonoma"],
        "bugzilla": "12345",
        "credit": "Alice",
        "description": "DUPLICATE SHOULD BE DROPPED",
        "impact": "attacker may execute code",
        "links": ["https://support.apple.com/en-us/111111"],
        "module": "Kernel",
        "rsr": "",
        "update": "January 15, 2024",
    },
    {
        "id": "CVE-2024-0001",
        "available": ["macOS Ventura"],
        "bugzilla": "12345",
        "credit": "Alice",
        "description": "memory corruption in kernel",
        "impact": "attacker may execute code",
        "links": ["https://support.apple.com/en-us/111112"],
        "module": "Kernel",
        "rsr": "",
        "update": "February 2, 2024",
    },
    {
        "id": "CVE-2024-0002",
        "available": ["iOS 17"],
        "credit": "Bob",
        "description": "web content issue",
        "impact": "arbitrary code execution",
        "links": [
            "https://support.apple.com/en-us/222222",
            "https://support.apple.com/en-us/222223",
        ],
        "module": "WebKit",
        "rsr": "",
        "update": "",
    },
    {
        "id": "CVE-2024-0003",
        "available": ["iOS 17.4"],
        "credit": "Carol",
        "description": "private browsing issue",
        "impact": "history leak",
        "links": ["https://support.apple.com/en-us/333333"],
        "module": "Safari",
        "rsr": "RSR 2024-001",
        "update": "March 5, 2024",
    },
    {
        "id": "CVE-2024-0004",
        "available": ["iOS 17"],
        "bugzilla": "99999",
        "credit": "Dave",
        "description": "other kernel issue",
        "impact": "unspecified",
        "links": ["https://support.apple.com/en-us/444444"],
        "module": "Kernel",
        "rsr": "",
        "update": "",
    },
]

ROWS_2025 = [
    {
        "id": "CVE-2025-0001",
        "available": ["macOS Sequoia"],
        "credit": "Eve",
        "description": "image parsing overflow",
        "impact": "arbitrary code execution",
        "links": ["https://support.apple.com/en-us/555555"],
        "module": "ImageIO",
        "rsr": "",
        "update": "July 27, 2025",
    },
    {
        "id": "CVE-2025-0001",
        "available": ["macOS Sequoia"],
        "credit": "Eve",
        "description": "duplicate",
        "impact": "arbitrary code execution",
        "links": ["https://support.apple.com/en-us/555555"],
        "module": "ImageIO",
        "rsr": "",
        "update": "July 27, 2025",
    },
    {
        "id": "CVE-2025-0002",
        "available": ["macOS Sonoma"],
        "credit": "Frank",
        "description": "webkit type confusion",
        "impact": "code execution",
        "links": ["https://support.apple.com/en-us/666666"],
        "module": "WebKit",
        "rsr": "",
        "update": "August 1, 2025",
    },
]

CATALOG = """# W0lfSword CVE catalog
CVE-2024-0001\tkernel R/W\tComponent A\t17.4\tLIVE\tkernel
CVE-2025-0001\tkernel write\tComponent B\t18.0\tLIVE\tkernel
CVE-9999-9999\troot LPE\tMissing\t26.0\tLIVE\tkernel
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture()
def fixture(tmp_path):
    snap = tmp_path / "snapshot_dir"
    _write(snap / "README.md", ROOT_README)
    _write(snap / "2024" / "README.md", README_2024)
    _write(snap / "2025" / "README.md", README_2025)
    _write(snap / "2024" / "2024.json", json.dumps(ROWS_2024))
    _write(snap / "2025" / "2025.json", json.dumps(ROWS_2025))
    catalog = tmp_path / "cve_catalog.tsv"
    _write(catalog, CATALOG)
    return {"tmp": tmp_path, "snap": snap, "catalog": catalog}


def test_build_snapshot_dedupe_itw_schema_and_counts(fixture):
    snap = db.build_snapshot(
        fixture["snap"],
        generated_at="2025-08-02T00:00:00Z",
        source_revision="test-rev",
    )
    rows = snap["rows"]
    assert len(rows) == 8
    # deduped by (id, advisory link), duplicate same pair collapsed
    keys = [(r["id"], r["link"]) for r in rows]
    assert len(keys) == len(set(keys))
    link1 = [r for r in rows if r["id"] == "CVE-2024-0001" and r["link"].endswith("/111111")]
    assert len(link1) == 1
    assert link1[0]["description"] == "memory corruption in kernel"
    # same id, second advisory link is retained
    assert any(r["id"] == "CVE-2024-0001" and r["link"].endswith("/111112") for r in rows)
    # multi-link input row expands to two occurrences
    assert len([r for r in rows if r["id"] == "CVE-2024-0002"]) == 2
    # ITW parsed from both root README and per-year READMEs
    itw_by_id = {r["id"]: r["itw_module"] for r in rows if r["itw"]}
    assert itw_by_id == {
        "CVE-2024-0001": "Kernel",
        "CVE-2024-0002": "WebKit",
        "CVE-2025-0001": "ImageIO",
    }
    # schema fields present; OS versions are not inferred from `available`
    for row in rows:
        for field in db.SCHEMA_FIELDS:
            assert field in row
        assert "itw" in row and "itw_module" in row
        assert row["fixed_versions"] == "unknown"
        assert row["fixed_version"] == "unknown"
    assert rows[0]["available"] == ["macOS Sonoma", "iOS 17"]
    # metadata
    meta = snap["metadata"]
    assert meta["source_url"] == "https://support.apple.com/en-us/HT201222"
    assert meta["source_commit_or_mtime"] == "test-rev"
    assert meta["generated_at"] == "2025-08-02T00:00:00Z"
    assert meta["last_update"] == "2025-08-01"
    assert meta["counts"]["rows"] == 8
    assert meta["counts"]["unique_ids"] == 6
    assert meta["counts"]["unique_advisories"] == 8
    assert meta["counts"]["itw_ids"] == 3
    assert meta["counts"]["itw_rows"] == 5
    assert meta["counts"]["bugzilla_rows"] == 3
    assert meta["counts"]["rsr_rows"] == 1
    assert meta["counts"]["by_year"] == {"2024": 6, "2025": 2}
    # top-level metadata mirrors exist for compact snapshot consumers
    assert snap["source_url"] == meta["source_url"]
    assert snap["counts"] == meta["counts"]


def test_fixed_map_supplies_explicit_versions(fixture):
    fixed = {
        "CVE-2024-0001": "17.5",
        "https://support.apple.com/en-us/555555": "18.0",
    }
    snap = db.build_snapshot(fixture["snap"], fixed_map=fixed)
    rows = snap["rows"]
    for row in rows:
        if row["id"] == "CVE-2024-0001":
            assert row["fixed_versions"] == "17.5"
            assert row["fixed_version_source"] == "mapping"
        elif row["id"] == "CVE-2025-0001":
            assert row["fixed_versions"] == "18.0"
        else:
            assert row["fixed_versions"] == "unknown"
            assert row["fixed_version_source"] == "unknown"


def test_queries_search_module_cve_bugzilla_itw_rsr(fixture):
    dataset = db.load_dataset(
        snapshot_dir=fixture["snap"],
        snapshot_path=fixture["tmp"] / "unused.json",
        now="2025-08-02T00:00:00Z",
    )
    rows = dataset["rows"]
    assert dataset["warning"] is None

    assert len(db.search_rows(rows, "memory corruption")) == 2
    assert len(db.search_rows(rows, "CVE-2024-0003")) == 1
    assert len(db.search_rows(rows, "webkit")) == 3
    assert len(db.search_rows(rows, "no-such-token")) == 0

    assert len(db.module_rows(rows, "webkit")) == 3
    assert len(db.module_rows(rows, "Kernel")) == 3
    assert len(db.module_rows(rows, "Web")) == 0

    assert len(db.cve_rows(rows, "cve-2024-0002")) == 2
    assert len(db.bugzilla_rows(rows, "12345")) == 2
    assert len(db.itw_rows(rows)) == 5
    assert len(db.rsr_rows(rows)) == 1
    assert db.rsr_rows(rows)[0]["id"] == "CVE-2024-0003"


def test_candidates_and_join_catalog_stats(fixture):
    dataset = db.load_dataset(
        snapshot_dir=fixture["snap"],
        snapshot_path=fixture["tmp"] / "unused.json",
    )
    rows = dataset["rows"]
    catalog = db.load_catalog(fixture["catalog"])
    assert catalog["exists"] is True
    assert catalog["rows"] == 3
    assert catalog["ids"] == ["CVE-2024-0001", "CVE-2025-0001", "CVE-9999-9999"]

    cands = db.candidates(rows, catalog["ids"])
    assert [c["id"] for c in cands] == [
        "CVE-2024-0002",
        "CVE-2024-0003",
        "CVE-2024-0004",
        "CVE-2025-0002",
    ]
    by_id = {c["id"]: c for c in cands}
    assert by_id["CVE-2024-0002"]["links"] == [
        "https://support.apple.com/en-us/222222",
        "https://support.apple.com/en-us/222223",
    ]
    assert by_id["CVE-2024-0002"]["itw"] is True
    assert len(by_id["CVE-2024-0002"]["occurrences"]) == 2

    webkit = db.candidates(rows, catalog["ids"], module="webkit")
    assert [c["id"] for c in webkit] == ["CVE-2024-0002", "CVE-2025-0002"]
    itw_cands = db.candidates(rows, catalog["ids"], itw_only=True)
    assert [c["id"] for c in itw_cands] == ["CVE-2024-0002"]
    combo = db.candidates(rows, catalog["ids"], module="WebKit", itw_only=True)
    assert [c["id"] for c in combo] == ["CVE-2024-0002"]

    stats = db.join_stats(rows, fixture["catalog"])
    assert stats["catalog_exists"] is True
    assert stats["catalog_rows"] == 3
    assert stats["catalog_unique_ids"] == 3
    assert stats["matched_catalog_ids"] == 2
    assert stats["unmatched_catalog_ids"] == 1
    assert stats["unmatched"] == ["CVE-9999-9999"]
    assert stats["candidate_ids"] == 4
    assert stats["itw_catalog_ids"] == ["CVE-2024-0001", "CVE-2025-0001"]


def test_snapshot_atomic_write_read_and_refresh_failure_preserves_old(fixture, tmp_path):
    target = tmp_path / "cache" / "apple_cve_snapshot.json"
    snapshot = db.build_snapshot(
        fixture["snap"],
        generated_at="2025-08-02T00:00:00Z",
        source_revision="rev-1",
    )
    db.write_snapshot_atomic(snapshot, target)
    assert target.is_file()
    assert not list(target.parent.glob("*.tmp"))
    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["metadata"]["source_commit_or_mtime"] == "rev-1"
    assert len(raw["rows"]) == 8

    loaded = db.load_snapshot_file(target)
    assert loaded["metadata"]["counts"]["rows"] == 8
    assert loaded["rows"] == snapshot["rows"]

    original_bytes = target.read_bytes()

    # malformed source: refresh fails and leaves the previous snapshot intact
    bad_source = tmp_path / "bad_snap"
    _write(bad_source / "2024" / "2024.json", "{not valid json")
    with pytest.raises((ValueError, json.JSONDecodeError)):
        db.refresh_snapshot(bad_source, target, generated_at="2025-08-03T00:00:00Z")
    assert target.read_bytes() == original_bytes
    assert not list(target.parent.glob("*.tmp"))

    # missing source: same preservation guarantee
    with pytest.raises(FileNotFoundError):
        db.refresh_snapshot(tmp_path / "does-not-exist", target)
    assert target.read_bytes() == original_bytes

    # valid refresh replaces atomically
    refreshed = db.refresh_snapshot(
        fixture["snap"],
        target,
        generated_at="2025-08-04T00:00:00Z",
        source_revision="rev-2",
    )
    assert refreshed["metadata"]["source_commit_or_mtime"] == "rev-2"
    assert db.load_snapshot_file(target)["metadata"]["generated_at"] == "2025-08-04T00:00:00Z"


def test_staleness_warning_old_missing_and_fresh(fixture):
    dataset = db.load_dataset(
        snapshot_dir=fixture["snap"],
        snapshot_path=fixture["tmp"] / "unused.json",
        now="2025-08-02T00:00:00Z",
    )
    assert db.staleness_warning(dataset, now="2025-08-02T00:00:00Z") is None
    stale = db.staleness_warning(dataset, now="2026-12-14T00:00:00Z")
    assert stale is not None
    assert "stale" in stale.lower()
    assert "2025-08-01" in stale

    missing = db.load_dataset(
        snapshot_dir=fixture["tmp"] / "missing_dir",
        snapshot_path=fixture["tmp"] / "missing_snapshot.json",
        root=fixture["tmp"],
        now="2026-12-14T00:00:00Z",
    )
    assert missing["rows"] == []
    assert missing["metadata"]["missing"] is True
    warn = db.staleness_warning(missing, now="2026-12-14T00:00:00Z")
    assert warn is not None
    assert "missing" in warn.lower()


def test_missing_data_and_snapshot_fallback(fixture):
    empty = db.load_dataset(
        snapshot_dir=fixture["tmp"] / "nope",
        snapshot_path=fixture["tmp"] / "nope.json",
        root=fixture["tmp"],
    )
    assert empty["rows"] == []
    assert empty["metadata"]["counts"]["rows"] == 0

    snap_path = fixture["tmp"] / "fallback_snapshot.json"
    db.refresh_snapshot(
        fixture["snap"],
        snap_path,
        generated_at="2025-08-02T00:00:00Z",
        source_revision="fallback-rev",
    )
    # no default source dir under this root -> cached snapshot is used
    loaded = db.load_dataset(root=fixture["tmp"], snapshot_path=snap_path)
    assert len(loaded["rows"]) == 8
    assert loaded["metadata"]["source_commit_or_mtime"] == "fallback-rev"


def test_merge_overrides_gracefully(fixture):
    dataset = db.load_dataset(
        snapshot_dir=fixture["snap"],
        snapshot_path=fixture["tmp"] / "unused.json",
        overrides=[
            {
                "id": "CVE-2024-0003",
                "link": "https://support.apple.com/en-us/333333",
                "module": "Safari Updated",
                "fixed_versions": "17.4.1",
                "itw": True,
                "itw_module": "Safari",
                "note": "manual",
            },
            {
                "id": "CVE-2024-9999",
                "links": ["https://support.apple.com/en-us/999999"],
                "module": "Kernel",
                "description": "manual row",
                "year": 2024,
                "itw": True,
                "itw_module": "Kernel",
            },
            {
                "id": "CVE-2024-0004",
                "impact": "manual impact",
            },
            "junk entry",
            {"description": "no id"},
        ],
    )
    rows = dataset["rows"]
    updated = [r for r in rows if r["id"] == "CVE-2024-0003"]
    assert len(updated) == 1
    assert updated[0]["module"] == "Safari Updated"
    assert updated[0]["fixed_versions"] == "17.4.1"
    assert updated[0]["itw"] is True
    assert updated[0]["itw_module"] == "Safari"
    assert updated[0]["note"] == "manual"
    added = [r for r in rows if r["id"] == "CVE-2024-9999"]
    assert len(added) == 1
    assert added[0]["description"] == "manual row"
    assert added[0]["links"] == ["https://support.apple.com/en-us/999999"]
    id_only = [r for r in rows if r["id"] == "CVE-2024-0004"]
    assert len(id_only) == 1
    assert id_only[0]["impact"] == "manual impact"
    assert len(rows) == 9
    assert dataset["metadata"]["counts"]["rows"] == 9


def test_cli_subcommands_json_and_missing_warning(fixture):
    base = [
        sys.executable,
        str(SCRIPT),
        "--snapshot-dir",
        str(fixture["snap"]),
        "--snapshot",
        str(fixture["tmp"] / "unused.json"),
        "--catalog",
        str(fixture["catalog"]),
        "--now",
        "2025-08-02T00:00:00Z",
    ]

    def run(*args):
        proc = subprocess.run(base + list(args), capture_output=True, text=True, check=False)
        return proc

    proc = run("search", "memory", "--json")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["command"] == "search"
    assert payload["count"] == 2
    assert all(r["id"] == "CVE-2024-0001" for r in payload["rows"])
    assert "WARNING" not in proc.stderr

    proc = run("module", "webkit", "--json")
    assert json.loads(proc.stdout)["count"] == 3

    proc = run("cve", "CVE-2024-0002", "--json")
    assert json.loads(proc.stdout)["count"] == 2

    proc = run("bugzilla", "12345", "--json")
    assert json.loads(proc.stdout)["count"] == 2

    proc = run("itw", "--json")
    assert json.loads(proc.stdout)["count"] == 5

    proc = run("rsr", "--json")
    assert json.loads(proc.stdout)["count"] == 1

    proc = run("candidates", "--module", "WebKit", "--itw", "--json")
    payload = json.loads(proc.stdout)
    assert payload["count"] == 1
    assert payload["rows"][0]["id"] == "CVE-2024-0002"

    proc = run("join", "--json")
    stats = json.loads(proc.stdout)
    assert stats["matched_catalog_ids"] == 2
    assert stats["candidate_ids"] == 4

    proc = run("summary", "--json")
    meta = json.loads(proc.stdout)
    assert meta["counts"]["rows"] == 8

    # missing data: stderr warning, empty JSON payload, still exit 0
    missing = [
        sys.executable,
        str(SCRIPT),
        "--snapshot-dir",
        str(fixture["tmp"] / "absent"),
        "--snapshot",
        str(fixture["tmp"] / "absent.json"),
        "--catalog",
        str(fixture["catalog"]),
        "--now",
        "2026-12-14T00:00:00Z",
        "search",
        "anything",
        "--json",
    ]
    proc = subprocess.run(missing, capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    assert "WARNING" in proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["count"] == 0


def test_cli_refresh_writes_and_failure_preserves(tmp_path):
    fixture_dir = tmp_path / "src"
    _write(fixture_dir / "2024" / "README.md", README_2024)
    _write(fixture_dir / "2024" / "2024.json", json.dumps(ROWS_2024))
    target = tmp_path / "cache" / "snap.json"
    base = [
        sys.executable,
        str(SCRIPT),
        "--snapshot-dir",
        str(fixture_dir),
        "--snapshot",
        str(target),
    ]
    proc = subprocess.run(base + ["refresh", "--json"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert target.is_file()
    assert json.loads(proc.stdout)["snapshot"]["counts"]["rows"] == 6
    original = target.read_bytes()

    _write(fixture_dir / "2024" / "2024.json", "[broken")
    proc = subprocess.run(base + ["refresh"], capture_output=True, text=True, check=False)
    assert proc.returncode != 0
    assert "preserved" in proc.stderr.lower()
    assert target.read_bytes() == original


def test_real_reference_data_optional(tmp_path):
    real = ROOT / "referenceforAI" / "Projects" / "apple-cve"
    if not real.is_dir():
        pytest.skip("real referenceforAI apple-cve data not present")
    dataset = db.load_dataset(
        snapshot_dir=real,
        snapshot_path=tmp_path / "unused.json",
        now="2026-12-14T00:00:00Z",
    )
    rows = dataset["rows"]
    assert len(rows) > 1000
    keys = [(r["id"], r["link"]) for r in rows]
    assert len(keys) == len(set(keys))
    assert dataset["metadata"]["counts"]["rows"] == len(rows)
    assert any(r["itw"] for r in rows)
    assert any(r["bugzilla"] for r in rows)
    itw_map = {r["id"]: r["itw_module"] for r in rows if r["itw"]}
    assert itw_map.get("CVE-2020-27930") == "FontParser"
    assert all(r["fixed_versions"] == "unknown" for r in rows)
    catalog_path = ROOT / "research" / "cve_catalog.tsv"
    if catalog_path.is_file():
        stats = db.join_stats(rows, catalog_path)
        assert stats["catalog_exists"] is True
        assert stats["catalog_rows"] > 0
        assert stats["snapshot_rows"] == len(rows)
