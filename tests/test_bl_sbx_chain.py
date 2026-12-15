import json
import plistlib
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import bl_sbx_chain as bl

UUID = "11111111-1111-1111-1111-111111111111"
TARGET = bl.DEFAULT_TARGET
BUILD = "23C5027f"
PRODUCT = "iPhone14,7"


def make_mg_plist(path: Path, build: str = BUILD, product: str = PRODUCT, **extra):
    cache_extra = {bl.THINNING_PRODUCT_TYPE_KEY: product}
    cache_extra.update(extra)
    path.write_bytes(
        plistlib.dumps(
            {"CacheVersion": build, "ProductType": product, "CacheExtra": cache_extra},
            fmt=plistlib.FMT_BINARY,
        )
    )
    return path


def test_build_comparison_and_safety_gates():
    assert bl.build_to_uint64("23C5033g") < bl.build_to_uint64("23C5033h")
    assert bl.build_to_uint64("23C5033h") == bl.build_to_uint64("23C5033h")
    assert bl.build_to_uint64("23C5033h") < bl.build_to_uint64("23C5034a")
    assert bl.build_to_uint64("22H") < bl.build_to_uint64("23C5033h")
    assert bl.is_build_supported("23C5027f")
    assert bl.is_build_supported("23C5033g")
    assert not bl.is_build_supported("23C5033h")
    assert not bl.is_build_supported("24A1234a")

    assert bl.check_safety_gates("23C5027f", "26.1") == []
    assert bl.check_safety_gates("22H", "18.7.4") == []
    warnings_1875 = bl.check_safety_gates("22H", "18.7.5")
    assert any("18.7.5+" in item for item in warnings_1875)
    warnings_262 = bl.check_safety_gates("23C5027f", "26.2")
    assert any("26.2+" in item for item in warnings_262)
    assert any("17.4" in item for item in bl.check_safety_gates("21A", "17.3"))

    with pytest.raises(bl.UnsupportedBuildError):
        bl.check_safety_gates("23C5033h", "26.2")
    with pytest.raises(bl.ValidationError):
        bl.build_to_uint64("bad build!")


def test_uuid_and_target_path_validation_and_traversal_rejection():
    assert bl.validate_book_uuid(UUID) == UUID
    for bad_uuid in (
        "../../etc/passwd",
        "11111111-1111-1111-1111-111111111111/../x",
        "'; DROP TABLE asset;--",
        "",
        None,
    ):
        with pytest.raises(bl.ValidationError):
            bl.validate_book_uuid(bad_uuid)

    assert bl.validate_target_path(TARGET) == TARGET
    assert bl.validate_target_path("/private/var/mobile/Media/out.plist") == (
        "/private/var/mobile/Media/out.plist"
    )
    assert bl.validate_target_path("/var/mobile/Library/test.plist") == (
        "/var/mobile/Library/test.plist"
    )
    for bad_target in (
        "relative/path",
        "/private/var/mobile/../../etc/passwd",
        "/private/var/containers/Shared/SystemGroup/../System/Library/x",
        "/private/var/containers/Shared/SystemGroup/../../../../etc/passwd",
        "/System/Library/CoreServices/SystemVersion.plist",
        "/private/var/mobile/Media/dir/",
        "/private/var/mobile/Media//x",
        "/private/var/mobile/Media/x\x00y",
        "/private/var/mobile/Media/bad\nname",
        "",
    ):
        with pytest.raises(bl.ValidationError):
            bl.validate_target_path(bad_target)


def test_bind_host_and_server_url_validation():
    assert bl.make_server_url("127.0.0.1", 8080) == (
        "http://127.0.0.1:8080/BLDatabaseManager.sqlite"
    )
    assert bl.make_server_url("::1", 9000) == (
        "http://[::1]:9000/BLDatabaseManager.sqlite"
    )
    for bad_host in ("0.0.0.0", "::", "*", "example.com", "", "127.0.0.1 "):
        with pytest.raises(bl.ValidationError):
            bl.validate_bind_host(bad_host)
    for bad_url in (
        "https://127.0.0.1:8080/BLDatabaseManager.sqlite",
        "http://127.0.0.1/BLDatabaseManager.sqlite",
        "http://user:pass@127.0.0.1:8080/BLDatabaseManager.sqlite",
        "http://127.0.0.1:8080/other.sqlite",
        "http://127.0.0.1:8080/BLDatabaseManager.sqlite?x=1",
        "http://127.0.0.1:8080/BLDatabaseManager.sqlite#x",
        "http://127.0.0.1:8080/BLDatabaseManager.sqlite\n",
    ):
        with pytest.raises(bl.ValidationError):
            bl.validate_server_url(bad_url)


def test_create_template_and_patch_downloads_db(tmp_path):
    db_path = tmp_path / "downloads.28.sqlitedb"
    info = bl.create_downloads_template(db_path)
    assert info["download_ids"] == [
        bl.DEFAULT_DOWNLOAD_ID_BASE,
        bl.DEFAULT_DOWNLOAD_ID_BASE + 1,
        bl.DEFAULT_DOWNLOAD_ID_BASE + 2,
    ]
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT pid, url, local_path FROM asset ORDER BY pid").fetchall()
        assert len(rows) == 3
        assert rows[0][1].endswith("/BLDatabaseManager.sqlite")
        assert rows[1][1].endswith("/BLDatabaseManager.sqlite-shm")
        assert rows[2][1].endswith("/BLDatabaseManager.sqlite-wal")

    server_url = bl.make_server_url("127.0.0.1", 8181)
    updated = bl.patch_downloads_db(db_path, UUID, server_url)
    assert len(updated) == 3
    local_prefix = (
        f"/private/var/containers/Shared/SystemGroup/{UUID}/"
        "Documents/BLDatabaseManager/BLDatabaseManager.sqlite"
    )
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT pid, url, local_path FROM asset ORDER BY pid"
        ).fetchall()
    for index, (pid, url, local_path) in enumerate(rows):
        suffix = ("", "-shm", "-wal")[index]
        assert local_path == local_prefix + suffix
        assert url == server_url + suffix


def test_patch_downloads_db_rejects_bad_inputs_and_empty_fixture(tmp_path):
    db_path = tmp_path / "downloads.28.sqlitedb"
    bl.create_downloads_template(db_path)
    server_url = bl.make_server_url("127.0.0.1", 8181)
    with pytest.raises(bl.ValidationError):
        bl.patch_downloads_db(db_path, "../evil", server_url)
    with pytest.raises(bl.ValidationError):
        bl.patch_downloads_db(db_path, UUID, "http://127.0.0.1:8181/evil")
    with sqlite3.connect(db_path) as conn:
        before = conn.execute(
            "SELECT pid, url, local_path FROM asset ORDER BY pid"
        ).fetchall()
    with pytest.raises(bl.ValidationError):
        bl.patch_downloads_db(db_path, UUID, server_url + "?x=1")
    with sqlite3.connect(db_path) as conn:
        after = conn.execute(
            "SELECT pid, url, local_path FROM asset ORDER BY pid"
        ).fetchall()
    assert before == after

    empty = tmp_path / "empty.sqlitedb"
    with sqlite3.connect(empty) as conn:
        conn.execute("CREATE TABLE asset (pid INTEGER, url TEXT, local_path TEXT)")
    with pytest.raises(bl.ValidationError, match="no BLDatabaseManager asset rows"):
        bl.patch_downloads_db(empty, UUID, server_url)

    bad = tmp_path / "bad.sqlitedb"
    with sqlite3.connect(bad) as conn:
        conn.execute("CREATE TABLE asset (pid INTEGER, url TEXT, local_path TEXT)")
        conn.execute(
            "INSERT INTO asset VALUES (1, ?, ?)",
            (
                "https://example.invalid/BLDatabaseManager.sqlite",
                "/private/var/containers/Shared/SystemGroup/x/../../evil",
            ),
        )
    with pytest.raises(bl.ValidationError, match="traversal"):
        bl.patch_downloads_db(bad, UUID, server_url)


def test_build_bldb_database_row_and_traversal(tmp_path):
    db_path = tmp_path / "BLDatabaseManager.sqlite"
    info = bl.build_bldb_database(
        db_path, TARGET, "/var/mobile/Media/com.apple.MobileGestalt.plist"
    )
    assert info["zassetpath"] == TARGET + ".zassetpath"
    assert info["zdownloadid"] == "../../../../../../" + TARGET.lstrip("/")
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = dict(conn.execute("SELECT * FROM ZBLDOWNLOADINFO").fetchone())
        tables = {
            item[0]
            for item in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    assert {
        "ZBLDOWNLOADINFO",
        "ZBLDOWNLOADPOLICYINFO",
        "Z_PRIMARYKEY",
        "Z_METADATA",
        "Z_MODELCACHE",
    } <= tables
    assert row["ZASSETPATH"] == TARGET + ".zassetpath"
    assert row["ZDOWNLOADID"].startswith("../../../../../../private/var/")
    assert row["ZPLISTPATH"] == "/var/mobile/Media/com.apple.MobileGestalt.plist"
    assert row["ZKIND"] == "ebook"
    assert row["ZSTATE"] == 2

    with pytest.raises(bl.ValidationError):
        bl.build_bldb_database(
            tmp_path / "bad.sqlite",
            "/private/var/mobile/../../System/x",
            "/var/mobile/Media/com.apple.MobileGestalt.plist",
        )
    with pytest.raises(bl.ValidationError):
        bl.build_bldb_database(
            tmp_path / "bad2.sqlite",
            TARGET,
            "/var/mobile/Media/../outside.plist",
        )
    with pytest.raises(bl.ValidationError):
        bl.build_bldb_database(
            tmp_path / "bad3.sqlite",
            TARGET,
            "/var/mobile/Media/com.apple.MobileGestalt.plist",
            zurl="file:///etc/passwd",
        )


def test_mobilegestalt_validation_and_rewrite(tmp_path):
    src = make_mg_plist(tmp_path / "mg.plist")
    info = bl.load_and_validate_mobilegestalt(src, BUILD, PRODUCT)
    assert info["CacheVersion"] == BUILD
    assert info["ThinningProductType"] == PRODUCT

    dst = tmp_path / "out.plist"
    rewritten = bl.rewrite_mobilegestalt(src, dst, BUILD, PRODUCT)
    assert rewritten["template"] is False
    assert plistlib.loads(dst.read_bytes())["CacheVersion"] == BUILD

    with pytest.raises(bl.PlistValidationError, match="CacheVersion"):
        bl.load_and_validate_mobilegestalt(src, "23C5033h", PRODUCT)
    wrong_product = make_mg_plist(tmp_path / "wrong.plist", product="iPhone99,9")
    with pytest.raises(bl.PlistValidationError, match="ThinningProductType"):
        bl.load_and_validate_mobilegestalt(wrong_product, BUILD, PRODUCT)
    missing_extra = tmp_path / "missing.plist"
    missing_extra.write_bytes(
        plistlib.dumps({"CacheVersion": BUILD}, fmt=plistlib.FMT_BINARY)
    )
    with pytest.raises(bl.PlistValidationError, match="CacheExtra"):
        bl.load_and_validate_mobilegestalt(missing_extra, BUILD, PRODUCT)
    bad_plist = tmp_path / "garbage.plist"
    bad_plist.write_bytes(b"not a plist")
    with pytest.raises(bl.PlistValidationError):
        bl.load_and_validate_mobilegestalt(bad_plist, BUILD, PRODUCT)


def test_prepare_writes_artifacts_and_plan(tmp_path):
    mg_input = make_mg_plist(tmp_path / "input_mg.plist")
    out = tmp_path / "prepared"
    plan = bl.prepare_artifacts(
        out,
        book_uuid=UUID,
        host="127.0.0.1",
        port=8080,
        mobilegestalt_path=mg_input,
        build_version=BUILD,
        product_type=PRODUCT,
    )
    expected = {
        "downloads.28.sqlitedb",
        "downloads.28.sqlitedb-shm",
        "downloads.28.sqlitedb-wal",
        "BLDatabaseManager.sqlite",
        "BLDatabaseManager.sqlite-shm",
        "BLDatabaseManager.sqlite-wal",
        "iTunesMetadata.plist",
        "com.apple.MobileGestalt.plist",
        "plan.json",
    }
    assert expected <= {p.name for p in out.iterdir()}
    assert plan["ok"] is True and plan["mode"] == "prepare"
    assert plan["book_uuid"] == UUID
    assert plan["server_url"] == "http://127.0.0.1:8080/BLDatabaseManager.sqlite"
    assert plan["mobilegestalt"]["template"] is False
    assert plan["warnings"] == []
    disk_plan = json.loads((out / "plan.json").read_text())
    assert disk_plan["book_uuid"] == UUID
    assert disk_plan["files"]["downloads_db"].endswith("downloads.28.sqlitedb")
    assert plistlib.loads((out / "iTunesMetadata.plist").read_bytes())[
        "kind"
    ] == "ebook"
    mg_written = plistlib.loads((out / "com.apple.MobileGestalt.plist").read_bytes())
    assert mg_written["CacheExtra"][bl.THINNING_PRODUCT_TYPE_KEY] == PRODUCT
    with sqlite3.connect(out / "downloads.28.sqlitedb") as conn:
        row = conn.execute(
            "SELECT local_path, url FROM asset WHERE pid=?",
            (bl.DEFAULT_DOWNLOAD_ID_BASE + 2,),
        ).fetchone()
    assert row[0].endswith(
        f"/SystemGroup/{UUID}/Documents/BLDatabaseManager/BLDatabaseManager.sqlite-wal"
    )
    assert row[1].endswith("/BLDatabaseManager.sqlite-wal")

    template_out = tmp_path / "template"
    template_plan = bl.prepare_artifacts(
        template_out,
        book_uuid=UUID,
        host="127.0.0.1",
        port=8081,
        build_version=BUILD,
        product_type=PRODUCT,
    )
    assert template_plan["mobilegestalt"]["template"] is True
    assert plistlib.loads(
        (template_out / "com.apple.MobileGestalt.plist").read_bytes()
    )["CacheVersion"] == BUILD


def test_prepare_rejects_traversal_and_bad_build(tmp_path):
    with pytest.raises(bl.ValidationError):
        bl.prepare_artifacts(
            tmp_path / "out",
            book_uuid=UUID,
            target_path="/private/var/mobile/../../System/x",
        )
    with pytest.raises(bl.UnsupportedBuildError):
        bl.prepare_artifacts(
            tmp_path / "out2",
            book_uuid=UUID,
            build_version="23C5033h",
            product_type=PRODUCT,
        )
    with pytest.raises(bl.ValidationError):
        bl.prepare_artifacts(
            tmp_path / "out3",
            book_uuid="../evil",
        )
    assert not (tmp_path / "out3").exists()


def test_prepare_cli_and_device_dry_run_cli(tmp_path):
    out = tmp_path / "cli_prep"
    completed = subprocess.run(
        [
            sys.executable,
            "scripts/bl_sbx_chain.py",
            "--prepare",
            str(out),
            "--book-uuid",
            UUID,
            "--http-host",
            "127.0.0.1",
            "--http-port",
            "8080",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    parsed = json.loads(completed.stdout)
    assert parsed["mode"] == "prepare"
    assert (out / "plan.json").is_file()

    dry = subprocess.run(
        [
            sys.executable,
            "scripts/bl_sbx_chain.py",
            "--dry-run",
            "--target",
            TARGET,
            "--book-uuid",
            UUID,
            "--http-host",
            "127.0.0.1",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert dry.returncode == 0, dry.stderr
    plan = json.loads(dry.stdout)
    assert plan["mode"] == "device-dry-run"
    assert plan["device_connection_performed"] is False
    assert plan["signals"]["SIGSTOP"] == 17
    assert plan["signals"]["SIGKILL"] == 9
    assert plan["signals"]["SIGCONT"] == 19
    assert plan["respring"] is False

    missing_confirm = subprocess.run(
        [
            sys.executable,
            "scripts/bl_sbx_chain.py",
            "--target",
            TARGET,
            "--book-uuid",
            UUID,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert missing_confirm.returncode == 2
    assert "--yes" in missing_confirm.stderr


def test_http_server_binds_explicit_host_and_serves(tmp_path):
    (tmp_path / "BLDatabaseManager.sqlite").write_bytes(b"sqlite-payload")
    server = bl.ArtifactHTTPServer(tmp_path, "127.0.0.1", 0)
    host, port = server.start()
    try:
        assert host == "127.0.0.1"
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/BLDatabaseManager.sqlite", timeout=5
        ) as response:
            assert response.read() == b"sqlite-payload"
    finally:
        server.stop()
    with pytest.raises(bl.ValidationError):
        bl.ArtifactHTTPServer(tmp_path, "0.0.0.0", 0)


def test_darwin_signal_constants_and_timeout_cap():
    assert bl.DARWIN_SIGSTOP == 17
    assert bl.DARWIN_SIGKILL == 9
    assert bl.DARWIN_SIGCONT == 19
    assert bl.darwin_signal_number("SIGSTOP") == 17
    assert bl.clamp_timeout(None, 30, 120, "x") == 30
    assert bl.clamp_timeout(9999, 30, 120, "x") == 120
    with pytest.raises(bl.ValidationError):
        bl.clamp_timeout(0, 30, 120, "x")
    with pytest.raises(bl.ValidationError):
        bl.clamp_timeout(float("nan"), 30, 120, "x")


def test_lazy_device_dependency_error():
    def failing_importer(name):
        raise ImportError("simulated missing pymobiledevice3")

    with pytest.raises(bl.DeviceDependencyError, match="pymobiledevice3"):
        bl.load_device_modules(importer=failing_importer)


def test_syslog_predicates_and_bounded_wait():
    uuid_entry = SimpleNamespace(
        filename="/usr/libexec/bookassetd",
        message=(
            "opening /var/containers/Shared/SystemGroup/"
            f"{UUID}/Documents/BLDownloads/book.epub"
        ),
    )
    assert bl.is_uuid_syslog_entry(uuid_entry)
    assert bl.parse_book_uuid_from_syslog(uuid_entry) == UUID

    failure = SimpleNamespace(
        filename="/usr/libexec/itunesstored",
        message="Install complete for download: 6936249076851270152 result: Failed",
    )
    success = SimpleNamespace(
        filename="/usr/libexec/bookassetd",
        message=(
            "/private/var/containers/Shared/SystemGroup/systemgroup."
            "com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist) "
            "[Install-Mgr]: Marking download as [finished]"
        ),
    )
    wrong_proc = SimpleNamespace(
        filename="/usr/libexec/other",
        message=success.message,
    )
    assert bl.is_install_failure_entry(failure)
    assert not bl.is_install_failure_entry(success)
    assert bl.is_install_success_entry(success)
    assert not bl.is_install_success_entry(wrong_proc)

    def factory():
        yield SimpleNamespace(filename="/usr/libexec/other", message="noise")
        yield failure
        yield success

    found = bl.wait_for_syslog_line(
        factory,
        bl.is_install_success_entry,
        1.0,
        "success",
        log=lambda _: None,
    )
    assert found is success

    def endless_factory():
        while True:
            yield SimpleNamespace(filename="/usr/libexec/other", message="noise")
            time.sleep(0.01)

    started = time.monotonic()
    with pytest.raises(bl.SyslogTimeoutError):
        bl.wait_for_syslog_line(
            endless_factory,
            bl.is_install_success_entry,
            0.15,
            "never",
            log=lambda _: None,
        )
    assert time.monotonic() - started < 2.0


class FakeAfc:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.directories = set()

    def pull(self, remote, local):
        if remote not in self.files:
            raise FileNotFoundError(f"No such file: {remote}")
        Path(local).write_bytes(self.files[remote])

    def push(self, local, remote):
        self.files[remote] = Path(local).read_bytes()

    def mkdir(self, remote):
        self.directories.add(remote)

    def rm(self, remote):
        if remote not in self.files:
            raise FileNotFoundError(f"No such file: {remote}")
        del self.files[remote]


def test_backup_and_restore_local_and_on_device(tmp_path):
    afc = FakeAfc(
        {
            "Downloads/downloads.28.sqlitedb": b"orig-db",
            "com.apple.MobileGestalt.plist": b"orig-mg",
        }
    )
    records = bl.backup_remote_files(
        afc,
        [
            "Downloads/downloads.28.sqlitedb",
            "Downloads/downloads.28.sqlitedb-shm",
            "com.apple.MobileGestalt.plist",
        ],
        tmp_path / "local",
        "bl_sbx_backup_test",
        log=lambda _: None,
    )
    assert len(records) == 3
    assert records[0]["existed"] is True
    assert records[1]["existed"] is False
    assert records[2]["existed"] is True
    assert Path(records[0]["local"]).read_bytes() == b"orig-db"
    assert afc.files["bl_sbx_backup_test/Downloads__downloads.28.sqlitedb"] == b"orig-db"
    assert afc.files["bl_sbx_backup_test/com.apple.MobileGestalt.plist"] == b"orig-mg"

    afc.files["Downloads/downloads.28.sqlitedb"] = b"patched-db"
    afc.files["Downloads/downloads.28.sqlitedb-shm"] = b"new-sidecar"
    afc.files["com.apple.MobileGestalt.plist"] = b"patched-mg"
    errors = bl.restore_backups(afc, records, log=lambda _: None)
    assert errors == []
    assert afc.files["Downloads/downloads.28.sqlitedb"] == b"orig-db"
    assert afc.files["com.apple.MobileGestalt.plist"] == b"orig-mg"
    assert "Downloads/downloads.28.sqlitedb-shm" not in afc.files


class FakeProcessControl:
    def __init__(self, processes):
        self.processes = processes
        self.signals = []
        self.launched = []

    def launch(self, bundle_id):
        self.launched.append(bundle_id)

    def signal(self, pid, sig):
        self.signals.append((pid, sig))


class FakeOsTrace:
    def __init__(self, processes, entries):
        self.processes = processes
        self.entries = entries
        self.syslog_calls = 0

    def get_pid_list(self):
        return {"Payload": self.processes}

    def syslog(self):
        self.syslog_calls += 1
        for entry in self.entries:
            yield entry


def test_device_flow_signals_and_restore_on_failure(tmp_path):
    mg_input = make_mg_plist(tmp_path / "mg.plist")
    workdir = tmp_path / "work"
    workdir.mkdir()
    args = bl.build_parser().parse_args(
        [
            "--yes",
            "--book-uuid",
            UUID,
            "--mobilegestalt",
            str(mg_input),
            "--target",
            TARGET,
            "--http-host",
            "127.0.0.1",
        ]
    )
    processes = {
        "101": {"ProcessName": "bookassetd"},
        "102": {"ProcessName": "Books"},
        "103": {"ProcessName": "itunesstored"},
        "104": {"ProcessName": "backboardd"},
    }
    failure = SimpleNamespace(
        filename="/usr/libexec/itunesstored",
        message="Install complete for download: 1 result: Failed",
    )
    success = SimpleNamespace(
        filename="/usr/libexec/bookassetd",
        message="[Install-Mgr]: Marking download as [finished]",
    )
    afc = FakeAfc(
        {
            "Downloads/downloads.28.sqlitedb": b"orig-db",
            "com.apple.MobileGestalt.plist": b"orig-mg",
        }
    )
    pc = FakeProcessControl(processes)
    os_trace = FakeOsTrace(processes, [failure, success])
    modules = SimpleNamespace(
        AfcService=lambda lockdown: afc,
        OsTraceService=lambda lockdown: os_trace,
    )
    result = bl._device_flow(
        modules=modules,
        service_provider=object(),
        pc=pc,
        args=args,
        device_info={
            "MarketingName": "iPhone",
            "BuildVersion": BUILD,
            "ProductType": PRODUCT,
            "ProductVersion": "26.1",
        },
        target=TARGET,
        bind_host="127.0.0.1",
        timeouts={"uuid": 1, "failure": 1, "success": 1, "tunnel": 1},
        workdir=workdir,
        stamp="test",
        warnings=[],
        log=lambda _: None,
    )
    assert result["ok"] is True
    assert result["book_uuid"] == UUID
    assert result["respring"] is False
    assert pc.signals[0] == (101, 17)
    assert (102, 9) in pc.signals
    assert (103, 9) in pc.signals
    assert "com.apple.iBooks" in pc.launched
    assert any(sig == 9 and pid == 101 for pid, sig in pc.signals)

    fail_pc = FakeProcessControl(processes)
    fail_afc = FakeAfc(
        {
            "Downloads/downloads.28.sqlitedb": b"orig-db",
            "com.apple.MobileGestalt.plist": b"orig-mg",
        }
    )
    fail_trace = FakeOsTrace(processes, [success])
    fail_modules = SimpleNamespace(
        AfcService=lambda lockdown: fail_afc,
        OsTraceService=lambda lockdown: fail_trace,
    )
    fail_args = bl.build_parser().parse_args(
        [
            "--yes",
            "--book-uuid",
            UUID,
            "--mobilegestalt",
            str(mg_input),
            "--target",
            TARGET,
            "--http-host",
            "127.0.0.1",
            "--failure-timeout",
            "0.05",
        ]
    )
    with pytest.raises((bl.SyslogTimeoutError, bl.DeviceOperationError)):
        bl._device_flow(
            modules=fail_modules,
            service_provider=object(),
            pc=fail_pc,
            args=fail_args,
            device_info={
                "MarketingName": "iPhone",
                "BuildVersion": BUILD,
                "ProductType": PRODUCT,
                "ProductVersion": "26.1",
            },
            target=TARGET,
            bind_host="127.0.0.1",
            timeouts={"uuid": 1, "failure": 0.05, "success": 1, "tunnel": 1},
            workdir=tmp_path / "work_fail",
            stamp="test-fail",
            warnings=[],
            log=lambda _: None,
        )
    assert fail_afc.files["Downloads/downloads.28.sqlitedb"] == b"orig-db"
    assert fail_afc.files["com.apple.MobileGestalt.plist"] == b"orig-mg"
    assert "Downloads/downloads.28.sqlitedb-shm" not in fail_afc.files
    assert any(sig == 19 and pid == 101 for pid, sig in fail_pc.signals)


def test_run_device_safety_gates_before_tunnel(tmp_path):
    mg_input = make_mg_plist(tmp_path / "mg.plist")

    class FakeLockdown:
        def __init__(self, build, product):
            self.values = {
                "MarketingName": "iPhone",
                "BuildVersion": build,
                "ProductType": product,
                "ProductVersion": "26.2",
            }

        def get_value(self, key=None):
            return self.values.get(key)

    args = bl.build_parser().parse_args(
        [
            "--yes",
            "--mobilegestalt",
            str(mg_input),
            "--target",
            TARGET,
            "--book-uuid",
            UUID,
            "--http-host",
            "127.0.0.1",
        ]
    )
    unsupported = SimpleNamespace(
        create_using_usbmux=lambda serial=None: FakeLockdown("23C5033h", PRODUCT)
    )
    with pytest.raises(bl.UnsupportedBuildError):
        bl.run_device(args, modules=unsupported, log=lambda _: None)

    wrong_identity = SimpleNamespace(
        create_using_usbmux=lambda serial=None: FakeLockdown("23C5027f", "iPhone99,9")
    )
    with pytest.raises(bl.PlistValidationError):
        bl.run_device(args, modules=wrong_identity, log=lambda _: None)
