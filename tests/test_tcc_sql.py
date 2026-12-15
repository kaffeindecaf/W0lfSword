import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import tcc_sql as tcc

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "tcc_sql.py"

SERVICE = "kTCCServiceCamera"
BUNDLE = "com.example.wolf"


def _fixture(tmp_path, variant="full"):
    return tcc.create_fixture_db(tmp_path / "TCC.db", variant=variant)


def test_fixture_schema_has_all_access_columns_and_aux_tables(tmp_path):
    db = _fixture(tmp_path)
    conn = sqlite3.connect(db)
    cols = [r[1] for r in conn.execute("PRAGMA table_info('access')")]
    assert tuple(cols) == tcc.ACCESS_COLUMNS
    assert len(cols) == 17
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert {"access", "access_overrides", "admin"}.issubset(tables)
    # aux tables are present and can hold data that mutations must not touch
    conn.execute("INSERT INTO admin(key, value) VALUES ('sentinel', X'01')")
    conn.execute(
        "INSERT INTO access_overrides(service, flags, last_modified) "
        "VALUES (?, ?, ?)",
        ("kTCCServiceCamera", 7, 123),
    )
    conn.commit()
    conn.close()


def test_build_grant_sql_is_parameterized_with_correct_defaults():
    sql, params = tcc.build_grant_sql(service=SERVICE, client=BUNDLE)
    assert sql.startswith("INSERT OR REPLACE INTO access (")
    assert "?" in sql
    assert SERVICE not in sql and BUNDLE not in sql
    assert sql.count("?") == len(tcc.ACCESS_COLUMNS)
    assert len(params) == len(tcc.ACCESS_COLUMNS)
    row = dict(zip(tcc.ACCESS_COLUMNS, params))
    assert row["service"] == SERVICE
    assert row["client"] == BUNDLE
    assert row["client_type"] == 0
    assert row["auth_value"] == 2
    assert row["auth_reason"] == 4
    assert row["auth_version"] == 1
    assert row["csreq"] is None
    assert row["policy_id"] is None
    assert row["indirect_object_identifier_type"] == 0
    assert row["indirect_object_identifier"] == "UNUSED"
    assert row["indirect_object_code_identity"] is None
    assert row["flags"] == 0
    assert isinstance(row["last_modified"], int) and row["last_modified"] > 0
    assert row["pid"] is None
    assert row["pid_version"] is None
    assert row["boot_uuid"] == "UNUSED"
    assert row["last_reminded"] == 0

    sql2, params2 = tcc.build_grant_sql(
        service=SERVICE, client=BUNDLE, auth_value=0, auth_reason=3
    )
    row2 = dict(zip(tcc.ACCESS_COLUMNS, params2))
    assert row2["auth_value"] == 0
    assert row2["auth_reason"] == 3
    assert sql2.count("?") == len(tcc.ACCESS_COLUMNS)


def test_grant_list_inspect_revoke_roundtrip(tmp_path):
    db = _fixture(tmp_path)
    tcc.grant(db, SERVICE, BUNDLE)
    rows = tcc.list_entries(db)
    assert len(rows) == 1
    row = rows[0]
    assert row["service"] == SERVICE
    assert row["client"] == BUNDLE
    assert row["client_type"] == 0
    assert row["auth_value"] == 2
    assert row["auth_reason"] == 4
    assert row["auth_version"] == 1

    assert len(tcc.list_entries(db, "Camera")) == 1
    assert len(tcc.list_entries(db, "example.wolf")) == 1
    assert tcc.list_entries(db, "Microphone") == []

    info = tcc.inspect_db(db)
    assert info["schema_ok"] is True
    assert info["row_count"] == 1
    assert tuple(info["columns"]) == tcc.ACCESS_COLUMNS
    assert info["missing_required"] == []

    assert tcc.revoke(db, SERVICE, BUNDLE) == 1
    assert tcc.list_entries(db) == []
    assert tcc.inspect_db(db)["row_count"] == 0
    # idempotent revoke
    assert tcc.revoke(db, SERVICE, BUNDLE) == 0


def test_grant_idempotent_updates_existing_row(tmp_path):
    db = _fixture(tmp_path)
    tcc.grant(db, SERVICE, BUNDLE)
    tcc.grant(db, SERVICE, BUNDLE, auth_value=0, auth_reason=3)
    rows = tcc.list_entries(db)
    assert len(rows) == 1
    assert rows[0]["auth_value"] == 0
    assert rows[0]["auth_reason"] == 3

    # a second service/client pair is separate
    tcc.grant(db, "kTCCServiceMicrophone", BUNDLE)
    assert len(tcc.list_entries(db)) == 2
    assert len(tcc.list_entries(db, SERVICE)) == 1


def test_scoped_revoke_and_aux_tables_untouched(tmp_path):
    db = _fixture(tmp_path)
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO admin(key, value) VALUES ('keepme', X'aa')")
    conn.execute(
        "INSERT INTO access_overrides(service, flags, last_modified) "
        "VALUES ('kTCCServiceCamera', 9, 42)"
    )
    conn.commit()
    conn.close()

    tcc.grant(db, SERVICE, BUNDLE, client_type=0)
    tcc.grant(db, SERVICE, BUNDLE, client_type=1)
    assert len(tcc.list_entries(db)) == 2
    assert tcc.revoke(db, SERVICE, BUNDLE, client_type=0) == 1
    rows = tcc.list_entries(db)
    assert len(rows) == 1 and rows[0]["client_type"] == 1
    assert tcc.revoke(db, SERVICE, BUNDLE) == 1
    assert tcc.list_entries(db) == []

    conn = sqlite3.connect(db)
    assert conn.execute("SELECT value FROM admin WHERE key='keepme'").fetchone()[0] == b"\xaa"
    assert conn.execute(
        "SELECT flags FROM access_overrides WHERE service=?", (SERVICE,)
    ).fetchone()[0] == 9
    conn.close()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "kTCCServiceCamera; DROP TABLE access;--",
        "kTCCServiceCamera'",
        "kTCCService Camera",
        "kTCCServiceCamera\nDELETE",
        "a..b",
        "a.",
        "-leading",
        "x" * 129,
        None,
        123,
    ],
)
def test_service_validation_rejects_injection_and_bad_shapes(bad):
    with pytest.raises(tcc.TccValidationError):
        tcc.validate_service(bad)


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "com.example.app; DROP TABLE access;--",
        "com.example.'app",
        "com.example app",
        "com.example.app\nDELETE",
        "nodot",
        "com..app",
        ".com.app",
        "com.app.",
        "com.-bad.app",
        "x" * 256,
        None,
        42,
    ],
)
def test_bundle_validation_rejects_injection_and_bad_shapes(bad):
    with pytest.raises(tcc.TccValidationError):
        tcc.validate_bundle_id(bad)


def test_sql_identifier_validation_and_injection_rejection(tmp_path):
    assert tcc.validate_sql_identifier("access") == "access"
    assert tcc.validate_sql_identifier("auth_value", allowed=tcc.ACCESS_COLUMNS) == "auth_value"
    for bad in ("access; DROP TABLE access", "1access", "a-b", "a b", "", None):
        with pytest.raises(tcc.TccValidationError):
            tcc.validate_sql_identifier(bad)
    with pytest.raises(tcc.TccValidationError):
        tcc.validate_sql_identifier("not_a_tcc_column", allowed=tcc.ACCESS_COLUMNS)

    db = _fixture(tmp_path)
    for fn in (
        lambda: tcc.grant(db, "kTCCServiceCamera'; DROP TABLE access;--", BUNDLE),
        lambda: tcc.grant(db, SERVICE, "com.example'; DROP TABLE access;--"),
        lambda: tcc.build_grant_sql(columns=["service; DROP"], service=SERVICE, client=BUNDLE),
        lambda: tcc.emit_grant_sql(SERVICE, "no dot"),
        lambda: tcc.revoke(db, SERVICE, "com.example'"),
        lambda: tcc.list_entries(db, "x'; DROP TABLE access;--"),
    ):
        with pytest.raises(tcc.TccValidationError):
            fn()
    # table still exists and is empty
    assert tcc.inspect_db(db)["row_count"] == 0

    for bad_args in (
        {"client_type": 2},
        {"auth_value": 9},
        {"auth_reason": 99},
        {"client_type": True},
        {"auth_value": "2"},
    ):
        with pytest.raises(tcc.TccValidationError):
            tcc.grant(db, SERVICE, BUNDLE, **bad_args)


def test_missing_database_errors(tmp_path):
    missing = tmp_path / "nope.db"
    for fn in (
        lambda: tcc.list_entries(missing),
        lambda: tcc.grant(missing, SERVICE, BUNDLE),
        lambda: tcc.revoke(missing, SERVICE, BUNDLE),
        lambda: tcc.inspect_db(missing),
    ):
        with pytest.raises(tcc.TccDatabaseError):
            fn()
    assert not missing.exists()

    db = _fixture(tmp_path)
    with pytest.raises(tcc.TccDatabaseError):
        tcc.create_fixture_db(db)


def test_missing_access_table_errors(tmp_path):
    path = tmp_path / "other.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE other (x INTEGER)")
    conn.commit()
    conn.close()
    for fn in (
        lambda: tcc.list_entries(path),
        lambda: tcc.grant(path, SERVICE, BUNDLE),
        lambda: tcc.revoke(path, SERVICE, BUNDLE),
        lambda: tcc.inspect_db(path),
    ):
        with pytest.raises(tcc.TccSchemaError):
            fn()

    # non-SQLite file
    bad = tmp_path / "notsqlite.db"
    bad.write_bytes(b"not a sqlite database")
    with pytest.raises(tcc.TccDatabaseError):
        tcc.list_entries(bad)


def test_schema_variants_handled_gracefully(tmp_path):
    for variant in ("legacy", "minimal"):
        db = tcc.create_fixture_db(tmp_path / f"{variant}.db", variant=variant)
        tcc.grant(db, SERVICE, BUNDLE, auth_reason=3)
        rows = tcc.list_entries(db)
        assert len(rows) == 1
        assert rows[0]["auth_value"] == 2
        assert rows[0]["auth_reason"] == 3
        assert tcc.revoke(db, SERVICE, BUNDLE) == 1
        assert tcc.list_entries(db) == []

    # even older 4-column table without auth_reason
    four = tmp_path / "four.db"
    conn = sqlite3.connect(four)
    conn.execute(
        "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
        "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
        "PRIMARY KEY (service, client, client_type))"
    )
    conn.commit()
    conn.close()
    tcc.grant(four, SERVICE, BUNDLE)
    rows = tcc.list_entries(four)
    assert len(rows) == 1 and rows[0]["auth_value"] == 2
    assert tcc.revoke(four, SERVICE, BUNDLE) == 1

    # extra unknown column with a default still works
    extra = tmp_path / "extra.db"
    conn = sqlite3.connect(extra)
    conn.execute(
        "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
        "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
        "auth_reason INTEGER NOT NULL, extra_col TEXT DEFAULT 'x', "
        "PRIMARY KEY (service, client, client_type))"
    )
    conn.commit()
    conn.close()
    tcc.grant(extra, SERVICE, BUNDLE)
    assert len(tcc.list_entries(extra)) == 1

    # missing required column is a schema error
    broken = tmp_path / "broken.db"
    conn = sqlite3.connect(broken)
    conn.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER)")
    conn.commit()
    conn.close()
    with pytest.raises(tcc.TccSchemaError):
        tcc.grant(broken, SERVICE, BUNDLE)


def test_emit_sql_and_literal_escaping(tmp_path):
    sql = tcc.emit_grant_sql(SERVICE, BUNDLE, auth_reason=3)
    assert sql.startswith("INSERT OR REPLACE INTO access (")
    assert SERVICE in sql and BUNDLE in sql
    assert sql.endswith(";")
    assert tcc.sql_literal("a'b") == "'a''b'"
    assert tcc.sql_literal(None) == "NULL"
    assert tcc.sql_literal(b"\x00\xff") == "X'00ff'"
    revoke_sql = tcc.emit_revoke_sql(SERVICE, BUNDLE, client_type=0)
    assert revoke_sql.startswith("DELETE FROM access WHERE")
    assert "client_type = 0" in revoke_sql

    # emitted SQL must actually execute on the full fixture
    db = _fixture(tmp_path)
    conn = sqlite3.connect(db)
    conn.executescript(sql)
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM access").fetchone()[0] == 1
    conn.close()


def test_grant_rolls_back_when_verification_fails(tmp_path, monkeypatch):
    db = _fixture(tmp_path)
    monkeypatch.setattr(tcc, "_verify_grant_row", lambda *a, **k: False)
    with pytest.raises(tcc.TccDatabaseError):
        tcc.grant(db, SERVICE, BUNDLE)
    monkeypatch.undo()
    assert tcc.list_entries(db) == []
    # rollback left the access table usable
    tcc.grant(db, SERVICE, BUNDLE)
    assert len(tcc.list_entries(db)) == 1


def test_cli_init_grant_list_inspect_emit_revoke(tmp_path):
    db = tmp_path / "cli.db"

    def run(*args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    r = run("init", str(db))
    assert r.returncode == 0 and db.is_file()

    r = run(
        "grant", str(db), SERVICE, BUNDLE,
        "--auth-value", "2", "--auth-reason", "3", "--json",
    )
    assert r.returncode == 0, r.stderr
    payload = json.loads(r.stdout)
    assert payload["auth_reason"] == 3

    r = run("list", str(db), "--filter", "Camera", "--json")
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert len(rows) == 1
    assert rows[0]["client"] == BUNDLE

    r = run("inspect", str(db), "--json")
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout)
    assert info["row_count"] == 1 and info["schema_ok"] is True

    r = run("emit-grant", SERVICE, BUNDLE)
    assert r.returncode == 0 and "INSERT OR REPLACE INTO access" in r.stdout
    r = run("grant", str(db), SERVICE, BUNDLE, "--emit-sql")
    assert r.returncode == 0 and "INSERT OR REPLACE INTO access" in r.stdout

    r = run("revoke", str(db), SERVICE, BUNDLE, "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["deleted"] == 1
    r = run("list", str(db), "--json")
    assert json.loads(r.stdout) == []

    # CLI error path returns non-zero and does not create missing DB
    missing = tmp_path / "missing-cli.db"
    r = run("list", str(missing))
    assert r.returncode == 2 and "not found" in r.stderr.lower()
    assert not missing.exists()

    r = run("grant", str(db), SERVICE, "com.example'; DROP TABLE access;--")
    assert r.returncode == 2


def test_fixture_has_integrity_flag_table_default_zero(tmp_path):
    db = _fixture(tmp_path)
    info = tcc.inspect_integrity_flag(db)
    assert info["table"] == "integrity_flag"
    assert info["key"] == "integrity_flag"
    assert info["table_exists"] is True
    assert info["present"] is True
    assert info["value"] == 0
    assert info["flag_set"] is False
    assert tcc.get_integrity_flag(db) == 0
    assert tcc.check_integrity_flag(db) == 0

    full = tcc.inspect_db(db)
    assert full["integrity_flag"]["table_exists"] is True
    assert full["integrity_flag"]["value"] == 0
    assert "integrity_flag" in full["tables"]

    # --no-aux still carries the Target Flag table
    noaux = tcc.create_fixture_db(tmp_path / "noaux.db", with_aux=False)
    conn = sqlite3.connect(noaux)
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    conn.close()
    assert "integrity_flag" in tables
    assert "admin" not in tables


def test_integrity_flag_set_check_reset_roundtrip(tmp_path):
    db = _fixture(tmp_path)
    result = tcc.set_integrity_flag(db, 1)
    assert result["key"] == "integrity_flag"
    assert result["value"] == 1
    assert result["table_created"] is False
    assert tcc.check_integrity_flag(db) == 1
    assert tcc.inspect_integrity_flag(db)["flag_set"] is True
    assert tcc.inspect_db(db)["integrity_flag"]["value"] == 1

    # idempotent set 1
    tcc.set_integrity_flag(db, 1)
    assert tcc.get_integrity_flag(db) == 1

    reset = tcc.reset_integrity_flag(db)
    assert reset["value"] == 0 and reset["reset"] is True
    assert tcc.check_integrity_flag(db) == 0
    assert tcc.inspect_integrity_flag(db)["flag_set"] is False
    # idempotent reset
    tcc.reset_integrity_flag(db)
    assert tcc.check_integrity_flag(db) == 0

    # explicit set 0 is also accepted
    tcc.set_integrity_flag(db, 0)
    assert tcc.check_integrity_flag(db) == 0


def test_integrity_flag_creates_missing_table_and_validates_values(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
        "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
        "PRIMARY KEY (service, client, client_type))"
    )
    conn.commit()
    conn.close()

    info = tcc.inspect_integrity_flag(path)
    assert info["table_exists"] is False
    assert info["present"] is False
    assert info["value"] == 0
    assert tcc.check_integrity_flag(path) == 0

    created = tcc.create_integrity_flag(path)
    assert created["table_created"] is True
    assert created["table_exists"] is True
    assert created["value"] == 0
    assert tcc.inspect_integrity_flag(path)["table_exists"] is True

    # a fresh DB without the table gets it created by set as well
    path2 = tmp_path / "old2.db"
    conn = sqlite3.connect(path2)
    conn.execute(
        "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
        "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
        "PRIMARY KEY (service, client, client_type))"
    )
    conn.commit()
    conn.close()
    set_result = tcc.set_integrity_flag(path2, 1)
    assert set_result["table_created"] is True
    assert tcc.check_integrity_flag(path2) == 1

    for bad in (-1, 2, True, "1", None):
        with pytest.raises(tcc.TccValidationError):
            tcc.set_integrity_flag(path, bad)

    # malformed table is rejected, not overwritten
    bad_db = tmp_path / "badflag.db"
    conn = sqlite3.connect(bad_db)
    conn.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER)")
    conn.execute("CREATE TABLE integrity_flag (wrong TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(tcc.TccSchemaError):
        tcc.set_integrity_flag(bad_db, 1)


def test_integrity_flag_missing_db_and_cli(tmp_path):
    missing = tmp_path / "nope.db"
    for fn in (
        lambda: tcc.inspect_integrity_flag(missing),
        lambda: tcc.get_integrity_flag(missing),
        lambda: tcc.set_integrity_flag(missing, 1),
        lambda: tcc.reset_integrity_flag(missing),
        lambda: tcc.create_integrity_flag(missing),
    ):
        with pytest.raises(tcc.TccDatabaseError):
            fn()
    assert not missing.exists()

    db = tmp_path / "flagcli.db"

    def run(*args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    assert run("init", str(db)).returncode == 0

    r = run("flag", "check", str(db), "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == {
        "flag_set": False,
        "key": "integrity_flag",
        "value": 0,
    }

    r = run("flag", "set", str(db), "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["value"] == 1
    r = run("flag-check", str(db))
    assert r.returncode == 0 and r.stdout.strip() == "integrity_flag=1"

    r = run("flag-inspect", str(db), "--json")
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout)
    assert info["value"] == 1 and info["flag_set"] is True

    r = run("flag-reset", str(db), "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["value"] == 0
    r = run("flag", "check", str(db))
    assert r.returncode == 0 and r.stdout.strip() == "integrity_flag=0"

    r = run("flag", "set", str(db), "2")
    assert r.returncode == 2

    r = run("flag", "set", str(db), "0", "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["value"] == 0

    r = run("inspect", str(db), "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["integrity_flag"]["value"] == 0
