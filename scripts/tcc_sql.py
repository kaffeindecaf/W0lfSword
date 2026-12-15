#!/usr/bin/env python3
"""Host-side TCC.db SQL helper for W0lfSword (Chain B / C2.1 / BB-007).

Mirrors the on-device kexploit/tcc_escape.m SQL contract:
  * create a TCC.db-compatible fixture schema for host tests,
  * strictly validate TCC services, bundle ids and SQL identifiers,
  * build parameterized INSERT OR REPLACE / DELETE statements for the
    `access` table (all 17 modern TCC columns, adapting to schema variants),
  * grant / revoke / list / inspect a pulled or fixture TCC.db,
  * manage Apple Security Bounty's TCC Target Flag (`integrity_flag` table,
    key='integrity_flag', value 0/1): create/inspect/set/reset/check,
  * emit literal SQL for the on-device module or manual inspection.

Only the `access` and `integrity_flag` tables are ever written. Values are
always bound parameters; identifiers are whitelisted before interpolation.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

DB_PATH_DEFAULT = "/private/var/mobile/Library/TCC/TCC.db"
BACKUP_PATH_DEFAULT = "/tmp/TCC.db.w0lfsword.bak"

ACCESS_COLUMNS: tuple[str, ...] = (
    "service",
    "client",
    "client_type",
    "auth_value",
    "auth_reason",
    "auth_version",
    "csreq",
    "policy_id",
    "indirect_object_identifier_type",
    "indirect_object_identifier",
    "indirect_object_code_identity",
    "flags",
    "last_modified",
    "pid",
    "pid_version",
    "boot_uuid",
    "last_reminded",
)
TCC_ACCESS_COLUMNS = ACCESS_COLUMNS

REQUIRED_COLUMNS: tuple[str, ...] = (
    "service",
    "client",
    "client_type",
    "auth_value",
)

DEFAULT_CLIENT_TYPE = 0
DEFAULT_AUTH_VALUE = 2
DEFAULT_AUTH_REASON = 4
AUTH_REASON_USER_SET = 3
AUTH_REASON_SYSTEM_SET = 4
DEFAULT_AUTH_VERSION = 1
DEFAULT_INDIRECT_OBJECT_IDENTIFIER_TYPE = 0
DEFAULT_INDIRECT_OBJECT_IDENTIFIER = "UNUSED"
DEFAULT_BOOT_UUID = "UNUSED"
DEFAULT_FLAGS = 0
DEFAULT_LAST_REMINDED = 0

INTEGRITY_FLAG_TABLE = "integrity_flag"
INTEGRITY_FLAG_KEY = "integrity_flag"
INTEGRITY_FLAG_VALUES = (0, 1)
INTEGRITY_FLAG_CREATE_SQL = (
    "CREATE TABLE IF NOT EXISTS integrity_flag ("
    "key TEXT NOT NULL PRIMARY KEY, value INTEGER NOT NULL)"
)

CLIENT_TYPE_VALUES = (0, 1)
AUTH_VALUE_VALUES = (0, 1, 2, 3)
AUTH_REASON_VALUES = tuple(range(0, 8))

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_BUNDLE_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?)+$"
)
_SERVICE_MAX = 128
_BUNDLE_MAX = 255
_FILTER_MAX = 128


class TccError(Exception):
    """Base class for all tcc_sql errors."""


class TccValidationError(TccError, ValueError):
    """A service, bundle id, identifier, or numeric argument was rejected."""


class TccSchemaError(TccError):
    """The database exists but lacks a usable access table/columns."""


class TccDatabaseError(TccError):
    """The database is missing, unreadable, not SQLite, or an SQL op failed."""


def validate_sql_identifier(identifier: Any, allowed: Optional[Iterable[str]] = None) -> str:
    """Validate a bare SQL identifier (table/column name)."""
    if not isinstance(identifier, str) or not identifier:
        raise TccValidationError("SQL identifier must be a non-empty string")
    if not _IDENTIFIER_RE.fullmatch(identifier):
        raise TccValidationError(f"invalid SQL identifier: {identifier!r}")
    if allowed is not None and identifier not in set(allowed):
        raise TccValidationError(f"SQL identifier not allowed: {identifier!r}")
    return identifier


def validate_service(service: Any) -> str:
    """Strictly validate a TCC service name (e.g. kTCCServiceCamera)."""
    if not isinstance(service, str) or not service:
        raise TccValidationError("service must be a non-empty string")
    if len(service) > _SERVICE_MAX:
        raise TccValidationError("service is too long")
    if not _TOKEN_RE.fullmatch(service) or ".." in service or service.endswith("."):
        raise TccValidationError(f"invalid service name: {service!r}")
    return service


def validate_bundle_id(bundle_id: Any) -> str:
    """Strictly validate a bundle identifier (e.g. com.example.app)."""
    if not isinstance(bundle_id, str) or not bundle_id:
        raise TccValidationError("bundle id must be a non-empty string")
    if len(bundle_id) > _BUNDLE_MAX:
        raise TccValidationError("bundle id is too long")
    if not _BUNDLE_RE.fullmatch(bundle_id) or ".." in bundle_id:
        raise TccValidationError(f"invalid bundle id: {bundle_id!r}")
    return bundle_id


def validate_filter(filter_value: Any) -> str:
    """Strictly validate a list filter substring (empty means no filter)."""
    if filter_value is None:
        return ""
    if not isinstance(filter_value, str):
        raise TccValidationError("filter must be a string")
    if filter_value == "":
        return ""
    if len(filter_value) > _FILTER_MAX:
        raise TccValidationError("filter is too long")
    if not _TOKEN_RE.fullmatch(filter_value) or ".." in filter_value or filter_value.endswith("."):
        raise TccValidationError(f"invalid filter: {filter_value!r}")
    return filter_value


def _validate_int(name: str, value: Any, allowed: Sequence[int]) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TccValidationError(f"{name} must be an integer")
    if value not in allowed:
        raise TccValidationError(f"{name} must be one of {tuple(allowed)}")
    return value


def _validate_grant_args(
    service: Any,
    client: Any,
    client_type: Any,
    auth_value: Any,
    auth_reason: Any,
) -> tuple[str, str, int, int, int]:
    service = validate_service(service)
    client = validate_bundle_id(client)
    client_type = _validate_int("client_type", client_type, CLIENT_TYPE_VALUES)
    auth_value = _validate_int("auth_value", auth_value, AUTH_VALUE_VALUES)
    auth_reason = _validate_int("auth_reason", auth_reason, AUTH_REASON_VALUES)
    return service, client, client_type, auth_value, auth_reason


def _normalize_columns(columns: Optional[Sequence[str]]) -> list[str]:
    if columns is None:
        cols = list(ACCESS_COLUMNS)
    else:
        cols = list(columns)
        if not cols:
            raise TccValidationError("column list must not be empty")
    seen: set[str] = set()
    for col in cols:
        validate_sql_identifier(col, allowed=ACCESS_COLUMNS)
        if col in seen:
            raise TccValidationError(f"duplicate column: {col}")
        seen.add(col)
    missing = [c for c in REQUIRED_COLUMNS if c not in seen]
    if missing:
        raise TccValidationError(
            "column list missing required access columns: " + ", ".join(missing)
        )
    return cols


def _grant_values(
    service: str,
    client: str,
    client_type: int,
    auth_value: int,
    auth_reason: int,
    *,
    auth_version: int = DEFAULT_AUTH_VERSION,
    csreq: Any = None,
    policy_id: Any = None,
    indirect_object_identifier_type: int = DEFAULT_INDIRECT_OBJECT_IDENTIFIER_TYPE,
    indirect_object_identifier: str = DEFAULT_INDIRECT_OBJECT_IDENTIFIER,
    indirect_object_code_identity: Any = None,
    flags: int = DEFAULT_FLAGS,
    last_modified: Optional[int] = None,
    pid: Any = None,
    pid_version: Any = None,
    boot_uuid: str = DEFAULT_BOOT_UUID,
    last_reminded: int = DEFAULT_LAST_REMINDED,
) -> dict[str, Any]:
    service, client, client_type, auth_value, auth_reason = _validate_grant_args(
        service, client, client_type, auth_value, auth_reason
    )
    if isinstance(auth_version, bool) or not isinstance(auth_version, int) or auth_version < 0:
        raise TccValidationError("auth_version must be a non-negative integer")
    if isinstance(indirect_object_identifier_type, bool) or not isinstance(
        indirect_object_identifier_type, int
    ) or indirect_object_identifier_type < 0:
        raise TccValidationError("indirect_object_identifier_type must be a non-negative integer")
    if not isinstance(indirect_object_identifier, str) or not indirect_object_identifier:
        raise TccValidationError("indirect_object_identifier must be a non-empty string")
    if not isinstance(boot_uuid, str) or not boot_uuid:
        raise TccValidationError("boot_uuid must be a non-empty string")
    if isinstance(flags, bool) or not isinstance(flags, int):
        raise TccValidationError("flags must be an integer")
    if isinstance(last_reminded, bool) or not isinstance(last_reminded, int):
        raise TccValidationError("last_reminded must be an integer")
    if last_modified is None:
        last_modified = int(time.time())
    if isinstance(last_modified, bool) or not isinstance(last_modified, int):
        raise TccValidationError("last_modified must be an integer")
    for nullable_name, nullable_value in (
        ("policy_id", policy_id),
        ("pid", pid),
        ("pid_version", pid_version),
    ):
        if nullable_value is not None and (
            isinstance(nullable_value, bool) or not isinstance(nullable_value, int)
        ):
            raise TccValidationError(f"{nullable_name} must be an integer or None")
    return {
        "service": service,
        "client": client,
        "client_type": client_type,
        "auth_value": auth_value,
        "auth_reason": auth_reason,
        "auth_version": auth_version,
        "csreq": csreq,
        "policy_id": policy_id,
        "indirect_object_identifier_type": indirect_object_identifier_type,
        "indirect_object_identifier": indirect_object_identifier,
        "indirect_object_code_identity": indirect_object_code_identity,
        "flags": flags,
        "last_modified": last_modified,
        "pid": pid,
        "pid_version": pid_version,
        "boot_uuid": boot_uuid,
        "last_reminded": last_reminded,
    }


def build_grant_sql(
    columns: Optional[Sequence[str]] = None,
    *,
    service: str,
    client: str,
    client_type: int = DEFAULT_CLIENT_TYPE,
    auth_value: int = DEFAULT_AUTH_VALUE,
    auth_reason: int = DEFAULT_AUTH_REASON,
    **kwargs: Any,
) -> tuple[str, tuple[Any, ...]]:
    """Build (sql, params) for a parameterized INSERT OR REPLACE into access."""
    cols = _normalize_columns(columns)
    values = _grant_values(service, client, client_type, auth_value, auth_reason, **kwargs)
    placeholders = ", ".join("?" for _ in cols)
    sql = f"INSERT OR REPLACE INTO access ({', '.join(cols)}) VALUES ({placeholders})"
    return sql, tuple(values[c] for c in cols)


def build_revoke_sql(
    service: str,
    client: str,
    client_type: Optional[int] = None,
) -> tuple[str, tuple[Any, ...]]:
    """Build (sql, params) for a parameterized DELETE from access."""
    service = validate_service(service)
    client = validate_bundle_id(client)
    if client_type is None:
        return "DELETE FROM access WHERE service = ? AND client = ?", (service, client)
    client_type = _validate_int("client_type", client_type, CLIENT_TYPE_VALUES)
    return (
        "DELETE FROM access WHERE service = ? AND client = ? AND client_type = ?",
        (service, client, client_type),
    )


def sql_literal(value: Any) -> str:
    """Render a Python value as a safe SQL literal (for emitted SQL only)."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytes):
        return "X'" + value.hex() + "'"
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    raise TccValidationError(f"unsupported SQL literal type: {type(value).__name__}")


def emit_grant_sql(
    service: str,
    client: str,
    client_type: int = DEFAULT_CLIENT_TYPE,
    auth_value: int = DEFAULT_AUTH_VALUE,
    auth_reason: int = DEFAULT_AUTH_REASON,
    *,
    columns: Optional[Sequence[str]] = None,
    **kwargs: Any,
) -> str:
    """Emit literal INSERT OR REPLACE SQL (validated values, escaped)."""
    cols = _normalize_columns(columns)
    values = _grant_values(service, client, client_type, auth_value, auth_reason, **kwargs)
    rendered = ", ".join(sql_literal(values[c]) for c in cols)
    return f"INSERT OR REPLACE INTO access ({', '.join(cols)}) VALUES ({rendered});"


def emit_revoke_sql(
    service: str,
    client: str,
    client_type: Optional[int] = None,
) -> str:
    """Emit literal DELETE SQL (validated values, escaped)."""
    service = validate_service(service)
    client = validate_bundle_id(client)
    if client_type is None:
        return (
            f"DELETE FROM access WHERE service = {sql_literal(service)} "
            f"AND client = {sql_literal(client)};"
        )
    client_type = _validate_int("client_type", client_type, CLIENT_TYPE_VALUES)
    return (
        f"DELETE FROM access WHERE service = {sql_literal(service)} "
        f"AND client = {sql_literal(client)} "
        f"AND client_type = {sql_literal(client_type)};"
    )


_FIXTURE_FULL_SQL = """
CREATE TABLE access (
    service TEXT NOT NULL,
    client TEXT NOT NULL,
    client_type INTEGER NOT NULL,
    auth_value INTEGER NOT NULL,
    auth_reason INTEGER NOT NULL,
    auth_version INTEGER NOT NULL DEFAULT 1,
    csreq BLOB,
    policy_id INTEGER,
    indirect_object_identifier_type INTEGER NOT NULL DEFAULT 0,
    indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED',
    indirect_object_code_identity BLOB,
    flags INTEGER NOT NULL DEFAULT 0,
    last_modified INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER)),
    pid INTEGER,
    pid_version INTEGER,
    boot_uuid TEXT NOT NULL DEFAULT 'UNUSED',
    last_reminded INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (
        service, client, client_type,
        indirect_object_identifier_type, indirect_object_identifier
    )
);
"""

_FIXTURE_LEGACY_SQL = """
CREATE TABLE access (
    service TEXT NOT NULL,
    client TEXT NOT NULL,
    client_type INTEGER NOT NULL,
    auth_value INTEGER NOT NULL,
    auth_reason INTEGER NOT NULL,
    auth_version INTEGER NOT NULL DEFAULT 1,
    csreq BLOB,
    policy_id INTEGER,
    indirect_object_identifier_type INTEGER NOT NULL DEFAULT 0,
    indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED',
    indirect_object_code_identity BLOB,
    flags INTEGER NOT NULL DEFAULT 0,
    last_modified INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER)),
    PRIMARY KEY (
        service, client, client_type,
        indirect_object_identifier_type, indirect_object_identifier
    )
);
"""

_FIXTURE_MINIMAL_SQL = """
CREATE TABLE access (
    service TEXT NOT NULL,
    client TEXT NOT NULL,
    client_type INTEGER NOT NULL,
    auth_value INTEGER NOT NULL,
    auth_reason INTEGER NOT NULL,
    PRIMARY KEY (service, client, client_type)
);
"""

_FIXTURE_INTEGRITY_FLAG_SQL = """
CREATE TABLE integrity_flag (
    key TEXT NOT NULL PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT OR IGNORE INTO integrity_flag(key, value)
    VALUES ('integrity_flag', 0);
"""

_FIXTURE_AUX_SQL = """
CREATE TABLE access_overrides (
    service TEXT NOT NULL PRIMARY KEY,
    flags INTEGER,
    last_modified INTEGER
);
CREATE TABLE admin (
    key TEXT NOT NULL PRIMARY KEY,
    value BLOB
);
"""

_FIXTURE_VARIANTS: dict[str, str] = {
    "full": _FIXTURE_FULL_SQL,
    "legacy": _FIXTURE_LEGACY_SQL,
    "minimal": _FIXTURE_MINIMAL_SQL,
}


def create_fixture_schema(
    conn: sqlite3.Connection,
    variant: str = "full",
    with_aux: bool = True,
) -> None:
    """Create a TCC.db-compatible fixture schema on an open connection."""
    if variant not in _FIXTURE_VARIANTS:
        raise TccValidationError(
            f"unknown fixture variant {variant!r}; expected one of {sorted(_FIXTURE_VARIANTS)}"
        )
    sql = _FIXTURE_VARIANTS[variant] + _FIXTURE_INTEGRITY_FLAG_SQL
    if with_aux:
        sql += _FIXTURE_AUX_SQL
    try:
        conn.executescript(sql)
        conn.commit()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"failed to create fixture schema: {exc}") from exc


def create_fixture_db(
    db_path: os.PathLike[str] | str,
    variant: str = "full",
    with_aux: bool = True,
    overwrite: bool = False,
) -> Path:
    """Create a new TCC.db-compatible fixture file at db_path."""
    path = Path(db_path)
    if path.exists():
        if not overwrite:
            raise TccDatabaseError(f"fixture database already exists: {path}")
        path.unlink()
    if path.parent and not path.parent.exists():
        raise TccDatabaseError(f"parent directory does not exist: {path.parent}")
    try:
        conn = sqlite3.connect(str(path), isolation_level=None)
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot create fixture database {path}: {exc}") from exc
    try:
        create_fixture_schema(conn, variant=variant, with_aux=with_aux)
    except Exception:
        conn.close()
        try:
            path.unlink()
        except OSError:
            pass
        raise
    finally:
        conn.close()
    return path


init_fixture_db = create_fixture_db
init_fixture = create_fixture_db


def _connect(db_path: os.PathLike[str] | str) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.is_file():
        raise TccDatabaseError(f"TCC database not found: {path}")
    try:
        conn = sqlite3.connect(str(path), isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot open TCC database {path}: {exc}") from exc
    return conn


def validate_integrity_flag_value(value: Any) -> int:
    """Validate an integrity_flag value (must be integer 0 or 1)."""
    return _validate_int("integrity_flag", value, INTEGRITY_FLAG_VALUES)


def _integrity_flag_table_exists(conn: sqlite3.Connection) -> bool:
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            (INTEGRITY_FLAG_TABLE,),
        ).fetchone()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot read schema: {exc}") from exc
    return row is not None


def _integrity_flag_columns(conn: sqlite3.Connection) -> list[str]:
    try:
        rows = conn.execute(
            f"PRAGMA table_info('{INTEGRITY_FLAG_TABLE}')"
        ).fetchall()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot inspect integrity_flag table: {exc}") from exc
    cols: list[str] = []
    for row in rows:
        try:
            name = row[1]
        except (IndexError, TypeError):
            continue
        if isinstance(name, str):
            cols.append(name)
    return cols


def _validate_integrity_flag_columns(cols: Sequence[str]) -> None:
    present = set(cols)
    missing = [c for c in ("key", "value") if c not in present]
    if missing:
        raise TccSchemaError(
            "integrity_flag table missing required column(s): " + ", ".join(missing)
        )


def _ensure_integrity_flag_table(conn: sqlite3.Connection) -> bool:
    """Create integrity_flag if absent; returns True when it was created."""
    if _integrity_flag_table_exists(conn):
        _validate_integrity_flag_columns(_integrity_flag_columns(conn))
        return False
    try:
        conn.execute(INTEGRITY_FLAG_CREATE_SQL)
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot create integrity_flag table: {exc}") from exc
    _validate_integrity_flag_columns(_integrity_flag_columns(conn))
    return True


def _read_integrity_flag(conn: sqlite3.Connection) -> tuple[bool, list[str], bool, Optional[int]]:
    table_exists = _integrity_flag_table_exists(conn)
    if not table_exists:
        return False, [], False, None
    cols = _integrity_flag_columns(conn)
    _validate_integrity_flag_columns(cols)
    try:
        row = conn.execute(
            f"SELECT value FROM {INTEGRITY_FLAG_TABLE} WHERE key = ? LIMIT 1",
            (INTEGRITY_FLAG_KEY,),
        ).fetchone()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot read integrity_flag: {exc}") from exc
    if row is None:
        return True, cols, False, None
    try:
        value = int(row[0])
    except (TypeError, ValueError) as exc:
        raise TccSchemaError(f"invalid integrity_flag value: {row[0]!r}") from exc
    if value not in INTEGRITY_FLAG_VALUES:
        raise TccSchemaError(f"invalid integrity_flag value: {value!r}")
    return True, cols, True, value


def create_integrity_flag(db_path: os.PathLike[str] | str) -> dict[str, Any]:
    """Create the integrity_flag table and seed key='integrity_flag' value 0."""
    conn = _connect(db_path)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            created = _ensure_integrity_flag_table(conn)
            conn.execute(
                f"INSERT OR IGNORE INTO {INTEGRITY_FLAG_TABLE} (key, value) "
                "VALUES (?, ?)",
                (INTEGRITY_FLAG_KEY, 0),
            )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise TccDatabaseError(f"integrity_flag create failed: {exc}") from exc
        except TccError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        table_exists, cols, present, value = _read_integrity_flag(conn)
    finally:
        conn.close()
    return {
        "key": INTEGRITY_FLAG_KEY,
        "value": value if present and value is not None else 0,
        "present": present,
        "table_exists": table_exists,
        "table_created": created,
        "columns": cols,
    }


def inspect_integrity_flag(db_path: os.PathLike[str] | str) -> dict[str, Any]:
    """Return table/row/value details for the TCC Target Flag."""
    path = Path(db_path)
    conn = _connect(path)
    try:
        try:
            table_exists, cols, present, value = _read_integrity_flag(conn)
            row_count = 0
            if table_exists:
                row_count = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM {INTEGRITY_FLAG_TABLE}"
                    ).fetchone()[0]
                )
        except sqlite3.Error as exc:
            raise TccDatabaseError(f"integrity_flag inspect failed: {exc}") from exc
    finally:
        conn.close()
    effective_value = value if value is not None else 0
    return {
        "path": str(path),
        "table": INTEGRITY_FLAG_TABLE,
        "key": INTEGRITY_FLAG_KEY,
        "table_exists": table_exists,
        "columns": cols,
        "present": present,
        "row_count": row_count,
        "value": effective_value,
        "flag_set": effective_value == 1,
    }


def get_integrity_flag(db_path: os.PathLike[str] | str) -> int:
    """Return the integrity_flag value (0/1); missing table/row means 0."""
    conn = _connect(db_path)
    try:
        _, _, present, value = _read_integrity_flag(conn)
    finally:
        conn.close()
    if not present or value is None:
        return 0
    return value


check_integrity_flag = get_integrity_flag


def set_integrity_flag(
    db_path: os.PathLike[str] | str, value: int = 1
) -> dict[str, Any]:
    """Set the TCC Target Flag in a transaction, verifying the read-back."""
    value = validate_integrity_flag_value(value)
    conn = _connect(db_path)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            created = _ensure_integrity_flag_table(conn)
            conn.execute(
                f"INSERT OR REPLACE INTO {INTEGRITY_FLAG_TABLE} (key, value) "
                "VALUES (?, ?)",
                (INTEGRITY_FLAG_KEY, value),
            )
            row = conn.execute(
                f"SELECT value FROM {INTEGRITY_FLAG_TABLE} WHERE key = ? LIMIT 1",
                (INTEGRITY_FLAG_KEY,),
            ).fetchone()
            if row is None or int(row[0]) != value:
                raise TccDatabaseError(
                    "post-write verification failed for integrity_flag"
                )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise TccDatabaseError(f"integrity_flag set failed: {exc}") from exc
        except TccError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()
    return {
        "key": INTEGRITY_FLAG_KEY,
        "value": value,
        "table_created": created,
    }


def reset_integrity_flag(db_path: os.PathLike[str] | str) -> dict[str, Any]:
    """Reset the TCC Target Flag to 0 (idempotent)."""
    result = set_integrity_flag(db_path, 0)
    result["reset"] = True
    return result


def _access_columns(conn: sqlite3.Connection) -> list[str]:
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            ("access",),
        ).fetchone()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot read schema: {exc}") from exc
    if row is None:
        raise TccSchemaError("TCC database has no 'access' table")
    try:
        rows = conn.execute("PRAGMA table_info('access')").fetchall()
    except sqlite3.Error as exc:
        raise TccDatabaseError(f"cannot inspect access table: {exc}") from exc
    cols: list[str] = []
    for row in rows:
        try:
            name = row[1]
        except (IndexError, TypeError):
            continue
        if isinstance(name, str):
            cols.append(name)
    return cols


def _effective_columns(cols: Sequence[str]) -> list[str]:
    present = set(cols)
    missing = [c for c in REQUIRED_COLUMNS if c not in present]
    if missing:
        raise TccSchemaError(
            "access table missing required column(s): " + ", ".join(missing)
        )
    effective: list[str] = []
    for col in ACCESS_COLUMNS:
        if col in present:
            validate_sql_identifier(col, allowed=ACCESS_COLUMNS)
            effective.append(col)
    return effective


def _verify_grant_row(
    conn: sqlite3.Connection,
    cols: Sequence[str],
    service: str,
    client: str,
    client_type: int,
    auth_value: int,
    auth_reason: int,
) -> bool:
    present = set(cols)
    fields = ["auth_value"]
    if "auth_reason" in present:
        fields.append("auth_reason")
    where = ["service = ?", "client = ?", "client_type = ?"]
    params: list[Any] = [service, client, client_type]
    if "indirect_object_identifier_type" in present:
        where.append("indirect_object_identifier_type = ?")
        params.append(DEFAULT_INDIRECT_OBJECT_IDENTIFIER_TYPE)
    if "indirect_object_identifier" in present:
        where.append("indirect_object_identifier = ?")
        params.append(DEFAULT_INDIRECT_OBJECT_IDENTIFIER)
    sql = f"SELECT {', '.join(fields)} FROM access WHERE {' AND '.join(where)} LIMIT 1"
    row = conn.execute(sql, params).fetchone()
    if row is None:
        return False
    if int(row[0]) != auth_value:
        return False
    if "auth_reason" in present and int(row[1]) != auth_reason:
        return False
    return True


def grant(
    db_path: os.PathLike[str] | str,
    service: str,
    client: str,
    client_type: int = DEFAULT_CLIENT_TYPE,
    auth_value: int = DEFAULT_AUTH_VALUE,
    auth_reason: int = DEFAULT_AUTH_REASON,
    **kwargs: Any,
) -> dict[str, Any]:
    """Grant/update one TCC access row in a DB file, verified in a transaction."""
    # Validate before touching the database so bad input never opens it.
    service, client, client_type, auth_value, auth_reason = _validate_grant_args(
        service, client, client_type, auth_value, auth_reason
    )
    conn = _connect(db_path)
    try:
        cols = _access_columns(conn)
        effective = _effective_columns(cols)
        sql, params = build_grant_sql(
            effective,
            service=service,
            client=client,
            client_type=client_type,
            auth_value=auth_value,
            auth_reason=auth_reason,
            **kwargs,
        )
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(sql, params)
            if not _verify_grant_row(
                conn, effective, service, client, client_type, auth_value, auth_reason
            ):
                raise TccDatabaseError(
                    f"post-write verification failed for {service} / {client}"
                )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise TccDatabaseError(f"grant failed: {exc}") from exc
        except TccDatabaseError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()
    return {
        "service": service,
        "client": client,
        "client_type": client_type,
        "auth_value": auth_value,
        "auth_reason": auth_reason,
    }


def revoke(
    db_path: os.PathLike[str] | str,
    service: str,
    client: str,
    client_type: Optional[int] = None,
) -> int:
    """Revoke TCC access row(s) from a DB file; returns rows deleted."""
    service = validate_service(service)
    client = validate_bundle_id(client)
    if client_type is not None:
        client_type = _validate_int("client_type", client_type, CLIENT_TYPE_VALUES)
    conn = _connect(db_path)
    try:
        cols = _access_columns(conn)
        _effective_columns(cols)
        sql, params = build_revoke_sql(service, client, client_type)
        where = ["service = ?", "client = ?"]
        verify_params: list[Any] = [service, client]
        if client_type is not None:
            where.append("client_type = ?")
            verify_params.append(client_type)
        verify_sql = f"SELECT COUNT(*) FROM access WHERE {' AND '.join(where)}"
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(sql, params)
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            remaining = conn.execute(verify_sql, verify_params).fetchone()[0]
            if int(remaining) != 0:
                raise TccDatabaseError(
                    f"post-delete verification failed: {remaining} row(s) remain"
                )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise TccDatabaseError(f"revoke failed: {exc}") from exc
        except TccDatabaseError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()
    return deleted


def list_entries(
    db_path: os.PathLike[str] | str,
    filter_value: Optional[str] = None,
) -> list[dict[str, Any]]:
    """List access rows (optionally substring-filtered by service/client)."""
    filt = validate_filter(filter_value)
    conn = _connect(db_path)
    try:
        cols = _access_columns(conn)
        present = set(cols)
        missing = [c for c in REQUIRED_COLUMNS if c not in present]
        if missing:
            raise TccSchemaError(
                "access table missing required column(s): " + ", ".join(missing)
            )
        desired = [
            "service",
            "client",
            "client_type",
            "auth_value",
            "auth_reason",
            "auth_version",
            "last_modified",
            "flags",
        ]
        selected = [c for c in desired if c in present]
        for col in selected:
            validate_sql_identifier(col, allowed=ACCESS_COLUMNS)
        sql = f"SELECT {', '.join(selected)} FROM access"
        params: tuple[Any, ...] = ()
        if filt:
            sql += (
                " WHERE instr(lower(service), lower(?)) > 0"
                " OR instr(lower(client), lower(?)) > 0"
            )
            params = (filt, filt)
        sql += " ORDER BY service, client, client_type"
        try:
            rows = conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise TccDatabaseError(f"list failed: {exc}") from exc
    finally:
        conn.close()
    result: list[dict[str, Any]] = []
    for row in rows:
        result.append({col: row[col] for col in selected})
    return result


def inspect_db(db_path: os.PathLike[str] | str) -> dict[str, Any]:
    """Return schema/row summary for a TCC.db (requires access table)."""
    path = Path(db_path)
    conn = _connect(path)
    try:
        cols = _access_columns(conn)
        try:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                ).fetchall()
            ]
            count_row = conn.execute("SELECT COUNT(*) FROM access").fetchone()
            row_count = int(count_row[0]) if count_row is not None else 0
            flag_exists, flag_cols, flag_present, flag_value = _read_integrity_flag(conn)
            flag_rows = 0
            if flag_exists:
                flag_rows = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM {INTEGRITY_FLAG_TABLE}"
                    ).fetchone()[0]
                )
        except sqlite3.Error as exc:
            raise TccDatabaseError(f"inspect failed: {exc}") from exc
    finally:
        conn.close()
    present = set(cols)
    missing_required = [c for c in REQUIRED_COLUMNS if c not in present]
    flag_effective = flag_value if flag_value is not None else 0
    return {
        "path": str(path),
        "exists": path.is_file(),
        "tables": tables,
        "columns": cols,
        "missing_required": missing_required,
        "schema_ok": not missing_required,
        "row_count": row_count,
        "integrity_flag": {
            "table": INTEGRITY_FLAG_TABLE,
            "key": INTEGRITY_FLAG_KEY,
            "table_exists": flag_exists,
            "columns": flag_cols,
            "present": flag_present,
            "row_count": flag_rows,
            "value": flag_effective,
            "flag_set": flag_effective == 1,
        },
    }


# Common aliases.
list_access = list_entries
list_rows = list_entries
inspect = inspect_db
grant_access = grant
revoke_access = revoke
validate_identifier = validate_sql_identifier
validate_bundle = validate_bundle_id
grant_row_values = _grant_values
create_integrity_flag_table = create_integrity_flag
set_target_flag = set_integrity_flag
reset_target_flag = reset_integrity_flag
check_target_flag = check_integrity_flag


def _resolve_emit_columns(db_path: Optional[str], default: Sequence[str]) -> list[str]:
    if not db_path:
        return list(default)
    path = Path(db_path)
    if not path.is_file():
        return list(default)
    conn = None
    try:
        conn = _connect(path)
        cols = _access_columns(conn)
        return _effective_columns(cols)
    except TccError:
        return list(default)
    finally:
        if conn is not None:
            conn.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="W0lfSword TCC.db fixture/offline SQL tool (Chain B / C2.1)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create a TCC.db-compatible fixture")
    p_init.add_argument("db")
    p_init.add_argument("--variant", choices=sorted(_FIXTURE_VARIANTS), default="full")
    p_init.add_argument("--no-aux", action="store_true", help="omit access_overrides/admin")
    p_init.add_argument("--force", action="store_true", help="overwrite existing fixture")

    p_list = sub.add_parser("list", help="list access rows")
    p_list.add_argument("db")
    p_list.add_argument("--filter", default=None)
    p_list.add_argument("--json", action="store_true")

    p_grant = sub.add_parser("grant", help="insert/replace an access row")
    p_grant.add_argument("db")
    p_grant.add_argument("service")
    p_grant.add_argument("client")
    p_grant.add_argument("--client-type", type=int, default=DEFAULT_CLIENT_TYPE)
    p_grant.add_argument("--auth-value", type=int, default=DEFAULT_AUTH_VALUE)
    p_grant.add_argument("--auth-reason", type=int, default=DEFAULT_AUTH_REASON)
    p_grant.add_argument("--json", action="store_true")
    p_grant.add_argument(
        "--emit-sql",
        action="store_true",
        help="print literal SQL and do not modify the database",
    )

    p_revoke = sub.add_parser("revoke", help="delete access row(s)")
    p_revoke.add_argument("db")
    p_revoke.add_argument("service")
    p_revoke.add_argument("client")
    p_revoke.add_argument("--client-type", type=int, default=None)
    p_revoke.add_argument("--json", action="store_true")
    p_revoke.add_argument(
        "--emit-sql",
        action="store_true",
        help="print literal SQL and do not modify the database",
    )

    p_inspect = sub.add_parser("inspect", help="inspect access schema and row count")
    p_inspect.add_argument("db")
    p_inspect.add_argument("--json", action="store_true")

    p_flag = sub.add_parser(
        "flag", help="TCC Target Flag: create/inspect/set/reset/check integrity_flag"
    )
    p_flag.add_argument("action", choices=["create", "inspect", "set", "reset", "check"])
    p_flag.add_argument("db")
    p_flag.add_argument("value", nargs="?", type=int, default=None)
    p_flag.add_argument("--json", action="store_true")

    p_fc = sub.add_parser("flag-create", help="create the integrity_flag table")
    p_fc.add_argument("db")
    p_fc.add_argument("--json", action="store_true")

    p_fi = sub.add_parser("flag-inspect", help="inspect the integrity_flag table")
    p_fi.add_argument("db")
    p_fi.add_argument("--json", action="store_true")

    p_fs = sub.add_parser("flag-set", help="set integrity_flag to 1 (or VALUE)")
    p_fs.add_argument("db")
    p_fs.add_argument("value", nargs="?", type=int, default=None)
    p_fs.add_argument("--json", action="store_true")

    p_fr = sub.add_parser("flag-reset", help="reset integrity_flag to 0")
    p_fr.add_argument("db")
    p_fr.add_argument("--json", action="store_true")

    p_fk = sub.add_parser("flag-check", help="check the integrity_flag value")
    p_fk.add_argument("db")
    p_fk.add_argument("--json", action="store_true")

    p_eg = sub.add_parser("emit-grant", help="emit literal grant SQL (no DB needed)")
    p_eg.add_argument("service")
    p_eg.add_argument("client")
    p_eg.add_argument("--client-type", type=int, default=DEFAULT_CLIENT_TYPE)
    p_eg.add_argument("--auth-value", type=int, default=DEFAULT_AUTH_VALUE)
    p_eg.add_argument("--auth-reason", type=int, default=DEFAULT_AUTH_REASON)
    p_eg.add_argument("--db", default=None, help="optional DB to adapt column list")

    p_er = sub.add_parser("emit-revoke", help="emit literal revoke SQL (no DB needed)")
    p_er.add_argument("service")
    p_er.add_argument("client")
    p_er.add_argument("--client-type", type=int, default=None)

    args = parser.parse_args(argv)

    def _emit_flag_result(action: str, db_path: str, value: Optional[int],
                          as_json: bool) -> int:
        if action == "create":
            info = create_integrity_flag(db_path)
            if as_json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(
                    f"integrity_flag table ready (created={str(info['table_created']).lower()}) "
                    f"value={info['value']}"
                )
            return 0
        if action == "inspect":
            info = inspect_integrity_flag(db_path)
            if as_json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(f"path: {info['path']}")
                print(f"table: {info['table']} (exists={info['table_exists']})")
                print(f"key: {info['key']}")
                print(f"present: {info['present']}")
                print(f"value: {info['value']}")
                print(f"flag_set: {info['flag_set']}")
            return 0
        if action == "check":
            flag = check_integrity_flag(db_path)
            if as_json:
                print(
                    json.dumps(
                        {
                            "key": INTEGRITY_FLAG_KEY,
                            "value": flag,
                            "flag_set": flag == 1,
                        },
                        sort_keys=True,
                    )
                )
            else:
                print(f"{INTEGRITY_FLAG_KEY}={flag}")
            return 0
        if action == "set":
            flag_value = 1 if value is None else value
            info = set_integrity_flag(db_path, flag_value)
            if as_json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(f"{info['key']}={info['value']}")
            return 0
        if action == "reset":
            info = reset_integrity_flag(db_path)
            if as_json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(f"{info['key']}={info['value']} (reset)")
            return 0
        raise TccValidationError(f"unknown flag action: {action!r}")

    try:
        if args.command == "flag":
            return _emit_flag_result(args.action, args.db, args.value, args.json)
        if args.command == "flag-create":
            return _emit_flag_result("create", args.db, None, args.json)
        if args.command == "flag-inspect":
            return _emit_flag_result("inspect", args.db, None, args.json)
        if args.command == "flag-set":
            return _emit_flag_result("set", args.db, args.value, args.json)
        if args.command == "flag-reset":
            return _emit_flag_result("reset", args.db, None, args.json)
        if args.command == "flag-check":
            return _emit_flag_result("check", args.db, None, args.json)
        if args.command == "init":
            path = create_fixture_db(
                args.db,
                variant=args.variant,
                with_aux=not args.no_aux,
                overwrite=args.force,
            )
            print(f"created fixture {path} ({args.variant})")
            return 0

        if args.command == "list":
            rows = list_entries(args.db, args.filter)
            if args.json:
                print(json.dumps(rows, sort_keys=True))
            else:
                for row in rows:
                    print(
                        "\t".join(
                            str(row.get(k, ""))
                            for k in (
                                "service",
                                "client",
                                "client_type",
                                "auth_value",
                                "auth_reason",
                            )
                        )
                    )
            return 0

        if args.command == "grant":
            if args.emit_sql:
                cols = _resolve_emit_columns(args.db, ACCESS_COLUMNS)
                print(
                    emit_grant_sql(
                        args.service,
                        args.client,
                        args.client_type,
                        args.auth_value,
                        args.auth_reason,
                        columns=cols,
                    )
                )
                return 0
            row = grant(
                args.db,
                args.service,
                args.client,
                client_type=args.client_type,
                auth_value=args.auth_value,
                auth_reason=args.auth_reason,
            )
            if args.json:
                print(json.dumps(row, sort_keys=True))
            else:
                print(
                    f"granted {row['service']} {row['client']} "
                    f"client_type={row['client_type']} auth_value={row['auth_value']} "
                    f"auth_reason={row['auth_reason']}"
                )
            return 0

        if args.command == "revoke":
            if args.emit_sql:
                print(emit_revoke_sql(args.service, args.client, args.client_type))
                return 0
            deleted = revoke(args.db, args.service, args.client, args.client_type)
            if args.json:
                print(json.dumps({"deleted": deleted}, sort_keys=True))
            else:
                print(f"revoked {args.service} {args.client} deleted={deleted}")
            return 0

        if args.command == "inspect":
            info = inspect_db(args.db)
            if args.json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(f"path: {info['path']}")
                print(f"tables: {', '.join(info['tables'])}")
                print(f"columns: {', '.join(info['columns'])}")
                print(f"rows: {info['row_count']}")
                print(f"schema_ok: {info['schema_ok']}")
                flag_info = info.get("integrity_flag")
                if flag_info:
                    print(
                        f"integrity_flag: value={flag_info['value']} "
                        f"table_exists={flag_info['table_exists']}"
                    )
            return 0

        if args.command == "emit-grant":
            cols = _resolve_emit_columns(args.db, ACCESS_COLUMNS)
            print(
                emit_grant_sql(
                    args.service,
                    args.client,
                    args.client_type,
                    args.auth_value,
                    args.auth_reason,
                    columns=cols,
                )
            )
            return 0

        if args.command == "emit-revoke":
            print(emit_revoke_sql(args.service, args.client, args.client_type))
            return 0
    except TccError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
