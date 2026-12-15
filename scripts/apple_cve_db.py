#!/usr/bin/env python3
"""Offline Apple CVE advisory snapshot database/search tool.

Stdlib-only. Reads the per-year JSON files produced by the apple-cve project
(https://support.apple.com/en-us/HT201222), parses the ITW markdown tables, and
exposes deterministic search/join helpers plus a CLI.

No network access is performed. A compact snapshot can be written atomically to
the cached snapshot path; a failed refresh never replaces an existing snapshot.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_SOURCE_URL = "https://support.apple.com/en-us/HT201222"
DEFAULT_MAX_AGE_DAYS = 180
CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
YEAR_DIR_RE = re.compile(r"^\d{4}$")

SCHEMA_FIELDS = (
    "id",
    "available",
    "bugzilla",
    "credit",
    "description",
    "impact",
    "links",
    "module",
    "rsr",
    "update",
    "year",
)


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_source_dir(root: Path | None = None) -> Path:
    root = root or project_root()
    return root / "referenceforAI" / "Projects" / "apple-cve"


def default_snapshot_path(root: Path | None = None) -> Path:
    root = root or project_root()
    return root / ".w0lfsword" / "apple_cve_snapshot.json"


def default_catalog_path(root: Path | None = None) -> Path:
    root = root or project_root()
    return root / "research" / "cve_catalog.tsv"


def default_overrides_path(root: Path | None = None) -> Path:
    root = root or project_root()
    return root / ".w0lfsword" / "apple_cve_overrides.json"


def _iso_now(now: datetime | date | str | None = None) -> str:
    if now is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        dt = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    elif isinstance(now, date):
        dt = datetime(now.year, now.month, now.day, tzinfo=timezone.utc)
    else:
        dt = _parse_iso_datetime(now) or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        d = _parse_date(text)
        if d is None:
            return None
        return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%Y-%m-%d", "%Y/%m/%d", "%d %B %Y", "%d %b %Y"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return [_as_str(value)] if _as_str(value) else []
    out: list[str] = []
    for item in value:
        s = _as_str(item)
        if s:
            out.append(s)
    return out


def _unique_preserve(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_source_url(readme_path: Path) -> str:
    if not readme_path.is_file():
        return DEFAULT_SOURCE_URL
    try:
        text = readme_path.read_text(encoding="utf-8")
    except OSError:
        return DEFAULT_SOURCE_URL
    match = re.search(r"data\s+source\s*:\s*(https?://\S+)", text, re.IGNORECASE)
    if match:
        return match.group(1).rstrip(").,;")
    return DEFAULT_SOURCE_URL


def parse_itw_readmes(readme_paths: Iterable[Path]) -> dict[str, str]:
    """Parse ``## ITW`` markdown tables -> {cve_id: module}."""
    result: dict[str, str] = {}
    for path in readme_paths:
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        in_itw = False
        for line in lines:
            stripped = line.strip()
            if re.match(r"^#{1,6}\s+ITW\b", stripped, re.IGNORECASE):
                in_itw = True
                continue
            if in_itw and re.match(r"^#{1,6}\s+", stripped):
                in_itw = False
                continue
            if not in_itw or not stripped.startswith("|"):
                continue
            cells = [c.strip().strip("`").strip() for c in stripped.strip("|").split("|")]
            cve_id = ""
            cve_idx = -1
            for idx, cell in enumerate(cells):
                m = CVE_RE.search(cell)
                if m:
                    cve_id = m.group(0).upper()
                    cve_idx = idx
                    break
            if not cve_id:
                continue
            module = ""
            for cell in cells[cve_idx + 1 :]:
                if cell and not set(cell) <= {"-", ":", " "}:
                    module = cell
                    break
            if cve_id not in result or (not result[cve_id] and module):
                result[cve_id] = module
    return result


def _source_commit_or_mtime(source_dir: Path) -> str:
    git_dir = source_dir / ".git"
    if git_dir.exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(source_dir), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    latest: float | None = None
    candidates: list[Path] = []
    readme = source_dir / "README.md"
    if readme.is_file():
        candidates.append(readme)
    for child in sorted(source_dir.iterdir(), key=lambda p: p.name):
        if child.is_dir() and YEAR_DIR_RE.match(child.name):
            for f in sorted(child.glob("*.json")) + sorted(child.glob("README.md")):
                candidates.append(f)
    for path in candidates:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if latest is None or mtime > latest:
            latest = mtime
    if latest is None:
        return ""
    return datetime.fromtimestamp(latest, tz=timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _fixed_lookup(fixed_map: Any, cve_id: str, link: str) -> Any:
    if not isinstance(fixed_map, dict):
        return "unknown"
    value = None
    if cve_id in fixed_map:
        value = fixed_map[cve_id]
    elif link and link in fixed_map:
        value = fixed_map[link]
    if value is None or value == "":
        return "unknown"
    return value


def _default_row(cve_id: str, link: str, year: int | None) -> dict[str, Any]:
    links = [link] if link else []
    return {
        "id": cve_id,
        "available": [],
        "bugzilla": "",
        "credit": "",
        "description": "",
        "impact": "",
        "links": list(links),
        "link": link,
        "advisory_links": list(links),
        "module": "",
        "rsr": "",
        "update": "",
        "year": year,
        "itw": False,
        "itw_module": "",
        "fixed_version": "unknown",
        "fixed_versions": "unknown",
        "fixed_version_source": "unknown",
    }


def _row_sort_key(row: dict[str, Any]) -> tuple[Any, ...]:
    year = row.get("year")
    try:
        year_key = int(year) if year is not None else 0
    except (TypeError, ValueError):
        year_key = 0
    return (
        _as_str(row.get("id")),
        _as_str(row.get("link")),
        year_key,
        _as_str(row.get("module")),
    )


def _normalize_occurrences(
    raw: dict[str, Any],
    year: int | None,
    itw_map: dict[str, str],
    fixed_map: Any,
) -> list[dict[str, Any]]:
    cve_id = _as_str(raw.get("id")).upper() if CVE_RE.fullmatch(_as_str(raw.get("id"))) else _as_str(
        raw.get("id")
    )
    if not cve_id:
        return []
    links = _unique_preserve(_as_list(raw.get("links")))
    if not links:
        links = [""]
    available = _as_list(raw.get("available"))
    itw_module = itw_map.get(cve_id, itw_map.get(cve_id.upper(), ""))
    base = {
        "id": cve_id,
        "available": available,
        "bugzilla": _as_str(raw.get("bugzilla")),
        "credit": _as_str(raw.get("credit")),
        "description": _as_str(raw.get("description")),
        "impact": _as_str(raw.get("impact")),
        "module": _as_str(raw.get("module")),
        "rsr": _as_str(raw.get("rsr")),
        "update": _as_str(raw.get("update")),
        "year": year,
        "itw": bool(itw_module),
        "itw_module": itw_module,
    }
    rows: list[dict[str, Any]] = []
    for link in links:
        row = dict(base)
        row["link"] = link
        row["links"] = [link] if link else []
        row["advisory_links"] = [link] if link else []
        fixed = _fixed_lookup(fixed_map, cve_id, link)
        row["fixed_versions"] = fixed
        row["fixed_version"] = fixed
        row["fixed_version_source"] = "mapping" if fixed != "unknown" else "unknown"
        rows.append(row)
    return rows


def compute_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_year: dict[str, int] = {}
    ids: set[str] = set()
    itw_ids: set[str] = set()
    advisories: set[str] = set()
    modules: set[str] = set()
    bugzilla_rows = 0
    rsr_rows = 0
    itw_rows = 0
    for row in rows:
        rid = _as_str(row.get("id"))
        if rid:
            ids.add(rid)
        year = row.get("year")
        year_key = "unknown" if year is None else str(year)
        by_year[year_key] = by_year.get(year_key, 0) + 1
        if row.get("itw"):
            itw_rows += 1
            if rid:
                itw_ids.add(rid)
        link = _as_str(row.get("link"))
        if link:
            advisories.add(link)
        module = _as_str(row.get("module"))
        if module:
            modules.add(module)
        if _as_str(row.get("bugzilla")):
            bugzilla_rows += 1
        if _as_str(row.get("rsr")):
            rsr_rows += 1
    return {
        "rows": len(rows),
        "occurrences": len(rows),
        "unique_ids": len(ids),
        "unique_advisories": len(advisories),
        "modules": len(modules),
        "itw_rows": itw_rows,
        "itw_ids": len(itw_ids),
        "bugzilla_rows": bugzilla_rows,
        "rsr_rows": rsr_rows,
        "by_year": {k: by_year[k] for k in sorted(by_year)},
    }


def compute_last_update(rows: list[dict[str, Any]]) -> str | None:
    latest: date | None = None
    for row in rows:
        parsed = _parse_date(row.get("update"))
        if parsed is not None and (latest is None or parsed > latest):
            latest = parsed
    return latest.isoformat() if latest else None


def _coerce_overrides(overrides: Any) -> list[dict[str, Any]]:
    if overrides is None:
        return []
    if isinstance(overrides, list):
        return [o for o in overrides if isinstance(o, dict)]
    if isinstance(overrides, dict):
        if isinstance(overrides.get("rows"), list):
            return [o for o in overrides["rows"] if isinstance(o, dict)]
        out: list[dict[str, Any]] = []
        for key, value in overrides.items():
            if isinstance(value, dict):
                item = dict(value)
                item.setdefault("id", key)
                out.append(item)
            elif isinstance(value, str):
                out.append({"id": key, "description": value})
        return out
    return []


def _apply_override_fields(row: dict[str, Any], override: dict[str, Any]) -> None:
    if "available" in override and override["available"] is not None:
        row["available"] = _as_list(override["available"])
    for key in ("bugzilla", "credit", "description", "impact", "module", "rsr", "update"):
        if key in override and override[key] is not None:
            row[key] = _as_str(override[key])
    if "year" in override and override["year"] is not None:
        try:
            row["year"] = int(override["year"])
        except (TypeError, ValueError):
            pass
    if "itw" in override and override["itw"] is not None:
        row["itw"] = bool(override["itw"])
    if "itw_module" in override and override["itw_module"] is not None:
        row["itw_module"] = _as_str(override["itw_module"])
    fixed_present = "fixed_versions" in override or "fixed_version" in override
    if fixed_present:
        value = override.get("fixed_versions", override.get("fixed_version"))
        if value is not None:
            row["fixed_versions"] = value
            row["fixed_version"] = value
            row["fixed_version_source"] = _as_str(
                override.get("fixed_version_source")
            ) or ("mapping" if value != "unknown" else "unknown")
    if "fixed_version_source" in override and override["fixed_version_source"] is not None:
        row["fixed_version_source"] = _as_str(override["fixed_version_source"])
    if "note" in override and override["note"] is not None:
        row["note"] = _as_str(override["note"])


def merge_overrides(
    rows: list[dict[str, Any]],
    overrides: Any,
    default_year: int | None = None,
) -> list[dict[str, Any]]:
    """Merge manual override rows keyed by (id, link) or id, ignoring junk."""
    items = _coerce_overrides(overrides)
    if not items:
        return [dict(r) for r in rows]
    merged = [dict(r) for r in rows]
    index: dict[tuple[str, str], dict[str, Any]] = {
        (_as_str(r.get("id")), _as_str(r.get("link"))): r for r in merged
    }
    for override in items:
        rid = _as_str(override.get("id"))
        if not rid:
            continue
        links = _unique_preserve(_as_list(override.get("links")))
        if not links and _as_str(override.get("link")):
            links = [_as_str(override.get("link"))]
        if links:
            for link in links:
                key = (rid, link)
                row = index.get(key)
                if row is None:
                    year = override.get("year", default_year)
                    try:
                        year = int(year) if year is not None else None
                    except (TypeError, ValueError):
                        year = None
                    row = _default_row(rid, link, year)
                    _apply_override_fields(row, override)
                    row["id"] = rid
                    row["link"] = link
                    row["links"] = [link] if link else []
                    row["advisory_links"] = [link] if link else []
                    merged.append(row)
                    index[key] = row
                else:
                    _apply_override_fields(row, override)
                    row["id"] = rid
                    if link:
                        row["link"] = link
                        row["links"] = [link]
                        row["advisory_links"] = [link]
        else:
            matches = [r for r in merged if _as_str(r.get("id")) == rid]
            if matches:
                for row in matches:
                    _apply_override_fields(row, override)
            else:
                year = override.get("year", default_year)
                try:
                    year = int(year) if year is not None else None
                except (TypeError, ValueError):
                    year = None
                row = _default_row(rid, "", year)
                _apply_override_fields(row, override)
                row["id"] = rid
                merged.append(row)
                index[(rid, "")] = row
    merged.sort(key=_row_sort_key)
    return merged


def apply_fixed_map(rows: list[dict[str, Any]], fixed_map: Any) -> list[dict[str, Any]]:
    if not isinstance(fixed_map, dict) or not fixed_map:
        return rows
    out: list[dict[str, Any]] = []
    for row in rows:
        new_row = dict(row)
        if new_row.get("fixed_versions", "unknown") == "unknown":
            value = _fixed_lookup(fixed_map, _as_str(new_row.get("id")), _as_str(new_row.get("link")))
            new_row["fixed_versions"] = value
            new_row["fixed_version"] = value
            new_row["fixed_version_source"] = "mapping" if value != "unknown" else "unknown"
        out.append(new_row)
    return out


def _year_json_files(source_dir: Path) -> list[tuple[int, Path]]:
    files: list[tuple[int, Path]] = []
    if not source_dir.is_dir():
        raise FileNotFoundError(f"snapshot directory not found: {source_dir}")
    for child in sorted(source_dir.iterdir(), key=lambda p: p.name):
        if not child.is_dir() or not YEAR_DIR_RE.match(child.name):
            continue
        year = int(child.name)
        preferred = child / f"{child.name}.json"
        if preferred.is_file():
            files.append((year, preferred))
        else:
            for path in sorted(child.glob("*.json")):
                files.append((year, path))
    if not files:
        raise ValueError(f"no per-year JSON files found in {source_dir}")
    return files


def build_snapshot(
    source_dir: str | os.PathLike[str],
    *,
    generated_at: datetime | date | str | None = None,
    fixed_map: Any = None,
    source_url: str | None = None,
    overrides: Any = None,
    source_revision: str | None = None,
) -> dict[str, Any]:
    source = Path(source_dir)
    year_files = _year_json_files(source)
    readmes: list[Path] = []
    root_readme = source / "README.md"
    if root_readme.is_file():
        readmes.append(root_readme)
    years: list[int] = []
    for year, _ in year_files:
        if year not in years:
            years.append(year)
        year_readme = source / str(year) / "README.md"
        if year_readme.is_file() and year_readme not in readmes:
            readmes.append(year_readme)
    itw_map = parse_itw_readmes(readmes)

    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    for year, path in year_files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"expected JSON list in {path}")
        for raw in data:
            if not isinstance(raw, dict):
                continue
            for row in _normalize_occurrences(raw, year, itw_map, fixed_map):
                key = (row["id"], row["link"])
                if key in seen:
                    continue
                seen.add(key)
                rows.append(row)
    if overrides is not None:
        rows = merge_overrides(rows, overrides)
    rows.sort(key=_row_sort_key)

    metadata: dict[str, Any] = {
        "source_url": source_url or extract_source_url(root_readme),
        "source_commit_or_mtime": source_revision
        if source_revision is not None
        else _source_commit_or_mtime(source),
        "generated_at": _iso_now(generated_at),
        "last_update": compute_last_update(rows),
        "years": sorted(set(years)),
        "counts": compute_counts(rows),
        "source_type": "directory",
        "schema": list(SCHEMA_FIELDS),
    }
    snapshot: dict[str, Any] = {"metadata": metadata, "rows": rows}
    for key in (
        "source_url",
        "source_commit_or_mtime",
        "generated_at",
        "last_update",
        "years",
        "counts",
    ):
        snapshot[key] = metadata[key]
    return snapshot


def write_snapshot_atomic(snapshot: dict[str, Any], path: str | os.PathLike[str]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return target


def refresh_snapshot(
    source_dir: str | os.PathLike[str],
    snapshot_path: str | os.PathLike[str],
    *,
    generated_at: datetime | date | str | None = None,
    fixed_map: Any = None,
    source_url: str | None = None,
    source_revision: str | None = None,
) -> dict[str, Any]:
    """Build then atomically write. On any failure the old snapshot is untouched."""
    snapshot = build_snapshot(
        source_dir,
        generated_at=generated_at,
        fixed_map=fixed_map,
        source_url=source_url,
        source_revision=source_revision,
    )
    write_snapshot_atomic(snapshot, snapshot_path)
    return snapshot


def load_snapshot_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("snapshot root must be a JSON object")
    rows = data.get("rows")
    if not isinstance(rows, list):
        raise ValueError("snapshot is missing a rows list")
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        meta = {}
    else:
        meta = dict(meta)
    for key in (
        "source_url",
        "source_commit_or_mtime",
        "generated_at",
        "last_update",
        "years",
        "counts",
    ):
        if key not in meta and key in data:
            meta[key] = data[key]
    meta.setdefault("source_url", DEFAULT_SOURCE_URL)
    meta.setdefault("source_commit_or_mtime", "")
    meta.setdefault("generated_at", None)
    meta.setdefault("last_update", None)
    meta.setdefault("years", sorted({r.get("year") for r in rows if isinstance(r, dict) and r.get("year") is not None}))
    meta.setdefault("counts", compute_counts(rows))
    meta["source_type"] = meta.get("source_type", "snapshot")
    return {"metadata": meta, "rows": rows}


def empty_dataset(reason: str = "missing") -> dict[str, Any]:
    metadata = {
        "source_url": DEFAULT_SOURCE_URL,
        "source_commit_or_mtime": "",
        "generated_at": None,
        "last_update": None,
        "years": [],
        "counts": compute_counts([]),
        "source_type": "missing",
        "missing": True,
        "missing_reason": reason,
    }
    return {"metadata": metadata, "rows": []}


def staleness_warning(
    dataset: dict[str, Any],
    now: datetime | date | str | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> str | None:
    meta = dataset.get("metadata", {}) if isinstance(dataset, dict) else {}
    rows = dataset.get("rows", []) if isinstance(dataset, dict) else []
    if meta.get("missing") or not rows:
        reason = meta.get("missing_reason") or "no rows"
        return (
            "Apple CVE snapshot data is missing or empty "
            f"({reason}); run refresh to build a local snapshot"
        )
    ref_dt: datetime | None = None
    if meta.get("last_update"):
        parsed = _parse_iso_datetime(meta.get("last_update"))
        if parsed is not None:
            ref_dt = parsed
    if ref_dt is None and meta.get("generated_at"):
        ref_dt = _parse_iso_datetime(meta.get("generated_at"))
    if ref_dt is None:
        return "Apple CVE snapshot has no last-update metadata; staleness unknown"
    if now is None:
        now_dt = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        now_dt = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    elif isinstance(now, date):
        now_dt = datetime(now.year, now.month, now.day, tzinfo=timezone.utc)
    else:
        now_dt = _parse_iso_datetime(now) or datetime.now(timezone.utc)
    age_days = (now_dt - ref_dt).days
    if age_days > max_age_days:
        return (
            "Apple CVE snapshot is stale: last update "
            f"{ref_dt.date().isoformat()} is {age_days} days old "
            f"(threshold {max_age_days} days)"
        )
    return None


def _load_json_path(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_dataset(
    snapshot_dir: str | os.PathLike[str] | None = None,
    snapshot_path: str | os.PathLike[str] | None = None,
    *,
    root: str | os.PathLike[str] | None = None,
    overrides_path: str | os.PathLike[str] | None = None,
    overrides: Any = None,
    fixed_map: Any = None,
    fixed_map_path: str | os.PathLike[str] | None = None,
    now: datetime | date | str | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    root_path = Path(root) if root is not None else project_root()
    snap_path = Path(snapshot_path) if snapshot_path is not None else default_snapshot_path(root_path)

    if snapshot_dir is not None:
        source = Path(snapshot_dir)
    else:
        candidate = default_source_dir(root_path)
        source = candidate if candidate.is_dir() else None

    if isinstance(fixed_map, dict):
        resolved_fixed_map: Any = fixed_map
    else:
        resolved_fixed_map = None
        fmap_path = Path(fixed_map_path) if fixed_map_path else None
        if fmap_path is None:
            auto_fmap = root_path / ".w0lfsword" / "apple_cve_fixed_versions.json"
            if auto_fmap.is_file():
                fmap_path = auto_fmap
        if fmap_path is not None and Path(fmap_path).is_file():
            try:
                resolved_fixed_map = _load_json_path(Path(fmap_path))
            except (OSError, ValueError):
                resolved_fixed_map = None

    override_data: Any = overrides
    if override_data is None:
        ov_path = Path(overrides_path) if overrides_path else None
        if ov_path is None:
            auto_ov = default_overrides_path(root_path)
            if auto_ov.is_file():
                ov_path = auto_ov
        if ov_path is not None and Path(ov_path).is_file():
            try:
                override_data = _load_json_path(Path(ov_path))
            except (OSError, ValueError):
                override_data = None

    dataset: dict[str, Any] | None = None
    warning_reason = "missing"
    if source is not None and source.is_dir():
        try:
            dataset = build_snapshot(
                source,
                generated_at=now,
                fixed_map=resolved_fixed_map,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            warning_reason = f"source directory load failed: {exc}"
            dataset = None
    if dataset is None and snap_path.is_file():
        try:
            dataset = load_snapshot_file(snap_path)
            if warning_reason != "missing":
                dataset["metadata"]["load_warning"] = warning_reason
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            warning_reason = f"snapshot read failed: {exc}"
            dataset = None
    if dataset is None:
        dataset = empty_dataset(warning_reason)

    rows = dataset.get("rows", [])
    if resolved_fixed_map:
        rows = apply_fixed_map(rows, resolved_fixed_map)
    if override_data is not None:
        rows = merge_overrides(rows, override_data)
    rows.sort(key=_row_sort_key)
    dataset["rows"] = rows
    meta = dataset.setdefault("metadata", {})
    meta["counts"] = compute_counts(rows)
    if override_data is not None:
        meta["last_update"] = compute_last_update(rows)
    dataset["warning"] = staleness_warning(dataset, now=now, max_age_days=max_age_days)
    return dataset


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------


def _haystack(row: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in (
        "id",
        "description",
        "impact",
        "module",
        "credit",
        "available",
        "bugzilla",
        "links",
        "rsr",
        "update",
        "itw_module",
        "link",
        "year",
    ):
        value = row.get(key)
        if isinstance(value, (list, tuple)):
            parts.extend(_as_str(v) for v in value)
        elif value is not None:
            parts.append(str(value))
    return " ".join(parts).casefold()


def search_rows(rows: Iterable[dict[str, Any]], text: str) -> list[dict[str, Any]]:
    tokens = [t for t in str(text).casefold().split() if t]
    if not tokens:
        return sorted(rows, key=_row_sort_key)
    out = []
    for row in rows:
        hay = _haystack(row)
        if all(token in hay for token in tokens):
            out.append(row)
    return sorted(out, key=_row_sort_key)


def module_rows(rows: Iterable[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    target = str(name).strip().casefold()
    return sorted(
        (r for r in rows if _as_str(r.get("module")).casefold() == target),
        key=_row_sort_key,
    )


def cve_rows(rows: Iterable[dict[str, Any]], cve_id: str) -> list[dict[str, Any]]:
    target = str(cve_id).strip().casefold()
    return sorted(
        (r for r in rows if _as_str(r.get("id")).casefold() == target),
        key=_row_sort_key,
    )


def bugzilla_rows(rows: Iterable[dict[str, Any]], bugzilla_id: str) -> list[dict[str, Any]]:
    target = str(bugzilla_id).strip().casefold()
    return sorted(
        (r for r in rows if _as_str(r.get("bugzilla")).casefold() == target),
        key=_row_sort_key,
    )


def itw_rows(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((r for r in rows if r.get("itw")), key=_row_sort_key)


def rsr_rows(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((r for r in rows if _as_str(r.get("rsr"))), key=_row_sort_key)


def load_catalog(catalog_path: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(catalog_path)
    info: dict[str, Any] = {
        "exists": path.is_file(),
        "path": str(path),
        "rows": 0,
        "ids": [],
        "duplicate_ids": [],
        "malformed_rows": 0,
    }
    if not path.is_file():
        return info
    ids: list[str] = []
    seen: set[str] = set()
    duplicates: set[str] = set()
    malformed = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        info["exists"] = False
        return info
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) < 6 or not fields[0].strip():
            malformed += 1
            continue
        rid = fields[0].strip()
        info["rows"] += 1
        ids.append(rid)
        key = rid.casefold()
        if key in seen:
            duplicates.add(rid)
        else:
            seen.add(key)
    info["ids"] = ids
    info["duplicate_ids"] = sorted(duplicates)
    info["malformed_rows"] = malformed
    return info


def candidates(
    rows: Iterable[dict[str, Any]],
    catalog_ids: Iterable[str],
    *,
    module: str | None = None,
    itw_only: bool = False,
) -> list[dict[str, Any]]:
    known = {str(i).strip().casefold() for i in catalog_ids if str(i).strip()}
    module_target = str(module).strip().casefold() if module else None
    grouped: dict[str, dict[str, Any]] = {}
    for row in sorted(rows, key=_row_sort_key):
        rid = _as_str(row.get("id"))
        if not rid or rid.casefold() in known:
            continue
        if module_target is not None and _as_str(row.get("module")).casefold() != module_target:
            continue
        if itw_only and not row.get("itw"):
            continue
        key = rid.casefold()
        if key not in grouped:
            entry = {
                "id": rid,
                "module": _as_str(row.get("module")),
                "itw": bool(row.get("itw")),
                "itw_module": _as_str(row.get("itw_module")),
                "bugzilla": _as_str(row.get("bugzilla")),
                "rsr": _as_str(row.get("rsr")),
                "update": _as_str(row.get("update")),
                "description": _as_str(row.get("description")),
                "impact": _as_str(row.get("impact")),
                "year": row.get("year"),
                "years": [],
                "links": [],
                "advisory_links": [],
                "occurrences": [],
            }
            grouped[key] = entry
        entry = grouped[key]
        link = _as_str(row.get("link"))
        if link and link not in entry["links"]:
            entry["links"].append(link)
        if row.get("year") is not None and row.get("year") not in entry["years"]:
            entry["years"].append(row.get("year"))
        if row.get("itw"):
            entry["itw"] = True
            if not entry["itw_module"]:
                entry["itw_module"] = _as_str(row.get("itw_module"))
        entry["occurrences"].append(row)
    out: list[dict[str, Any]] = []
    for key in sorted(grouped):
        entry = grouped[key]
        entry["links"].sort()
        entry["advisory_links"] = list(entry["links"])
        entry["years"].sort()
        entry["advisory_count"] = len(entry["links"])
        if entry["years"]:
            entry["year"] = entry["years"][-1]
        if entry["links"]:
            entry["link"] = entry["links"][0]
        out.append(entry)
    return out


def join_stats(
    rows: Iterable[dict[str, Any]],
    catalog_path: str | os.PathLike[str],
) -> dict[str, Any]:
    row_list = list(rows)
    catalog = load_catalog(catalog_path)
    snapshot_ids_by_cf: dict[str, str] = {}
    for row in row_list:
        rid = _as_str(row.get("id"))
        if rid:
            snapshot_ids_by_cf.setdefault(rid.casefold(), rid)
    catalog_ids = catalog["ids"]
    catalog_cf = {rid.casefold() for rid in catalog_ids}
    matched: list[str] = []
    unmatched: list[str] = []
    seen_matched: set[str] = set()
    seen_unmatched: set[str] = set()
    for rid in catalog_ids:
        key = rid.casefold()
        if key in snapshot_ids_by_cf:
            if key not in seen_matched:
                seen_matched.add(key)
                matched.append(rid)
        else:
            if key not in seen_unmatched:
                seen_unmatched.add(key)
                unmatched.append(rid)
    candidate_ids = sorted(
        {snapshot_ids_by_cf[k] for k in snapshot_ids_by_cf if k not in catalog_cf}
    )
    itw_catalog_ids = sorted(
        {
            _as_str(r.get("id"))
            for r in row_list
            if r.get("itw") and _as_str(r.get("id")).casefold() in catalog_cf
        }
    )
    return {
        "catalog_path": catalog["path"],
        "catalog_exists": catalog["exists"],
        "catalog_rows": catalog["rows"],
        "catalog_unique_ids": len({rid.casefold() for rid in catalog_ids}),
        "catalog_duplicate_ids": catalog["duplicate_ids"],
        "catalog_malformed_rows": catalog["malformed_rows"],
        "snapshot_rows": len(row_list),
        "snapshot_unique_ids": len(snapshot_ids_by_cf),
        "matched_catalog_ids": len(matched),
        "unmatched_catalog_ids": len(unmatched),
        "candidate_ids": len(candidate_ids),
        "matched": matched,
        "unmatched": unmatched,
        "candidates": candidate_ids,
        "itw_catalog_ids": itw_catalog_ids,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_common_options(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    def d(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    parser.add_argument("--snapshot-dir", default=d(None), help="per-year apple-cve directory")
    parser.add_argument("--snapshot", default=d(None), help="cached compact snapshot JSON path")
    parser.add_argument("--catalog", default=d(None), help="research/cve_catalog.tsv path")
    parser.add_argument("--overrides", default=d(None), help="manual override rows JSON")
    parser.add_argument("--fixed-map", default=d(None), help="fixed-version mapping JSON")
    parser.add_argument("--max-age-days", type=int, default=d(DEFAULT_MAX_AGE_DAYS))
    parser.add_argument("--now", default=d(None), help="override current time (ISO) for staleness")
    parser.add_argument("--json", action="store_true", default=d(False), help="emit JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apple_cve_db.py",
        description="Offline Apple CVE advisory snapshot database/search tool",
    )
    _add_common_options(parser, suppress=False)
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text)
        _add_common_options(p, suppress=True)
        return p

    add("summary", "show snapshot metadata and counts")
    snap = add("snapshot", "show snapshot metadata (or --write to refresh)")
    snap.add_argument("--write", action="store_true", help="build/write snapshot atomically")
    snap.add_argument("--source-dir", default=argparse.SUPPRESS, help="source directory for --write")
    search = add("search", "search advisory text")
    search.add_argument("text")
    mod = add("module", "rows for a module (case-insensitive exact)")
    mod.add_argument("name")
    cve = add("cve", "rows for a CVE id")
    cve.add_argument("id")
    bz = add("bugzilla", "rows for a Bugzilla id")
    bz.add_argument("id")
    add("itw", "in-the-wild rows")
    add("rsr", "Rapid Security Response rows")
    cand = add("candidates", "snapshot rows whose CVE id is not in the catalog")
    cand.add_argument("--module", default=None)
    cand.add_argument("--itw", action="store_true", dest="itw_only")
    add("join", "join stats between snapshot and research/cve_catalog.tsv")
    refresh = add("refresh", "build and atomically write the compact snapshot")
    refresh.add_argument("--source-dir", default=argparse.SUPPRESS)
    return parser


def _row_brief(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row.get("id", ""),
        "year": row.get("year"),
        "module": row.get("module", ""),
        "itw": bool(row.get("itw")),
        "itw_module": row.get("itw_module", ""),
        "bugzilla": row.get("bugzilla", ""),
        "rsr": row.get("rsr", ""),
        "update": row.get("update", ""),
        "link": row.get("link", ""),
        "links": row.get("links", []),
        "impact": row.get("impact", ""),
        "fixed_versions": row.get("fixed_versions", "unknown"),
    }


def _print_text_table(rows: Iterable[dict[str, Any]]) -> None:
    for row in rows:
        itw = "ITW" if row.get("itw") else ""
        print(
            "\t".join(
                [
                    _as_str(row.get("id")),
                    _as_str(row.get("year")),
                    _as_str(row.get("module")),
                    itw,
                    _as_str(row.get("bugzilla")),
                    _as_str(row.get("link")),
                ]
            )
        )


def _print_metadata(meta: dict[str, Any]) -> None:
    print("Apple CVE snapshot")
    for key in (
        "source_url",
        "source_commit_or_mtime",
        "generated_at",
        "last_update",
        "years",
        "source_type",
        "missing_reason",
    ):
        if key in meta and meta[key] is not None:
            print(f"{key}: {meta[key]}")
    counts = meta.get("counts", {})
    print(f"rows: {counts.get('rows', 0)}")
    print(f"unique_ids: {counts.get('unique_ids', 0)}")
    print(f"unique_advisories: {counts.get('unique_advisories', 0)}")
    print(f"itw_ids: {counts.get('itw_ids', 0)}")
    print(f"bugzilla_rows: {counts.get('bugzilla_rows', 0)}")
    print(f"rsr_rows: {counts.get('rsr_rows', 0)}")
    by_year = counts.get("by_year", {})
    if by_year:
        print("by_year: " + " ".join(f"{k}={v}" for k, v in by_year.items()))


def _load_for_args(args: argparse.Namespace) -> dict[str, Any]:
    root = project_root()
    fixed_map_path = getattr(args, "fixed_map", None)
    return load_dataset(
        snapshot_dir=getattr(args, "snapshot_dir", None),
        snapshot_path=getattr(args, "snapshot", None),
        root=root,
        overrides_path=getattr(args, "overrides", None),
        fixed_map_path=fixed_map_path,
        now=getattr(args, "now", None),
        max_age_days=getattr(args, "max_age_days", DEFAULT_MAX_AGE_DAYS),
    )


def _emit_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2))


def _emit_warning(dataset: dict[str, Any], args: argparse.Namespace) -> None:
    warning = dataset.get("warning")
    if warning:
        print(f"WARNING: {warning}", file=sys.stderr)


def _query_payload(command: str, arg: Any, rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "command": command,
        "query": arg,
        "count": len(rows),
        "rows": [_row_brief(r) for r in rows],
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command
    root = project_root()

    if command in ("refresh",) or (command == "snapshot" and getattr(args, "write", False)):
        source_arg = getattr(args, "source_dir", None) or getattr(args, "snapshot_dir", None)
        source = Path(source_arg) if source_arg else default_source_dir(root)
        snap_path = (
            Path(args.snapshot) if getattr(args, "snapshot", None) else default_snapshot_path(root)
        )
        fixed_map = None
        if getattr(args, "fixed_map", None):
            try:
                fixed_map = json.loads(Path(args.fixed_map).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                print(f"ERROR: could not read fixed map: {exc}", file=sys.stderr)
                return 1
        try:
            snapshot = refresh_snapshot(
                source,
                snap_path,
                generated_at=getattr(args, "now", None),
                fixed_map=fixed_map,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: refresh failed, previous snapshot preserved: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            _emit_json({"snapshot": snapshot["metadata"], "path": str(snap_path)})
        else:
            print(f"snapshot written: {snap_path}")
            _print_metadata(snapshot["metadata"])
        return 0

    dataset = _load_for_args(args)
    _emit_warning(dataset, args)
    rows = dataset.get("rows", [])
    meta = dataset.get("metadata", {})
    as_json = bool(getattr(args, "json", False))

    if command in ("summary", "snapshot"):
        if as_json:
            _emit_json(meta)
        else:
            _print_metadata(meta)
        return 0

    if command == "search":
        selected = search_rows(rows, args.text)
        if as_json:
            _emit_json(_query_payload(command, args.text, selected))
        else:
            print(f"search: {args.text}")
            print(f"count: {len(selected)}")
            _print_text_table(selected)
        return 0

    if command == "module":
        selected = module_rows(rows, args.name)
        if as_json:
            _emit_json(_query_payload(command, args.name, selected))
        else:
            print(f"module: {args.name}")
            print(f"count: {len(selected)}")
            _print_text_table(selected)
        return 0

    if command == "cve":
        selected = cve_rows(rows, args.id)
        if as_json:
            _emit_json(_query_payload(command, args.id, selected))
        else:
            print(f"cve: {args.id}")
            print(f"count: {len(selected)}")
            for idx, row in enumerate(selected):
                if idx:
                    print("")
                print(f"id: {row.get('id', '')}")
                print(f"year: {row.get('year', '')}")
                print(f"module: {row.get('module', '')}")
                print(f"itw: {str(bool(row.get('itw'))).lower()}")
                if row.get("itw_module"):
                    print(f"itw_module: {row.get('itw_module')}")
                print(f"available: {'; '.join(_as_list(row.get('available')))}")
                print(f"bugzilla: {row.get('bugzilla', '')}")
                print(f"credit: {row.get('credit', '')}")
                print(f"description: {row.get('description', '')}")
                print(f"impact: {row.get('impact', '')}")
                print(f"links: {', '.join(_as_list(row.get('links')))}")
                print(f"rsr: {row.get('rsr', '')}")
                print(f"update: {row.get('update', '')}")
                print(f"fixed_versions: {row.get('fixed_versions', 'unknown')}")
        return 0

    if command == "bugzilla":
        selected = bugzilla_rows(rows, args.id)
        if as_json:
            _emit_json(_query_payload(command, args.id, selected))
        else:
            print(f"bugzilla: {args.id}")
            print(f"count: {len(selected)}")
            _print_text_table(selected)
        return 0

    if command == "itw":
        selected = itw_rows(rows)
        if as_json:
            _emit_json(_query_payload(command, None, selected))
        else:
            print("itw")
            print(f"count: {len(selected)}")
            _print_text_table(selected)
        return 0

    if command == "rsr":
        selected = rsr_rows(rows)
        if as_json:
            _emit_json(_query_payload(command, None, selected))
        else:
            print("rsr")
            print(f"count: {len(selected)}")
            _print_text_table(selected)
        return 0

    if command == "candidates":
        catalog_path = Path(args.catalog) if getattr(args, "catalog", None) else default_catalog_path(root)
        catalog = load_catalog(catalog_path)
        if not catalog["exists"]:
            print(f"WARNING: catalog missing: {catalog_path}", file=sys.stderr)
        selected = candidates(
            rows,
            catalog["ids"],
            module=getattr(args, "module", None),
            itw_only=bool(getattr(args, "itw_only", False)),
        )
        if as_json:
            _emit_json(
                {
                    "command": command,
                    "module": getattr(args, "module", None),
                    "itw": bool(getattr(args, "itw_only", False)),
                    "count": len(selected),
                    "rows": selected,
                }
            )
        else:
            print("candidates")
            print(f"count: {len(selected)}")
            for row in selected:
                print(
                    "\t".join(
                        [
                            _as_str(row.get("id")),
                            _as_str(row.get("module")),
                            "ITW" if row.get("itw") else "",
                            ",".join(row.get("links", [])),
                        ]
                    )
                )
        return 0

    if command == "join":
        catalog_path = Path(args.catalog) if getattr(args, "catalog", None) else default_catalog_path(root)
        stats = join_stats(rows, catalog_path)
        if as_json:
            _emit_json(stats)
        else:
            print("catalog join")
            print(f"catalog_exists: {stats['catalog_exists']}")
            print(f"catalog_rows: {stats['catalog_rows']}")
            print(f"catalog_unique_ids: {stats['catalog_unique_ids']}")
            print(f"snapshot_rows: {stats['snapshot_rows']}")
            print(f"snapshot_unique_ids: {stats['snapshot_unique_ids']}")
            print(f"matched_catalog_ids: {stats['matched_catalog_ids']}")
            print(f"unmatched_catalog_ids: {stats['unmatched_catalog_ids']}")
            print(f"candidate_ids: {stats['candidate_ids']}")
            print(f"itw_catalog_ids: {len(stats['itw_catalog_ids'])}")
            if stats["unmatched"]:
                print("unmatched: " + ",".join(stats["unmatched"]))
            if stats["itw_catalog_ids"]:
                print("itw_catalog: " + ",".join(stats["itw_catalog_ids"]))
        return 0

    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
