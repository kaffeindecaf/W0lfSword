#!/usr/bin/env python3
"""Build a local, redacted panic triage bundle from saved iOS crash reports.

Pure stdlib. Never modifies source reports and never emits raw crash bodies,
absolute host paths, device names, or raw UDIDs/UUIDs/IPs/MACs in the bundle.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import panic_analyzer as PA  # noqa: E402

SCHEMA_VERSION = 1

_RE_MODERN_UDID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{16}\b")
_RE_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_RE_HEX40 = re.compile(r"\b[0-9a-fA-F]{40}\b")
_RE_MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_HOME_PATH = re.compile(r"(/(?:Users|home)/)[^/\s\"',;:)>\]]+")
_RE_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_RE_LABELED_SECRET = re.compile(
    r"(?i)\b(udid|ecid|serial(?:\s*number)?|crashreporterkey)\s*[:=]\s*['\"]?([A-Za-z0-9_-]{6,})['\"]?"
)
_RE_OS_STR = re.compile(r"([0-9]+(?:\.[0-9]+){1,2})\s*\(([A-Za-z0-9]+)\)")
_RE_PRODUCT_TYPE = re.compile(r"\b((?:iPhone|iPad|iPod|Watch|AppleTV|RealityDevice)\d+,\d+)\b")


def _redact_ipv4(match):
    octets = [int(g) for g in match.groups()]
    if all(0 <= o <= 255 for o in octets):
        return "<REDACTED_IP>"
    return match.group(0)


def redact_text(value):
    """Redact host paths and device/network identifiers from a free-text string."""
    if not value:
        return ""
    text = str(value)
    text = _RE_HOME_PATH.sub(r"\1<REDACTED_USER>", text)
    text = _RE_EMAIL.sub("<REDACTED_EMAIL>", text)
    text = _RE_UUID.sub("<REDACTED_UUID>", text)
    text = _RE_MODERN_UDID.sub("<REDACTED_UDID>", text)
    text = _RE_MAC.sub("<REDACTED_MAC>", text)
    text = _RE_IPV4.sub(_redact_ipv4, text)
    text = _RE_LABELED_SECRET.sub(lambda m: f"{m.group(1)}=<REDACTED_ID>", text)
    text = _RE_HEX40.sub("<REDACTED_ID>", text)
    return text


def _sha256_file(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _decode_ips_objects(text):
    """Decode all top-level JSON objects in an .ips file (header + body)."""
    decoder = json.JSONDecoder()
    objs = []
    idx = 0
    n = len(text)
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, idx = decoder.raw_decode(text, idx)
        except Exception:
            break
        if isinstance(obj, dict):
            objs.append(obj)
    return objs


def _extract_product_and_os(path, raw_text, is_ips):
    product_type = "unknown"
    os_version = "unknown"
    os_build = "unknown"
    capture_time = ""
    report_timestamp = ""

    if is_ips:
        objs = _decode_ips_objects(raw_text)
        flattened = []
        for obj in objs:
            flattened.append(obj)
            for key in ("crashReport", "report", "body", "crash", "rootCause"):
                if isinstance(obj.get(key), dict):
                    flattened.append(obj[key])
        for obj in flattened:
            if product_type == "unknown":
                for pkey in ("product", "productType", "modelCode", "hardwareModel"):
                    val = obj.get(pkey)
                    if isinstance(val, str) and val.strip():
                        product_type = val.strip()
                        break
            osv = obj.get("osVersion")
            if isinstance(osv, dict):
                v = osv.get("version") or osv.get("train")
                b = osv.get("build")
                if os_version == "unknown" and isinstance(v, str) and v.strip():
                    m = re.search(r"([0-9]+(?:\.[0-9]+){1,2})", v)
                    os_version = m.group(1) if m else v.strip()
                if os_build == "unknown" and isinstance(b, str) and b.strip():
                    os_build = b.strip()
            for oskey in ("os_version", "build_version"):
                val = obj.get(oskey)
                if isinstance(val, str) and val.strip():
                    m = _RE_OS_STR.search(val)
                    if m:
                        if os_version == "unknown":
                            os_version = m.group(1)
                        if os_build == "unknown":
                            os_build = m.group(2)
                    elif oskey == "build_version" and os_build == "unknown":
                        os_build = val.strip()
            if not capture_time and isinstance(obj.get("captureTime"), str):
                capture_time = obj["captureTime"].strip()
            if not report_timestamp and isinstance(obj.get("timestamp"), str):
                report_timestamp = obj["timestamp"].strip()

    if product_type == "unknown":
        m = _RE_PRODUCT_TYPE.search(raw_text)
        if m:
            product_type = m.group(1)
    if os_version == "unknown" or os_build == "unknown":
        m = _RE_OS_STR.search(raw_text)
        if m:
            if os_version == "unknown":
                os_version = m.group(1)
            if os_build == "unknown":
                os_build = m.group(2)
    if not report_timestamp:
        m = re.search(r"(?m)^Date/Time:\s*(.+)$", raw_text)
        if m:
            report_timestamp = m.group(1).strip()

    return {
        "product_type": redact_text(product_type) or "unknown",
        "os_version": redact_text(os_version) or "unknown",
        "os_build": redact_text(os_build) or "unknown",
        "timestamps": {
            "capture_time": redact_text(capture_time) or None,
            "report_timestamp": redact_text(report_timestamp) or None,
        },
    }


def _classify(hay, meta):
    for rx, kind, cve, bb, note in PA.RULES:
        if rx.search(hay):
            return {
                "kind": kind,
                "cve": None if cve == "—" else cve,
                "bb": None if bb == "—" else bb,
                "note": redact_text(note),
            }
    if re.search(r"panic\(cpu|panicString|kernel panic", hay, re.I):
        return {
            "kind": "KERNEL",
            "cve": None,
            "bb": None,
            "note": "kernel panic (no known mapping)",
        }
    if meta.get("exception"):
        return {
            "kind": "USERSPACE",
            "cve": None,
            "bb": None,
            "note": redact_text(f"app crash: {meta['exception']}"),
        }
    return {
        "kind": "UNKNOWN",
        "cve": None,
        "bb": None,
        "note": "no recognizable signature",
    }


def analyze_report_for_bundle(path):
    """Parse, classify, hash, and redact a single crash/panic report."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular non-symlink file: {path.name}")

    sha256, size_bytes = _sha256_file(path)
    if size_bytes == 0:
        raise ValueError(f"empty report file: {path.name}")

    raw_text = path.read_text(encoding="utf-8", errors="replace")
    is_ips = raw_text.lstrip().startswith("{")

    if is_ips:
        hay, meta = PA.from_ips(str(path))
    else:
        hay, meta = PA.from_text(str(path))

    if hay is None:
        raise ValueError(f"could not parse {path.name}: {meta.get('error', 'unknown error')}")

    extracted = _extract_product_and_os(path, raw_text, is_ips)
    verdict = _classify(hay, meta)
    raw_sig = meta.get("panic") or PA.first_line(hay, 220)
    signature = redact_text(raw_sig)
    xnu = redact_text(meta.get("xnu", "")) if meta.get("xnu") not in (None, "", "?") else None

    return {
        "source_sha256": sha256,
        "size_bytes": size_bytes,
        "product_type": extracted["product_type"],
        "os_version": extracted["os_version"],
        "os_build": extracted["os_build"],
        "xnu": xnu,
        "timestamps": extracted["timestamps"],
        "panic_signature": signature,
        "verdict": verdict,
    }


def collect_report_paths(inputs):
    """Expand file/directory arguments into sorted regular non-symlink report files."""
    paths = []
    for raw in inputs:
        p = Path(raw)
        if p.is_symlink():
            continue
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_symlink() or not child.is_file():
                    continue
                if child.name.startswith("triage-bundle-") and child.suffix == ".json":
                    continue
                if child.suffix in (".ips", ".log", ".panic", ".synced") or "panic" in child.name.lower():
                    paths.append(child)
        elif p.is_file():
            paths.append(p)
        else:
            raise FileNotFoundError(f"input not found: {raw}")
    return paths


def build_bundle(inputs, *, generated_at=None, backend=None):
    """Build a deduplicated, redacted triage bundle dict from report files/dirs."""
    paths = collect_report_paths(inputs)
    by_hash = {}
    errors = []
    total_seen = 0

    for path in paths:
        total_seen += 1
        try:
            entry = analyze_report_for_bundle(path)
        except ValueError as exc:
            errors.append({"source_name": redact_text(path.name), "error": redact_text(str(exc))})
            continue
        digest = entry["source_sha256"]
        if digest in by_hash:
            by_hash[digest]["occurrences"] += 1
        else:
            entry["occurrences"] = 1
            by_hash[digest] = entry

    reports = sorted(
        by_hash.values(),
        key=lambda r: (
            r["timestamps"].get("capture_time") or r["timestamps"].get("report_timestamp") or "",
            r["source_sha256"],
        ),
    )

    bundle = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "redacted": True,
        "source_retained_on_device": True,
        "collection_backend": backend,
        "report_count": total_seen,
        "unique_report_count": len(reports),
        "duplicate_count": max(0, total_seen - len(reports) - len(errors)),
        "reports": reports,
    }
    if errors:
        bundle["skipped_errors"] = errors
    return bundle


def write_bundle(bundle, out_path):
    """Write a triage bundle JSON file with 0600 permissions."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(bundle, indent=2, sort_keys=False) + "\n"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
    except Exception:
        raise
    os.chmod(out, 0o600)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="+",
        help="Crash report file(s) or directory of saved panic reports",
    )
    parser.add_argument(
        "-o", "--out",
        type=Path,
        help="Output JSON file path (mode 0600); prints to stdout if omitted with --stdout",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print the redacted bundle JSON to stdout",
    )
    parser.add_argument(
        "--backend",
        choices=("libimobiledevice", "pymobiledevice3", "local"),
        default="local",
        help="Record which collection backend produced the input reports",
    )
    args = parser.parse_args(argv)

    try:
        bundle = build_bundle(args.inputs, backend=args.backend)
    except (FileNotFoundError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out is not None:
        written = write_bundle(bundle, args.out)
        print(
            f"Wrote redacted triage bundle: {written} "
            f"({bundle['unique_report_count']} unique / {bundle['report_count']} total)"
        )
    if args.stdout or args.out is None:
        print(json.dumps(bundle, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
