#!/usr/bin/env python3
"""Copy iOS panic-full reports over USB while retaining the phone's copies."""

import argparse
import filecmp
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


PANIC_REPORT = re.compile(r"panic-full(?:-[a-zA-Z0-9._-]+)?\.ips(?:\.synced)?")
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SUPPORTED_BACKENDS = ("libimobiledevice", "pymobiledevice3")


class PanicImportError(Exception):
    """The USB importer could not complete the requested operation."""


def run_usb_tool(args, *, timeout, cwd=None, allow_stderr=False):
    tool = args[0]
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)
    except FileNotFoundError as exc:
        pkg = "pymobiledevice3" if tool == "pymobiledevice3" else "libimobiledevice"
        raise PanicImportError(f"{tool} is required from {pkg}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PanicImportError(f"{tool} timed out after {timeout} seconds") from exc
    if result.returncode or (result.stderr and not allow_stderr):
        # Some versions emit file transfer errors on stderr and still exit 0.
        # Avoid echoing device paths and report names from the diagnostics.
        raise PanicImportError(f"{tool} reported an error (exit {result.returncode})")
    return result.stdout


def select_usb_device(requested, *, backend="libimobiledevice"):
    if backend == "libimobiledevice":
        devices = set(run_usb_tool(["idevice_id", "-l"], timeout=5).decode().split())
    elif backend == "pymobiledevice3":
        raw = run_usb_tool(
            ["pymobiledevice3", "usbmux", "list", "--usb"],
            timeout=10,
            allow_stderr=True,
        )
        cleaned = ANSI_ESCAPE.sub("", raw.decode("utf-8", errors="replace")).strip()
        try:
            entries = json.loads(cleaned) if cleaned else []
        except json.JSONDecodeError as exc:
            raise PanicImportError("pymobiledevice3 returned unreadable USB device list") from exc
        if not isinstance(entries, list):
            raise PanicImportError("pymobiledevice3 returned unexpected USB device list")
        devices = {
            str(item.get("UniqueDeviceID") or item.get("Identifier"))
            for item in entries
            if isinstance(item, dict)
            and (item.get("UniqueDeviceID") or item.get("Identifier"))
        }
    else:
        raise PanicImportError(f"unsupported USB backend: {backend}")

    if not devices:
        raise PanicImportError("no USB device found; connect and unlock the iPhone")
    if requested:
        if requested not in devices:
            raise PanicImportError("the requested device is not connected over USB")
        return requested
    if len(devices) > 1:
        raise PanicImportError("multiple USB devices found; pass a UDID from idevice_id -l")
    return devices.pop()


def archive_report(report, archive):
    digest = hashlib.sha256()
    with report.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    destination = archive / f"panic-full-usb-{digest.hexdigest()}.ips"
    report.chmod(0o600)
    try:
        os.link(report, destination)
    except FileExistsError:
        if destination.is_symlink() or not destination.is_file() or not filecmp.cmp(
            report, destination, shallow=False
        ):
            raise PanicImportError("an archive entry conflicts with an imported report")
        return False
    return True


def import_usb_reports(archive, requested, *, backend="libimobiledevice"):
    if backend not in SUPPORTED_BACKENDS:
        raise PanicImportError(f"unsupported USB backend: {backend}")

    udid = select_usb_device(requested, backend=backend)
    if backend == "libimobiledevice":
        options = run_usb_tool(["idevicecrashreport", "--help"], timeout=5)
        if b"--keep" not in options or b"--filter" not in options:
            raise PanicImportError("idevicecrashreport must support both --keep and --filter")
        pull_cmd = ["idevicecrashreport", "--keep", "--filter", "panic-full", "--udid", udid, "."]
        allow_stderr = False
    else:
        options = run_usb_tool(["pymobiledevice3", "crash", "pull", "--help"], timeout=10, allow_stderr=True)
        if b"--match" not in options:
            raise PanicImportError("pymobiledevice3 crash pull must support --match")
        # Never pass --erase / -e: original reports must stay on the device.
        pull_cmd = [
            "pymobiledevice3", "crash", "pull",
            "--udid", udid,
            "--match", PANIC_REPORT.pattern,
            ".",
        ]
        allow_stderr = True

    archive.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".usb-", dir=archive) as scratch:
        # Keep the tool's destination argument short even in deep checkouts.
        run_usb_tool(
            pull_cmd,
            timeout=60,
            cwd=scratch,
            allow_stderr=allow_stderr,
        )
        reports = [
            Path(directory) / name
            for directory, _, names in os.walk(scratch)
            for name in names
            if PANIC_REPORT.fullmatch(name)
        ]
        reports = [path for path in reports if not path.is_symlink() and path.is_file()]
        if any(not path.stat().st_size for path in reports):
            raise PanicImportError("an empty panic report was received")
        saved = sum(archive_report(path, archive) for path in reports)
    return saved, len(reports) - saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="local panic-report directory")
    parser.add_argument("udid", nargs="?", help="USB device to select if several are connected")
    parser.add_argument(
        "--backend",
        choices=SUPPORTED_BACKENDS,
        default="libimobiledevice",
        help="USB collection backend (default: libimobiledevice; both retain reports on device)",
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="also export a local redacted triage bundle JSON to this path",
    )
    args = parser.parse_args()
    try:
        saved, existing = import_usb_reports(args.archive, args.udid, backend=args.backend)
    except (PanicImportError, OSError) as exc:
        print(f"panic usb: {exc}", file=sys.stderr)
        return 1
    if saved or existing:
        print(f"Saved {saved} new report(s), {existing} already archived in {args.archive}")
    else:
        print("No panic-full reports were returned by the connected device.")
    if args.bundle is not None:
        script_dir = Path(__file__).resolve().parent
        if str(script_dir) not in sys.path:
            sys.path.insert(0, str(script_dir))
        import panic_triage_bundle as PTB  # noqa: E402

        bundle = PTB.build_bundle([args.archive], backend=args.backend)
        written = PTB.write_bundle(bundle, args.bundle)
        print(
            f"Wrote redacted triage bundle: {written} "
            f"({bundle['unique_report_count']} unique / {bundle['report_count']} total)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
