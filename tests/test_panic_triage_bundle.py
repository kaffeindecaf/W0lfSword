import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from scripts import panic_triage_bundle as ptb
from scripts import panic_usb


SAMPLE_IPS = (
    json.dumps({
        "bug_type": "210",
        "timestamp": "2026-12-14 19:15:02.00 +0100",
        "os_version": "iPhone OS 27.2 (24B119)",
        "incident_id": "11112222-3333-4444-5555-666677778888",
        "crashReporterKey": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    })
    + "\n"
    + json.dumps({
        "product": "iPhone12,5",
        "osVersion": {"version": "27.2", "build": "24B119"},
        "captureTime": "2026-12-14 19:15:00.1234 +0100",
        "usedImages": [{"name": "kernelcache", "version": "xnu-12400.1.2~3"}],
        "panicString": (
            "panic(cpu 1 caller 0xfffffff012345678): "
            "UDID 00008030-000D354C3A86802E host 192.168.1.42 "
            "mac aa:bb:cc:dd:ee:ff user /Users/alice/dev/test.c "
            "mail alice@example.com id 11112222-3333-4444-5555-666677778888"
        ),
    })
    + "\n"
)

SAMPLE_TEXT_LOG = (
    "Date/Time: 2026-12-14 20:00:00 +0100\n"
    "Hardware Model: iPhone14,7\n"
    "OS Version: iPhone OS 26.0.1 (23A355)\n"
    "Darwin Kernel Version 25.0.0: root:xnu-12377.1.9~1/RELEASE_ARM64_T8110\n"
    "panic(cpu 0 caller 0xfffffff001020304): cluster_read_ext mismatch at /home/kaffein/work "
    "serial=C02XYZ123456\n"
)


def test_triage_bundle_redacts_sensitive_fields_and_hashes_sources(tmp_path):
    ips = tmp_path / "panic-full-2026-12-14.ips"
    ips.write_text(SAMPLE_IPS, encoding="utf-8")
    raw = tmp_path / "panic-raw.log"
    raw.write_text(SAMPLE_TEXT_LOG, encoding="utf-8")

    bundle = ptb.build_bundle([tmp_path], generated_at="2026-12-14T20:00:00Z", backend="local")
    assert bundle["schema_version"] == 1
    assert bundle["redacted"] is True
    assert bundle["source_retained_on_device"] is True
    assert bundle["report_count"] == 2
    assert bundle["unique_report_count"] == 2
    assert bundle["duplicate_count"] == 0

    serialized = json.dumps(bundle)
    # None of the sensitive identifiers or host paths may leak into the bundle.
    for secret in (
        "00008030-000D354C3A86802E",
        "192.168.1.42",
        "aa:bb:cc:dd:ee:ff",
        "/Users/alice",
        "/home/kaffein",
        "alice@example.com",
        "11112222-3333-4444-5555-666677778888",
        "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "C02XYZ123456",
        str(tmp_path),
    ):
        assert secret not in serialized

    by_product = {r["product_type"]: r for r in bundle["reports"]}
    assert set(by_product) == {"iPhone12,5", "iPhone14,7"}

    r1 = by_product["iPhone12,5"]
    assert r1["os_version"] == "27.2"
    assert r1["os_build"] == "24B119"
    assert r1["source_sha256"] == hashlib.sha256(ips.read_bytes()).hexdigest()
    assert r1["timestamps"]["capture_time"] == "2026-12-14 19:15:00.1234 +0100"
    assert r1["timestamps"]["report_timestamp"] == "2026-12-14 19:15:02.00 +0100"
    assert "<REDACTED_UDID>" in r1["panic_signature"]
    assert "<REDACTED_IP>" in r1["panic_signature"]
    assert "<REDACTED_MAC>" in r1["panic_signature"]
    assert "<REDACTED_USER>" in r1["panic_signature"]
    assert "<REDACTED_EMAIL>" in r1["panic_signature"]
    assert "<REDACTED_UUID>" in r1["panic_signature"]

    r2 = by_product["iPhone14,7"]
    assert r2["os_version"] == "26.0.1"
    assert r2["os_build"] == "23A355"
    assert r2["source_sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest()
    assert r2["verdict"]["kind"] == "KERNEL"
    assert r2["verdict"]["cve"] == "CVE-2025-43520"
    assert "serial=<REDACTED_ID>" in r2["panic_signature"]


def test_triage_bundle_deduplicates_repeated_imports_and_sets_0600(tmp_path):
    first = tmp_path / "panic-full-a.ips"
    second = tmp_path / "panic-full-b.ips"
    first.write_text(SAMPLE_IPS, encoding="utf-8")
    second.write_text(SAMPLE_IPS, encoding="utf-8")

    out = tmp_path / "triage-bundle-test.json"
    bundle = ptb.build_bundle([tmp_path], generated_at="2026-12-14T20:00:00Z")
    ptb.write_bundle(bundle, out)

    assert bundle["report_count"] == 2
    assert bundle["unique_report_count"] == 1
    assert bundle["duplicate_count"] == 1
    assert bundle["reports"][0]["occurrences"] == 2
    assert out.stat().st_mode & 0o777 == 0o600

    # Running bundle again against the same dir ignores the generated triage-bundle-*.json file.
    bundle2 = ptb.build_bundle([tmp_path], generated_at="2026-12-14T20:00:00Z")
    assert bundle2["unique_report_count"] == 1


def test_pymobiledevice3_backend_retains_reports_and_deduplicates(tmp_path, monkeypatch):
    calls = []

    def run(args, *, cwd, capture_output, timeout):
        assert capture_output and timeout <= 60
        calls.append(args)
        if args[:3] == ["pymobiledevice3", "usbmux", "list"]:
            payload = json.dumps([{"UniqueDeviceID": "00008030-000D354C3A86802E"}]).encode()
            return subprocess.CompletedProcess(args, 0, b"\x1b[32m" + payload + b"\x1b[0m", b"")
        if args[:4] == ["pymobiledevice3", "crash", "pull", "--help"]:
            return subprocess.CompletedProcess(args, 0, b"--match --erase", b"")
        if args[:3] == ["pymobiledevice3", "crash", "pull"]:
            assert "--erase" not in args and "-e" not in args
            (Path(cwd) / "panic-full-2026-12-14.ips").write_text(SAMPLE_IPS, encoding="utf-8")
            return subprocess.CompletedProcess(args, 0, b"", b"INFO pulling")
        raise AssertionError(f"unexpected command: {args}")

    monkeypatch.setattr(panic_usb.subprocess, "run", run)
    assert panic_usb.import_usb_reports(tmp_path, None, backend="pymobiledevice3") == (1, 0)
    assert panic_usb.import_usb_reports(tmp_path, None, backend="pymobiledevice3") == (0, 1)
    pull_calls = [c for c in calls if c[:3] == ["pymobiledevice3", "crash", "pull"] and "--help" not in c]
    assert len(pull_calls) == 2
    for c in pull_calls:
        assert "--erase" not in c and "-e" not in c
        assert "--udid" in c and "00008030-000D354C3A86802E" in c
