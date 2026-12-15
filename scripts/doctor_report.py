#!/usr/bin/env python3
"""Machine-readable host & device compatibility report for W0lfSword doctor.

Keyed by ProductType and exact OS BuildVersion (<product>@<build>). Keeps
W0lfSword's own verification, host diagnostic capabilities, and upstream
jailbreak/installer claims strictly separate, preserving explicit "unknown"
states for untested combinations. Pure stdlib.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SCHEMA_VERSION = 1
UPSTREAM_CHECKED_DATE = "2026-12-14"

ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# ProductType major prefix -> (SoC label, chip generation int, MIE flag)
# Matches the hardware generations documented in ROADMAP.md / W0lfSword.
PRODUCT_SOC_PREFIXES = {
    "iPhone8,": ("A9", 9, False),
    "iPhone9,": ("A10", 10, False),
    "iPhone10,": ("A11", 11, False),
    "iPhone11,": ("A12", 12, False),
    "iPhone12,": ("A13", 13, False),
    "iPhone13,": ("A14", 14, False),
    "iPhone14,": ("A15", 15, False),
    "iPhone15,": ("A16", 16, False),
    "iPhone16,": ("A17 Pro", 17, False),
    "iPhone17,": ("A18", 18, False),
    "iPhone18,": ("A19 (MIE)", 19, True),
}

# Exact product@build combinations that have direct verification records in the repo.
# Untested combinations remain explicitly "unknown" for device_verification_status.
VERIFIED_W0LFSWORD_BUILDS = {
    "iPhone12,8@22E252": {
        "ios": "18.4.1",
        "scope": "host_and_readonly_probed",
        "note": "SE2 (A13) 18.4.1 has recorded readonly/staged probe runs; staged write fixes pending re-test.",
    },
}

UPSTREAM_SOURCES = {
    "dopamine": {
        "kind": "jailbreak",
        "latest_release": "3.0.13",
        "listed_range": "A12/A13 iOS 26.0-26.0.1 (plus earlier documented arm64e ranges)",
        "source_url": "https://github.com/opa334/Dopamine/",
        "releases_url": "https://github.com/opa334/Dopamine/releases/",
        "checked_date": UPSTREAM_CHECKED_DATE,
    },
    "palera1n": {
        "kind": "jailbreak",
        "listed_range": "A8-A11 hardware",
        "source_url": "https://palera.in/",
        "checked_date": UPSTREAM_CHECKED_DATE,
    },
    "trollstore": {
        "kind": "ipa_installer",
        "listed_range": "iOS 14.0 beta 2 - 17.0 (with 16.x gaps; IPA installer, not a jailbreak)",
        "source_url": "https://github.com/opa334/TrollStore",
        "checked_date": UPSTREAM_CHECKED_DATE,
    },
}


def parse_version_tuple(version_str):
    if not version_str or version_str == "unknown":
        return None
    m = re.match(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(version_str))
    if not m:
        return None
    return tuple(int(g or 0) for g in m.groups())


def lookup_soc(product_type):
    if not product_type or product_type == "unknown":
        return {"soc": "unknown", "generation": None, "mie": None}
    for prefix, (soc, gen, mie) in PRODUCT_SOC_PREFIXES.items():
        if product_type.startswith(prefix):
            return {"soc": soc, "generation": gen, "mie": mie}
    return {"soc": "unknown", "generation": None, "mie": None}


def _run_cmd(args, timeout=5):
    try:
        res = subprocess.run(args, capture_output=True, timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    return res


def probe_usb_device():
    """Read-only USB query for connected device ProductType / ProductVersion / BuildVersion."""
    if shutil.which("ideviceinfo"):
        fields = {}
        for key in ("ProductType", "ProductVersion", "BuildVersion", "HardwareModel"):
            res = _run_cmd(["ideviceinfo", "-k", key], timeout=5)
            if res is not None and res.returncode == 0:
                val = res.stdout.decode("utf-8", errors="replace").strip()
                if val:
                    fields[key] = val
        if fields.get("ProductType") or fields.get("BuildVersion"):
            return {
                "product_type": fields.get("ProductType", "unknown"),
                "os_version": fields.get("ProductVersion", "unknown"),
                "os_build": fields.get("BuildVersion", "unknown"),
                "hardware_model": fields.get("HardwareModel", "unknown"),
                "source": "usb:libimobiledevice",
            }

    if shutil.which("pymobiledevice3"):
        res = _run_cmd(["pymobiledevice3", "usbmux", "list", "--usb"], timeout=10)
        if res is not None and res.returncode == 0:
            cleaned = ANSI_ESCAPE.sub("", res.stdout.decode("utf-8", errors="replace")).strip()
            try:
                items = json.loads(cleaned) if cleaned else []
            except json.JSONDecodeError:
                items = []
            if isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict):
                item = items[0]
                return {
                    "product_type": item.get("ProductType") or "unknown",
                    "os_version": item.get("ProductVersion") or "unknown",
                    "os_build": item.get("BuildVersion") or "unknown",
                    "hardware_model": "unknown",
                    "source": "usb:pymobiledevice3",
                }
    return None


def probe_host_diagnostics(project_dir):
    """Inspect local host build and diagnostic tools without modifying anything."""
    theos_env = os.environ.get("THEOS", "")
    theos_candidates = [theos_env] if theos_env else [
        os.path.expanduser("~/theos"),
        "/opt/theos",
    ]
    theos_path = next(
        (p for p in theos_candidates if p and os.path.isdir(os.path.join(p, "makefiles"))),
        None,
    )

    idevicecrashreport = shutil.which("idevicecrashreport")
    icr_safe_flags = False
    if idevicecrashreport:
        res = _run_cmd(["idevicecrashreport", "--help"], timeout=5)
        if res is not None:
            combined = (res.stdout or b"") + (res.stderr or b"")
            icr_safe_flags = (b"--keep" in combined) and (b"--filter" in combined)

    pmd3 = shutil.which("pymobiledevice3")
    pmd3_version = None
    if pmd3:
        res = _run_cmd(["pymobiledevice3", "version"], timeout=5)
        if res is not None and res.returncode == 0:
            pmd3_version = ANSI_ESCAPE.sub("", res.stdout.decode("utf-8", errors="replace")).strip() or None

    xpf_cli = Path(project_dir) / "tools" / "xpf-cli" / "xpf-cli"
    triage_script = Path(project_dir) / "scripts" / "panic_triage_bundle.py"

    tools = {
        "theos": bool(theos_path),
        "theos_path": theos_path,
        "clang": bool(shutil.which("clang")),
        "dpkg_deb": bool(shutil.which("dpkg-deb")),
        "git": bool(shutil.which("git")),
        "ssh": bool(shutil.which("ssh")),
        "python3": bool(shutil.which("python3")),
        "ldid": bool(shutil.which("ldid") or (Path(project_dir) / "scripts" / "ldid").is_file()),
        "idevice_id": bool(shutil.which("idevice_id")),
        "ideviceinfo": bool(shutil.which("ideviceinfo")),
        "idevicecrashreport": bool(idevicecrashreport),
        "idevicecrashreport_safe_flags": icr_safe_flags,
        "pymobiledevice3": bool(pmd3),
        "pymobiledevice3_version": pmd3_version,
        "xpf_cli": xpf_cli.is_file() and os.access(xpf_cli, os.X_OK),
    }

    capabilities = {
        "build_tweak": tools["theos"] and tools["clang"] and tools["dpkg_deb"],
        "usb_device_info": tools["ideviceinfo"] or tools["pymobiledevice3"],
        "usb_panic_import_libimobiledevice": tools["idevice_id"] and tools["idevicecrashreport_safe_flags"],
        "usb_panic_import_pymobiledevice3": tools["pymobiledevice3"],
        "panic_triage_bundle": tools["python3"] and triage_script.is_file(),
        "offline_xpf": tools["xpf_cli"],
    }

    return {"tools": tools, "capabilities": capabilities}


def evaluate_w0lfsword_verification(product_type, os_version, os_build, soc_info):
    device_key = f"{product_type}@{os_build}"
    ver_tuple = parse_version_tuple(os_version)
    verified_entry = VERIFIED_W0LFSWORD_BUILDS.get(device_key)

    device_verification = "verified" if verified_entry else "unknown"
    mitigation = (
        "memory_integrity_enforcement"
        if soc_info["mie"] is True
        else ("none_documented" if soc_info["mie"] is False else "unknown")
    )

    if soc_info["mie"] is True:
        kernel_status = "unsupported"
        note = "Hardware enforces Memory Integrity Enforcement (MIE); existing kernel path is unsupported."
    elif ver_tuple is not None and ver_tuple >= (26, 1, 0):
        kernel_status = "unsupported"
        note = "OS version is at or above iOS 26.1, where Apple patched CVE-2025-43520 (DarkSword ceiling is 26.0.1)."
    elif ver_tuple is not None and (17, 0, 0) <= ver_tuple <= (26, 0, 1) and soc_info["generation"] is not None:
        if 12 <= soc_info["generation"] <= 18:
            kernel_status = "supported_verified" if verified_entry else "supported_unverified"
            note = (
                verified_entry["note"]
                if verified_entry
                else "Within documented DarkSword window (iOS 17.0-26.0.1, A12-A18), but this exact product@build is untested."
            )
        else:
            kernel_status = "unsupported"
            note = "Hardware generation is outside the documented A12-A18 DarkSword kernel path."
    elif ver_tuple is not None and ver_tuple < (17, 0, 0):
        kernel_status = "unsupported"
        note = "OS version is below the documented iOS 17.0 DarkSword window."
    else:
        kernel_status = "unknown"
        note = "Product type and/or exact OS version/build is missing or unmapped; preserving explicit unknown state."

    return {
        "device_verification_status": device_verification,
        "kernel_path_status": kernel_status,
        "documented_kernel_ceiling_ios": "26.0.1",
        "patched_in_ios": "26.1",
        "hardware_mitigation": mitigation,
        "notes": note,
    }


def evaluate_upstream_support(product_type, os_version, os_build, soc_info):
    ver_tuple = parse_version_tuple(os_version)
    gen = soc_info["generation"]

    # Dopamine (upstream 3.0.13 lists stable 26.0-26.0.1 on A12/A13; earlier arm64e versions documented separately)
    if gen is None or ver_tuple is None:
        dop_status = "unknown"
    elif ver_tuple >= (26, 1, 0):
        dop_status = "unsupported"
    elif (26, 0, 0) <= ver_tuple <= (26, 0, 1):
        dop_status = "listed_supported" if gen in (12, 13) else "unknown"
    else:
        # Earlier iOS branches (15.x-18.x) have per-SoC/per-version upstream tables; avoid guessing.
        dop_status = "unknown"

    # palera1n (A8-A11 hardware range)
    if gen is None:
        pale_status = "unknown"
    elif 8 <= gen <= 11:
        pale_status = "hardware_in_range_check_os"
    else:
        pale_status = "unsupported"

    # TrollStore (IPA installer ending at iOS 17.0, with 16.x gaps)
    if ver_tuple is None:
        ts_status = "unknown"
    elif ver_tuple > (17, 0, 0):
        ts_status = "unsupported"
    elif (16, 0, 0) <= ver_tuple < (17, 0, 0):
        ts_status = "unknown"  # 16.x has version/arm64e gaps; require exact check
    elif ver_tuple == (17, 0, 0) or (14, 0, 0) <= ver_tuple < (16, 0, 0):
        ts_status = "listed_supported_check_install_method"
    else:
        ts_status = "unsupported"

    out = {}
    for name, status in (
        ("dopamine", dop_status),
        ("palera1n", pale_status),
        ("trollstore", ts_status),
    ):
        meta = dict(UPSTREAM_SOURCES[name])
        meta["status"] = status
        out[name] = meta
    return out


def build_doctor_report(
    *,
    product_type="unknown",
    os_version="unknown",
    os_build="unknown",
    hardware_model="unknown",
    device_source="none",
    project_dir=None,
    generated_at=None,
    host_diagnostics=None,
):
    project_dir = Path(project_dir) if project_dir else Path(__file__).resolve().parent.parent
    product_type = (product_type or "unknown").strip() or "unknown"
    os_version = (os_version or "unknown").strip() or "unknown"
    os_build = (os_build or "unknown").strip() or "unknown"
    hardware_model = (hardware_model or "unknown").strip() or "unknown"

    soc_info = lookup_soc(product_type)
    device_key = f"{product_type}@{os_build}"
    host_diag = host_diagnostics if host_diagnostics is not None else probe_host_diagnostics(project_dir)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_key": device_key,
        "device": {
            "product_type": product_type,
            "os_version": os_version,
            "os_build": os_build,
            "hardware_model": hardware_model,
            "soc": soc_info["soc"],
            "source": device_source,
        },
        "w0lfsword_verification": evaluate_w0lfsword_verification(
            product_type, os_version, os_build, soc_info
        ),
        "host_diagnostics": host_diag,
        "upstream_support": evaluate_upstream_support(
            product_type, os_version, os_build, soc_info
        ),
    }


def format_text_report(report):
    d = report["device"]
    w = report["w0lfsword_verification"]
    h = report["host_diagnostics"]["capabilities"]
    u = report["upstream_support"]
    lines = [
        f"  device key       {report['device_key']}  (iOS {d['os_version']}, SoC {d['soc']}, source {d['source']})",
        f"  w0lfsword        device_verification={w['device_verification_status']}  kernel_path={w['kernel_path_status']}  mitigation={w['hardware_mitigation']}",
        f"                   {w['notes']}",
        "  host capabilities:",
        f"    build_tweak={h['build_tweak']}  usb_device_info={h['usb_device_info']}  offline_xpf={h['offline_xpf']}",
        f"    usb_panic_libimobiledevice={h['usb_panic_import_libimobiledevice']}  usb_panic_pymobiledevice3={h['usb_panic_import_pymobiledevice3']}  triage_bundle={h['panic_triage_bundle']}",
        "  upstream support (separate from W0lfSword verification):",
    ]
    for name, info in u.items():
        lines.append(
            f"    {name:<11} status={info['status']}  checked={info['checked_date']}  source={info['source_url']}"
        )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", default=None, help="Apple ProductType (e.g. iPhone12,5)")
    parser.add_argument("--ios", default=None, help="iOS ProductVersion (e.g. 27.2)")
    parser.add_argument("--build", default=None, help="Exact OS BuildVersion (e.g. 24B119)")
    parser.add_argument("--usb", action="store_true", help="Probe a connected USB device (read-only)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Optional file path to write JSON report")
    args = parser.parse_args(argv)

    product = args.product
    ios = args.ios
    build = args.build
    hw_model = "unknown"
    source = "args" if (product or ios or build) else "none"

    if args.usb or (product is None and ios is None and build is None):
        probed = probe_usb_device()
        if probed:
            product = product or probed["product_type"]
            ios = ios or probed["os_version"]
            build = build or probed["os_build"]
            hw_model = probed["hardware_model"]
            source = probed["source"] if source == "none" else f"args+{probed['source']}"

    report = build_doctor_report(
        product_type=product or "unknown",
        os_version=ios or "unknown",
        os_build=build or "unknown",
        hardware_model=hw_model,
        device_source=source,
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
