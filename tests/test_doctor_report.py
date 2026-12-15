import json

from scripts import doctor_report as dr


FAKE_HOST_DIAG = {
    "tools": {
        "theos": True,
        "theos_path": "/opt/theos",
        "clang": True,
        "dpkg_deb": True,
        "git": True,
        "ssh": True,
        "python3": True,
        "ldid": True,
        "idevice_id": True,
        "ideviceinfo": True,
        "idevicecrashreport": True,
        "idevicecrashreport_safe_flags": True,
        "pymobiledevice3": True,
        "pymobiledevice3_version": "11.12.4",
        "xpf_cli": True,
    },
    "capabilities": {
        "build_tweak": True,
        "usb_device_info": True,
        "usb_panic_import_libimobiledevice": True,
        "usb_panic_import_pymobiledevice3": True,
        "panic_triage_bundle": True,
        "offline_xpf": True,
    },
}


def test_doctor_report_iphone11_pro_max_ios272():
    report = dr.build_doctor_report(
        product_type="iPhone12,5",
        os_version="27.2",
        os_build="24B119",
        hardware_model="D431AP",
        device_source="usb:libimobiledevice",
        generated_at="2026-12-14T20:00:00Z",
        host_diagnostics=FAKE_HOST_DIAG,
    )

    assert report["device_key"] == "iPhone12,5@24B119"
    assert report["device"]["soc"] == "A13"

    # W0lfSword verification, host diagnostics, and upstream support are strictly separate top-level fields.
    assert set(("w0lfsword_verification", "host_diagnostics", "upstream_support")).issubset(report.keys())

    w = report["w0lfsword_verification"]
    assert w["device_verification_status"] == "unknown"
    assert w["kernel_path_status"] == "unsupported"
    assert w["documented_kernel_ceiling_ios"] == "26.0.1"
    assert w["patched_in_ios"] == "26.1"

    u = report["upstream_support"]
    for name in ("dopamine", "palera1n", "trollstore"):
        assert u[name]["source_url"].startswith("https://")
        assert u[name]["checked_date"] == "2026-12-14"
        assert u[name]["status"] == "unsupported"


def test_doctor_report_preserves_explicit_unknown_for_untested_combo():
    report = dr.build_doctor_report(
        product_type="iPhone14,7",
        os_version="26.0.1",
        os_build="23A355",
        generated_at="2026-12-14T20:00:00Z",
        host_diagnostics=FAKE_HOST_DIAG,
    )
    assert report["device_key"] == "iPhone14,7@23A355"
    assert report["w0lfsword_verification"]["device_verification_status"] == "unknown"
    assert report["w0lfsword_verification"]["kernel_path_status"] == "supported_unverified"
    assert report["upstream_support"]["dopamine"]["status"] == "unknown"


def test_doctor_report_preserves_unknown_when_no_device_given():
    report = dr.build_doctor_report(
        generated_at="2026-12-14T20:00:00Z",
        host_diagnostics=FAKE_HOST_DIAG,
    )
    assert report["device_key"] == "unknown@unknown"
    assert report["w0lfsword_verification"]["device_verification_status"] == "unknown"
    assert report["w0lfsword_verification"]["kernel_path_status"] == "unknown"
    assert report["w0lfsword_verification"]["hardware_mitigation"] == "unknown"
    for name in ("dopamine", "palera1n", "trollstore"):
        assert report["upstream_support"][name]["status"] == "unknown"


def test_doctor_report_flags_mie_on_iphone18():
    report = dr.build_doctor_report(
        product_type="iPhone18,1",
        os_version="26.0.1",
        os_build="23A355",
        generated_at="2026-12-14T20:00:00Z",
        host_diagnostics=FAKE_HOST_DIAG,
    )
    assert report["w0lfsword_verification"]["hardware_mitigation"] == "memory_integrity_enforcement"
    assert report["w0lfsword_verification"]["kernel_path_status"] == "unsupported"
    assert json.loads(json.dumps(report))["device_key"] == "iPhone18,1@23A355"
