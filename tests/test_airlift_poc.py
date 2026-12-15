import json
import plistlib
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

from scripts import airlift_poc as ap


def test_make_archive_layout_and_extra_field():
    data = b"canary bytes"
    archive = ap.make_archive(data)
    with zipfile.ZipFile(__import__("io").BytesIO(archive)) as zf:
        names = set(zf.namelist())
        assert {
            "META-INF/",
            "META-INF/com.apple.ZipMetadata.plist",
            "a/", "a/b/", "a/b/c/", "var/", "var/tmp/",
            "a/b/c/jump", "payload",
        } <= names
        jump = zf.getinfo("a/b/c/jump")
        assert stat.S_ISLNK(jump.external_attr >> 16)
        assert zf.read("a/b/c/jump") == b"../../../var/tmp"
        assert jump.extra[:2] == b"\x53\x5a"
        assert zf.read("payload") == data
        meta = zf.getinfo("META-INF/com.apple.ZipMetadata.plist")
        assert stat.S_ISREG(meta.external_attr >> 16)
        assert plistlib.loads(zf.read(meta.filename)) == {"Version": 2}


def test_make_books_structure():
    identifiers = ["../../cl-src-aa/a/b/c/jump", "../../cl-src-aa/payload", "../../../var/tmp/x"]
    books = plistlib.loads(ap.make_books(identifiers))
    assert [row["Persistent ID"] for row in books["Books"]] == identifiers
    assert [row["Item ID"] for row in books["Books"]] == ["1", "2", "3"]
    assert all(row["DSID"] == "1" for row in books["Books"])


def test_build_inputs_writes_plan_and_paths(tmp_path):
    out = tmp_path / "inputs"
    result = ap.build_inputs(out, target="/var/tmp", token="abcdef0123456789abcd")
    assert result["ok"] is True
    assert result["token"] == "abcdef0123456789abcd"
    assert result["leaf"] == "cl-canary-abcdef0123456789abcd.bin"
    assert result["target"] == "/var/tmp/cl-canary-abcdef0123456789abcd.bin"
    assert result["identifiers"][0] == "../../cl-src-abcdef0123456789abcd/a/b/c/jump"
    assert result["identifiers"][1] == "../../cl-src-abcdef0123456789abcd/payload"
    import posixpath
    assert result["identifiers"][2] == posixpath.relpath(
        "/var/tmp/cl-canary-abcdef0123456789abcd.bin", ap.AIRLOCK)
    assert result["identifiers"][2] == "../../../../tmp/cl-canary-abcdef0123456789abcd.bin"
    for name in ("archive.zip", "Books.plist", "expected.bin", "plan.json"):
        assert (out / name).is_file()
    assert json.loads((out / "plan.json").read_text())["token"] == result["token"]
    assert len((out / "expected.bin").read_bytes()) == len(b"AirLift cleanroom proof ") + len(
        "abcdef0123456789abcd") + 1 + 32 + 1
    with zipfile.ZipFile(out / "archive.zip") as zf:
        assert zf.read("payload") == (out / "expected.bin").read_bytes()


def test_cli_make_only(tmp_path):
    completed = subprocess.run(
        [sys.executable, "scripts/airlift_poc.py", "--make-only", str(tmp_path / "mk")],
        capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    parsed = json.loads(completed.stdout)
    assert parsed["ok"] is True and parsed["mode"] == "make-only"
    assert (tmp_path / "mk" / "archive.zip").is_file()


def test_ensure_host_refuses_non_macos(monkeypatch):
    monkeypatch.setattr(ap.platform, "system", lambda: "Linux")
    try:
        ap.ensure_host()
    except RuntimeError as exc:
        assert "macOS" in str(exc)
    else:
        raise AssertionError("expected macOS-only error")


def test_host_parses_result_and_sets_override_env(monkeypatch):
    seen = {}

    def fake_run(command, capture_output, text, timeout, env):
        seen["command"] = command
        seen["env"] = env
        return subprocess.CompletedProcess(
            command, 0, "", 'AIRLIFT_RESULT={"ok":true,"booksExisted":false}\n')

    monkeypatch.setattr(ap, "ensure_host", lambda: Path("/fake/host"))
    monkeypatch.setattr(ap.subprocess, "run", fake_run)
    result = ap.host("preflight", "UDID", "a", "b", "c", allow_untested=True)
    assert result == {"ok": True, "booksExisted": False}
    assert seen["command"][:3] == ["/fake/host", "preflight", "UDID"]
    assert seen["env"]["AIRLIFT_ALLOW_UNTESTED_BUILD"] == "1"


def test_run_orchestration_and_cleanup(monkeypatch):
    calls = []

    def fake_host(mode, device, *args, timeout=50, allow_failure=False,
                  allow_untested=False):
        calls.append((mode, args, allow_untested))
        if mode == "preflight":
            return {"ok": True, "booksExisted": False, "syncExisted": False,
                    "databaseExisted": False}
        if mode == "stage":
            return {"ok": True}
        if mode == "sync":
            return {"ok": True, "fileCompleteCallsReturned": 3}
        if mode == "finish":
            return {"ok": True, "bytesMatch": True, "cleanupComplete": True}
        raise AssertionError(mode)

    monkeypatch.setattr(ap, "host", fake_host)
    result = ap.run("UDID", "/var/tmp", allow_untested=True)
    assert result["ok"] is True
    assert result["exactBytesRecovered"] is True
    assert result["cleanupComplete"] is True
    assert result["untestedBuildOverride"] is True
    assert [c[0] for c in calls] == ["preflight", "stage", "sync", "finish"]
    assert all(c[2] for c in calls)
    assert len(calls[2][1]) == 6  # three identifier/path pairs
    assert "recoveryFiles" not in result
