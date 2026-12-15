import hashlib
import importlib.util
import struct
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MUTATOR = ROOT / "research" / "imageio_mutate.py"


def _load_mutator():
    spec = importlib.util.spec_from_file_location("imageio_mutate", MUTATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


mut = _load_mutator()
EXR_MAGIC = b"\x76\x2f\x31\x01"


def _cstr(value):
    return value.encode() + b"\x00"


def _exr_attr(name, typ, value):
    return _cstr(name) + _cstr(typ) + struct.pack("<I", len(value)) + value


def _exr_chlist(channels):
    out = bytearray()
    for name, pixel_type, xs, ys in channels:
        out.extend(_cstr(name))
        out.extend(struct.pack("<iB3xii", pixel_type, 0, xs, ys))
    out.extend(b"\x00")
    return bytes(out)


def make_exr(path, width=8, height=4, channels=None, compression=0,
             include_chunk_count=True):
    if channels is None:
        channels = [("A", 2, 1, 1), ("B", 1, 1, 1)]
    header = bytearray(EXR_MAGIC)
    header.extend(struct.pack("<I", 2))
    header.extend(_exr_attr("channels", "chlist", _exr_chlist(channels)))
    header.extend(_exr_attr("compression", "compression",
                            struct.pack("<B", compression)))
    header.extend(_exr_attr("dataWindow", "box2i",
                            struct.pack("<iiii", 0, 0, width - 1, height - 1)))
    dw = max(1, width // 2)
    dh = max(1, height // 2)
    header.extend(_exr_attr("displayWindow", "box2i",
                            struct.pack("<iiii", 0, 0, dw - 1, dh - 1)))
    header.extend(_exr_attr("lineOrder", "lineOrder", struct.pack("<B", 0)))
    header.extend(_exr_attr("pixelAspectRatio", "float",
                            struct.pack("<f", 1.0)))
    header.extend(_exr_attr("screenWindowCenter", "v2f",
                            struct.pack("<ff", 0.0, 0.0)))
    header.extend(_exr_attr("screenWindowWidth", "float",
                            struct.pack("<f", 1.0)))
    if include_chunk_count:
        header.extend(_exr_attr("chunkCount", "int",
                                struct.pack("<i", height)))
    header.extend(b"\x00")

    offset_table_size = height * 8
    cur = len(header) + offset_table_size
    offsets = []
    chunk_data = bytearray()
    for y in range(height):
        payload = bytes([0x40 + (y % 32)]) * 16
        offsets.append(cur)
        chunk = struct.pack("<ii", y, len(payload)) + payload
        chunk_data.extend(chunk)
        cur += len(chunk)
    body = b"".join(struct.pack("<Q", off) for off in offsets) + bytes(chunk_data)
    path.write_bytes(bytes(header) + body)


def make_dng(path):
    entries = [
        (0x0100, 3, 1, 16),
        (0x0101, 3, 1, 16),
        (0x0103, 3, 1, 7),
        (0x0115, 3, 1, 4),
    ]
    ifd = bytearray(struct.pack("<H", len(entries)))
    for tag, typ, count, value in entries:
        ifd.extend(struct.pack("<HHII", tag, typ, count, value))
    ifd.extend(struct.pack("<I", 0))
    data = bytearray(b"II\x2a\x00" + struct.pack("<I", 8) + bytes(ifd))
    ncomp = 4
    sof3_payload = (bytes([12]) + struct.pack(">HH", 16, 16) +
                    bytes([ncomp]) + bytes([1, 0x11, 0, 2, 0x11, 1,
                                             3, 0x11, 1, 4, 0x11, 1]))
    data.extend(b"\xff\xc3" + struct.pack(">H", 2 + len(sof3_payload)) +
                sof3_payload)
    path.write_bytes(bytes(data))


def make_jpeg(path):
    dqt_payload = bytes([0x00]) + bytes(range(64))
    dqt = b"\xff\xdb" + struct.pack(">H", 2 + len(dqt_payload)) + dqt_payload
    sof_payload = (bytes([8]) + struct.pack(">HH", 16, 16) + bytes([3]) +
                   bytes([1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]))
    sof = b"\xff\xc0" + struct.pack(">H", 2 + len(sof_payload)) + sof_payload
    sos_payload = (bytes([3]) + bytes([1, 0x00, 2, 0x00, 3, 0x00]) +
                   bytes([0, 63, 0]))
    sos = b"\xff\xda" + struct.pack(">H", 2 + len(sos_payload)) + sos_payload
    data = b"\xff\xd8" + dqt + sof + sos + b"\x12\x34\xff\x00\x56" + b"\xff\xd9"
    path.write_bytes(data)


def run_mutator(seed, outdir, strategy="all", manifest=None,
                random_seed=0xC0FFEE, count=8):
    cmd = [
        sys.executable, str(MUTATOR), str(seed), str(outdir),
        "--strategy", strategy, "--random-seed", str(random_seed),
        "--count", str(count),
    ]
    if manifest is not None:
        cmd.extend(["--manifest", str(manifest)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    return proc


def read_manifest(path):
    rows = []
    for line in path.read_text().splitlines():
        fields = line.split("\t")
        assert len(fields) == 7, line
        rows.append(fields)
    return rows


def assert_manifest_valid(rows, outdir, expected_strategy):
    assert rows
    for sha, fname, strategy, off, old, new, desc in rows:
        assert strategy == expected_strategy
        assert desc
        assert off == "-" or off.startswith("0x")
        assert old == "-" or old.startswith("0x")
        assert new == "-" or new.startswith("0x")
        p = outdir / fname
        assert p.is_file(), fname
        assert hashlib.sha256(p.read_bytes()).hexdigest() == sha
        assert p.name.startswith(Path(fname).stem.rsplit("_m", 1)[0])


def test_exr_parser_reads_header_and_offset_table(tmp_path):
    seed = tmp_path / "seed.exr"
    make_exr(seed, width=8, height=4)
    info = mut.EXRInfo(seed.read_bytes())
    assert info.parse() is True
    assert info.version_num == 2
    assert len(info.channels) == 2
    assert info.compression[1] == 0
    assert info.data_window["width"] == 8
    assert info.data_window["height"] == 4
    assert info.chunk_count[1] == 4
    assert info.offset_table_count == 4
    assert len(info.offset_entries) == 4


def test_exr_mutations_deterministic_and_manifest(tmp_path):
    seed = tmp_path / "seed.exr"
    make_exr(seed, width=8, height=4)
    seed_size = seed.stat().st_size

    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = tmp_path / "m1.tsv"
    m2 = tmp_path / "m2.tsv"
    run_mutator(seed, out1, strategy="exr", manifest=m1)
    run_mutator(seed, out2, strategy="exr", manifest=m2)

    assert m1.read_bytes() == m2.read_bytes()
    rows1 = read_manifest(m1)
    rows2 = read_manifest(m2)
    assert rows1 == rows2
    assert_manifest_valid(rows1, out1, "exr")
    assert_manifest_valid(rows2, out2, "exr")

    for fname in (r[1] for r in rows1):
        p = out1 / fname
        assert p.read_bytes()[:4] == EXR_MAGIC
        assert p.stat().st_size <= seed_size + 1024
    for fname in (r[1] for r in rows2):
        assert (out2 / fname).read_bytes() == (out1 / fname).read_bytes()

    descs = "\n".join(r[6] for r in rows1)
    for token in ("width", "height", "chlist channel count", "pixelType",
                  "compression", "chunkCount", "offset[", "CVE-28990"):
        assert token in descs, token
    assert len(rows1) < 300


def test_exr_auto_detect_all_strategy(tmp_path):
    seed = tmp_path / "auto.exr"
    make_exr(seed)
    outdir = tmp_path / "out"
    manifest = tmp_path / "manifest.tsv"
    run_mutator(seed, outdir, strategy="all", manifest=manifest)
    rows = read_manifest(manifest)
    assert_manifest_valid(rows, outdir, "exr")


def test_dng_mutations_deterministic_and_manifest(tmp_path):
    seed = tmp_path / "seed.dng"
    make_dng(seed)
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = tmp_path / "m1.tsv"
    m2 = tmp_path / "m2.tsv"
    run_mutator(seed, out1, strategy="dng", manifest=m1)
    run_mutator(seed, out2, strategy="dng", manifest=m2)

    assert m1.read_bytes() == m2.read_bytes()
    rows1 = read_manifest(m1)
    assert_manifest_valid(rows1, out1, "dng")
    for fname in (r[1] for r in rows1):
        assert (out2 / fname).read_bytes() == (out1 / fname).read_bytes()
    descs = "\n".join(r[6] for r in rows1)
    assert "SamplesPerPixel" in descs
    assert "SOF3" in descs
    assert "compression" in descs

    out3 = tmp_path / "out3"
    m3 = tmp_path / "m3.tsv"
    run_mutator(seed, out3, strategy="all", manifest=m3)
    assert_manifest_valid(read_manifest(m3), out3, "dng")


def test_jpeg_mutations_deterministic_and_manifest(tmp_path):
    seed = tmp_path / "seed.jpg"
    make_jpeg(seed)
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = tmp_path / "m1.tsv"
    m2 = tmp_path / "m2.tsv"
    run_mutator(seed, out1, strategy="jpeg", manifest=m1)
    run_mutator(seed, out2, strategy="jpeg", manifest=m2)

    assert m1.read_bytes() == m2.read_bytes()
    rows1 = read_manifest(m1)
    assert_manifest_valid(rows1, out1, "jpeg")
    for fname in (r[1] for r in rows1):
        assert (out2 / fname).read_bytes() == (out1 / fname).read_bytes()
    descs = "\n".join(r[6] for r in rows1)
    assert "SOF" in descs
    assert "DQT" in descs
    assert "SOS" in descs
    assert "scan" in descs

    out3 = tmp_path / "out3"
    m3 = tmp_path / "m3.tsv"
    run_mutator(seed, out3, strategy="all", manifest=m3)
    assert_manifest_valid(read_manifest(m3), out3, "jpeg")


def test_generic_strategy_and_unknown_autodetect(tmp_path):
    seed = tmp_path / "blob.bin"
    seed.write_bytes(b"not-an-image-" * 20)
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = tmp_path / "m1.tsv"
    m2 = tmp_path / "m2.tsv"
    run_mutator(seed, out1, strategy="generic", manifest=m1, count=4)
    run_mutator(seed, out2, strategy="generic", manifest=m2, count=4)

    assert m1.read_bytes() == m2.read_bytes()
    rows1 = read_manifest(m1)
    assert_manifest_valid(rows1, out1, "generic")
    for fname in (r[1] for r in rows1):
        assert (out2 / fname).read_bytes() == (out1 / fname).read_bytes()

    out3 = tmp_path / "out3"
    m3 = tmp_path / "m3.tsv"
    run_mutator(seed, out3, strategy="all", manifest=m3, count=4)
    assert_manifest_valid(read_manifest(m3), out3, "generic")


def test_runner_script_normalizes_pytest_timing():
    runner = ROOT / "scripts" / "run_imageio_mutate_tests.sh"
    assert runner.is_file()
    text = runner.read_text()
    assert "tests/test_imageio_mutate.py" in text
    assert "sed -E" in text
