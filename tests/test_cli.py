# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""CLI flags, output, diagnostics and subprocess entry points."""

import io
import json
import logging
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import pytest

from vdiskprobe.version import __version__

from vdiskprobe import cli, detect
from vdiskprobe.errors import InvalidSourceError
from vdiskprobe.info import ImageInfo

pytestmark = pytest.mark.usefixtures("package_logger")


def test_module_entry_point_and_import(monkeypatch, capsys: pytest.CaptureFixture[str]):
    monkeypatch.setattr("sys.argv", ["vdiskprobe", "--list-formats"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("vdiskprobe", run_name="__main__")
    assert exc.value.code == 0
    out: str = capsys.readouterr().out
    assert "qcow2" in out
    runpy.run_module("vdiskprobe.__main__", run_name="module_import_check")
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "args, level",
    [
        ([], logging.WARNING),
        (["-v"], logging.INFO),
        (["-vv"], logging.DEBUG),
        (["--quiet"], logging.ERROR),
        (["-vvv", "-q"], logging.ERROR),
    ],
)
def test_log_levels(args, level):
    assert cli.resolve_log_level(cli.build_parser().parse_args(args)) == level


@pytest.mark.parametrize(
    "args, code", [([], 2), (["-v"], 2), (["-h"], 0), (["--help"], 0), (["-V"], 0), (["--version"], 0)]
)
def test_parser_exits(args, code, capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == code
    out: str
    err: str
    out, err = capsys.readouterr()
    if code == 0:
        assert "vdiskprobe" in out
    else:
        assert err and not out


def test_json_output(tmp_path, capsys: pytest.CaptureFixture[str]):
    path = tmp_path / "disk.qcow2"
    path.write_bytes(b"QFI\xfb" + struct.pack(">I", 3))
    assert cli.main([str(path), "--json"]) == 0
    out: str
    err: str
    out, err = capsys.readouterr()
    payload = json.loads(out)
    assert payload["format"] == "qcow2"
    assert payload["file_size"] == 8
    assert payload["virtual_size"] is None
    assert payload["source_name"] == str(path)
    assert out == json.dumps(payload, sort_keys=True, indent=2) + "\n"
    assert err == ""


def test_list_formats_precedes_json(capsys: pytest.CaptureFixture[str]):
    assert cli.main(["--list-formats", "--json"]) == 0
    out: str
    err: str
    out, err = capsys.readouterr()
    assert len(out.splitlines()) == 13
    assert out.startswith("qcow:")
    assert "(aliases: vhd)" in out
    assert "raw:" in out
    assert not err


def test_text_stream_translates_line_endings_once(monkeypatch):
    """A stream that converts LF to CRLF must not receive a second carriage return."""
    monkeypatch.setattr(os, "linesep", "\r\n")
    buffer = io.BytesIO()
    with io.TextIOWrapper(buffer, encoding="utf-8", newline="\r\n") as stream:
        cli.print_formats(stream)
        cli.print_human(ImageInfo("raw", "Raw image"), stream)
        stream.flush()
        report = buffer.getvalue()
    assert b"\r\nraw:" in report
    assert b"\r\nformat: raw\r\n" in report
    assert b"\r\r\n" not in report


@pytest.mark.parametrize(
    "name, expected", [(0, "0"), (b"disk.raw", "disk.raw"), ("", "<unknown>"), (None, "<unknown>")]
)
def test_human_report_stream_names(name, expected):
    """Distinguish descriptor zero from a missing name and display the filename itself."""
    stream = io.StringIO()
    cli.print_human(ImageInfo("raw", "Raw image", source_name=name), stream)
    assert stream.getvalue().splitlines()[0] == f"path: {expected}"


def test_human_report_uses_the_stream_name_protocol():
    """Use the descriptor or filesystem name without testing the object's truth value."""

    class Filename:
        def __fspath__(self):
            return b"disk.raw"

        def __bool__(self):
            raise AssertionError("stream names need no truth value")

    class Descriptor(Filename):
        def __index__(self):
            return 0

    for name, expected in [(Filename(), "disk.raw"), (Descriptor(), "0")]:
        info = ImageInfo("raw", "Raw image", source_name=name)
        stream = io.StringIO()
        cli.print_human(info, stream)
        assert stream.getvalue().splitlines()[0] == f"path: {expected}"
        assert info.source_name is name


def test_descriptor_and_label(tmp_path):
    """The same string can identify a descriptor for FileIO or supply an explicit label."""

    class Label(str):
        def __index__(self):
            return descriptor

    name = Label("disk.raw")
    with (tmp_path / "other.raw").open("w+b") as owner:
        descriptor = owner.fileno()
        with io.FileIO(name, closefd=False) as source:
            unnamed = detect(source)
            labelled = detect(source, name=name)
        assert unnamed.source_name is name
        assert os.fstat(descriptor).st_size == 0
        for info, expected in [(unnamed, descriptor), (labelled, "disk.raw")]:
            assert info.to_dict()["source_name"] == expected
            stream = io.StringIO()
            cli.print_human(info, stream)
            assert stream.getvalue().splitlines()[0] == f"path: {expected}"


def test_human_report_preserves_source_label():
    """Keep a non-empty label and display its text even with custom formatting."""

    class Label(str):
        def __bool__(self):
            return False

        def __ne__(self, value: object, /) -> bool:
            raise AssertionError("a label needs no comparison")

        def __format__(self, format_spec: str, /) -> str:
            return "other"

    label = Label("disk.raw")
    with io.BytesIO(b"raw") as source:
        source.name = "original"
        info = detect(source, name=label)
        assert info.source_name is label
        assert detect(source, name="").source_name == "original"
        assert detect(source, name=Label("")).source_name == "original"
    stream = io.StringIO()
    cli.print_human(info, stream)
    assert stream.getvalue().splitlines()[0] == "path: disk.raw"


def test_human_output_and_optional_fields():
    info = ImageInfo(
        "custom", "description", 0.95, True, "Custom", "disk", {"z": 2, "a": 1}, ["alias"], 1024, 512, 2**40, 4096
    )
    stream = io.StringIO()
    cli.print_human(info, stream)
    text = stream.getvalue()
    assert "file_size: 1 KiB (1024 bytes)" in text
    assert "virtual_size: 1 TiB (1099511627776 bytes)" in text
    assert "confidence: 0.95" in text
    assert "read_only: yes" in text
    assert "aliases: alias" in text
    assert text.index("a: 1") < text.index("z: 2")
    stream = io.StringIO()
    cli.print_human(ImageInfo("raw", "raw"), stream)
    assert "file_size:" not in stream.getvalue()
    assert "path: <unknown>" in stream.getvalue()


@pytest.mark.parametrize(
    "encoding, expected",
    [("ascii", r"\u20ac-\u78c1\u76d8"), ("cp1252", r"€-\u78c1\u76d8"), ("utf-8", "€-磁盘")],
)
def test_human_output_with_a_restricted_encoding(encoding, expected):
    """A redirected report must preserve the characters the stream can represent."""
    info = ImageInfo("qcow2", "QEMU", source_name="€-磁盘.qcow2")
    buffer = io.BytesIO()
    with io.TextIOWrapper(buffer, encoding=encoding, newline="") as stream:
        cli.print_human(info, stream)
        stream.flush()
        lines = buffer.getvalue().decode(encoding).splitlines()
    assert lines[:2] == [f"path: {expected}.qcow2", "format: qcow2"]


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, "0 bytes (0 bytes)"),
        (1536, "1.5 KiB (1536 bytes)"),
        (-1536, "-1.5 KiB (-1536 bytes)"),
        (12345, "12.1 KiB (12345 bytes)"),
        (102400, "100 KiB (102400 bytes)"),
    ],
)
def test_size_formatting(value, expected):
    assert cli.format_size(value) == expected


@pytest.mark.parametrize("error", [OSError("missing"), InvalidSourceError("invalid")])
def test_errors_stay_on_stderr(monkeypatch, error, capsys: pytest.CaptureFixture[str]):
    def fail(_path):
        raise error

    monkeypatch.setattr("vdiskprobe.cli.detect_path", fail)
    assert cli.main(["disk"]) == 1
    out: str
    err: str
    out, err = capsys.readouterr()
    assert not out
    assert "vdiskprobe:" in err
    assert str(error) in err


@pytest.mark.parametrize(
    "error",
    [
        OSError("missing"),
        InvalidSourceError("invalid €-磁盘"),
        UnicodeEncodeError("ascii", "€-磁盘", 0, 1, "invalid path"),
    ],
)
def test_diagnostics_with_a_restricted_encoding(monkeypatch, error, capsys: pytest.CaptureFixture[str]):
    """Keep encodable text in a diagnostic and escape only the unsupported characters."""

    def fail(_path):
        raise error

    monkeypatch.setattr("vdiskprobe.cli.detect_path", fail)
    buffer = io.BytesIO()
    with io.TextIOWrapper(buffer, encoding="cp1252") as stream, monkeypatch.context() as patch:
        patch.setattr(sys, "stderr", stream)
        assert cli.main(["--json", "€-磁盘"]) == 1
        stream.flush()
        text = buffer.getvalue().decode("cp1252")
    assert text.startswith("vdiskprobe: ")
    assert r"€-\u78c1\u76d8" in text
    assert not capsys.readouterr().out


@pytest.mark.parametrize("error", [RuntimeError("bug"), UnicodeEncodeError("ascii", "磁", 0, 1, "unrelated text")])
def test_unexpected_programming_errors_propagate(monkeypatch, error):
    def fail(_path):
        raise error

    monkeypatch.setattr("vdiskprobe.cli.detect_path", fail)
    with pytest.raises(type(error)) as caught:
        cli.main(["disk"])
    assert caught.value is error


def test_subprocess_entry_points(tmp_path):
    path = tmp_path / "disk.qcow2"
    path.write_bytes(b"QFI\xfb" + struct.pack(">I", 3))
    executable = Path(sys.executable).parent / ("vdiskprobe.exe" if os.name == "nt" else "vdiskprobe")
    for command in ([str(executable)], [sys.executable, "-m", "vdiskprobe"]):
        result = subprocess.run(command + ["--version"], capture_output=True, text=True, check=True)
        assert result.stdout.strip() == f"vdiskprobe {__version__}"
        result = subprocess.run(command + [str(path), "--json"], capture_output=True, text=True, check=True)
        assert json.loads(result.stdout)["format"] == "qcow2"
        result = subprocess.run(command + ["--help"], capture_output=True, text=True, check=True)
        assert "--list-formats" in result.stdout


def test_large_descriptor_size_does_not_overflow_human_output(tmp_path, capsys: pytest.CaptureFixture[str]):
    path = tmp_path / "huge.vmdk"
    path.write_bytes(b"# Disk DescriptorFile\nRW " + b"9" * 400 + b" FLAT huge\n")
    assert cli.main([str(path)]) == 0
    out: str
    err: str
    out, err = capsys.readouterr()
    assert "format: vmdk" in out
    assert str(int("9" * 400) * 512) + " bytes)" in out
    assert not err


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_malformed_url_is_a_source_error(scheme, capsys: pytest.CaptureFixture[str]):
    assert cli.main([f"{scheme}://[bad"]) == 1
    out: str
    err: str
    out, err = capsys.readouterr()
    assert not out
    assert "URL" in err


def test_unescaped_unicode_url_is_a_source_error(monkeypatch, capsys: pytest.CaptureFixture[str]):
    from urllib.request import ProxyHandler, build_opener
    from vdiskprobe import api
    from vdiskprobe.http_source import HttpRangeReader

    monkeypatch.setattr(
        api, "_HTTP_READER_CLASS", lambda url: HttpRangeReader(url, opener=build_opener(ProxyHandler({})))
    )
    # Encoding fails before connecting; port 1 is never contacted.
    assert cli.main(["http://127.0.0.1:1/磁盘.qcow2"]) == 1
    out: str
    err: str
    out, err = capsys.readouterr()
    assert not out
    assert "vdiskprobe:" in err
    assert "ascii" in err
