# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Public API dispatch, exports and ownership."""

import io
from importlib.metadata import version
import json
import os
import struct
from typing import Any

import pytest

import vdiskprobe
from vdiskprobe import api
from vdiskprobe.errors import InvalidSourceError
from vdiskprobe.detectors.base import DetectorRegistry, FormatDetector
from vdiskprobe.source import ByteSource
from tests._helpers import CountingReader


class CustomDetector(FormatDetector):
    format_name = "custom"
    priority = 1

    def detect(self, source):
        return self.build_info(source)


def test_unicode_path_and_caller_owned_stream(tmp_path):
    path = tmp_path / "磁盘.qcow2"
    path.write_bytes(b"QFI\xfb" + struct.pack(">I", 3))
    info = api.detect_path(path)
    assert info.format == "qcow2"
    assert info.source_name == str(path)
    with path.open("rb") as handle:
        handle.seek(2)
        assert api.detect(handle).format == "qcow2"
        assert handle.tell() == 2
        assert not handle.closed
    with pytest.raises(OSError):
        api.detect_path(tmp_path / "missing")


@pytest.mark.parametrize("as_bytes", [False, True])
def test_detect_path_does_not_open_a_descriptor(tmp_path, as_bytes):
    """Opening an indexed filename must leave the unrelated file descriptor alone."""
    path = tmp_path / "disk.qed"
    path.write_bytes(b"QED\0")

    class IndexedPath(str):
        def __index__(self):
            return owner.fileno()

    class IndexedBytes(bytes):
        def __index__(self):
            return owner.fileno()

    with (tmp_path / "other.raw").open("w+b") as owner:
        name: Any = IndexedBytes(os.fsencode(path)) if as_bytes else IndexedPath(str(path))
        info = api.detect_path(name)
        assert os.fstat(owner.fileno()).st_size == 0
        assert info.format == "qed"
        assert info.to_dict()["source_name"] == str(path)


def test_byte_path_on_caller_owned_stream(tmp_path):
    """A binary stream can have a byte filename even when the path contains only ASCII."""
    path = tmp_path / "disk.qcow2"
    path.write_bytes(b"QFI\xfb" + struct.pack(">I", 3))
    name = os.fsencode(path)
    with open(name, "rb") as stream:
        info = api.detect(stream)
        assert info.format == "qcow2"
        assert json.loads(json.dumps(info.to_dict()))["source_name"] == str(path)
        assert info.source_name == name
        assert stream.tell() == 0


@pytest.mark.parametrize("as_bytes", [False, True])
def test_path_like_names_on_raw_and_buffered_files(tmp_path, as_bytes):
    """Serialise the filesystem name without replacing the reader's original path object."""
    path = tmp_path / "disk.qcow2"
    path.write_bytes(b"QFI\xfb" + struct.pack(">I", 3))

    # FileIO accepts path objects even when their class cannot be hashed.
    class UnhashableType(type):
        __hash__ = None

    class BytePath(metaclass=UnhashableType):
        def __index__(self):
            raise ValueError("Use the path instead")

        def __fspath__(self):
            return os.fsencode(path)

    name = BytePath() if as_bytes else path

    def check(stream):
        stream.seek(2)
        info = api.detect(stream)
        assert info.format == "qcow2"
        assert json.loads(json.dumps(info.to_dict()))["source_name"] == str(path)
        assert info.source_name is stream.name
        assert stream.tell() == 2
        assert not stream.closed

    with io.FileIO(name, "r") as raw:
        check(raw)
        with io.BufferedReader(raw) as buffered:
            check(buffered)


def test_fileio_uses_path_when_descriptor_overflows(tmp_path):
    """An index outside the C int range leaves the filename as the source."""
    path = tmp_path / "disk.raw"
    path.write_bytes(b"raw")

    class IndexedPath:
        def __index__(self):
            return 1 << 100

        def __fspath__(self):
            return str(path)

    with io.FileIO(IndexedPath(), "r") as stream:
        result = api.detect(stream)
        assert result.source_name is stream.name
        assert json.loads(json.dumps(result.to_dict()))["source_name"] == str(path)


def test_file_descriptor_name_stays_numeric(tmp_path):
    """FileIO accepts both integers and objects with an __index__ method."""

    class Descriptor:
        def __index__(self):
            return owner.fileno()

    class NamedDescriptor(int):
        def __fspath__(self):
            raise AssertionError("FileIO used the descriptor")

    with (tmp_path / "disk.raw").open("w+b") as owner:
        fd = owner.fileno()

        def check(name):
            with io.FileIO(name, closefd=False) as stream:
                result = api.detect(stream)
                assert result.source_name is stream.name
                assert json.loads(json.dumps(result.to_dict()))["source_name"] == fd
                return result

        check(fd)
        check(NamedDescriptor(fd))
        info = check(Descriptor())
        assert os.fstat(fd).st_size == 0

    # The descriptor no longer has a value, and there is no path to fall back to.
    with pytest.raises(ValueError):
        info.to_dict()


@pytest.mark.skipif(os.name != "posix", reason="POSIX paths may contain undecodable bytes")
def test_undecodable_stream_name():
    with io.BytesIO(b"QED\0") as stream:
        stream.name = b"disk-\xff.img"
        info = api.detect(stream)
        name = json.loads(json.dumps(info.to_dict()))["source_name"]
        assert os.fsencode(name) == stream.name == info.source_name


def test_path_proxy_uses_the_filesystem_name(tmp_path):
    """A proxy can pass isinstance checks without being a string itself."""
    path = tmp_path / "disk.img"
    path.write_bytes(b"KDMV")
    name = str(path)

    class PathProxy(os.PathLike[str]):
        @property
        def __class__(self):
            return str

        def __getattr__(self, key):
            return getattr(name, key)

        def __fspath__(self):
            return name

    proxy = PathProxy()
    assert isinstance(proxy, str)
    info = api.detect_path(proxy)
    assert info.format == "vmdk"
    assert json.loads(json.dumps(info.to_dict()))["source_name"] == name


def test_public_api_exports():
    expected = {
        "ByteSource",
        "DetectorRegistry",
        "FormatDetector",
        "ImageInfo",
        "VDiskProbeError",
        "InvalidSourceError",
        "RemoteSourceError",
        "build_default_registry",
        "configure_logging",
        "detect",
        "detect_path",
        "detect_url",
        "get_logger",
        "inspect_source",
    }
    assert set(vdiskprobe.__all__) == expected
    assert all(hasattr(vdiskprobe, name) for name in expected)
    assert vdiskprobe.__version__ == version("vdiskprobe")
    assert not hasattr(vdiskprobe, "get_default_registry")


def test_custom_registry_and_existing_source():
    source = ByteSource(io.BytesIO(b"x"), name="label")
    registry = DetectorRegistry([CustomDetector()])
    assert api.detect(source, registry, "ignored").source_name == "label"
    assert api.inspect_source(source, registry).format == "custom"


def test_default_registry_cached_and_fresh_registry_independent():
    assert api.get_default_registry() is api.get_default_registry()
    first, second = api.build_default_registry(), api.build_default_registry()
    first.register(CustomDetector())
    assert api.detect(io.BytesIO(b"x"), first).format == "custom"
    assert api.detect(io.BytesIO(b"x"), second).format == "raw"


def test_http_routing_and_names(monkeypatch):
    urls = []

    def factory(url):
        urls.append(url)
        return CountingReader(b"QFI\xfb" + struct.pack(">I", 3))

    monkeypatch.setattr(api, "_HTTP_READER_CLASS", factory)
    for detect in (api.detect_url, api.detect_path):
        info = detect("https://example.com/disk")
        assert info.format == "qcow2"
        assert info.source_name == "https://example.com/disk"
        assert detect("https://example.com/disk", DetectorRegistry([CustomDetector()])).format == "custom"
    assert len(urls) == 4


@pytest.mark.parametrize("value", [b"https://example.com/disk", "ftp://example.com/disk", "local.img", "https:///disk"])
def test_invalid_url_rejected(value: Any):
    with pytest.raises(InvalidSourceError, match="HTTP or HTTPS.*host"):
        api.detect_url(value)


@pytest.mark.parametrize("failing", [False, True])
def test_library_opened_file_is_closed(monkeypatch, failing):
    handle = io.BytesIO(b"abc")
    monkeypatch.setitem(vars(api), "open", lambda *a, **kw: handle)
    if failing:

        class Broken(FormatDetector):
            def detect(self, source):
                raise OSError("failed")

        with pytest.raises(OSError):
            api.detect_path("disk", DetectorRegistry([Broken()]))
    else:
        assert api.detect_path("disk").format == "raw"
    assert handle.closed


def test_empty_custom_registry_does_not_enable_builtin_detection():
    class SizedRegistry(DetectorRegistry):
        def __len__(self):
            return len(self.describe_formats())

    registry = SizedRegistry()
    with pytest.raises(RuntimeError):
        api.detect(io.BytesIO(b"data"), registry)
    registry.register(CustomDetector())
    assert api.detect(io.BytesIO(b"data"), registry).format == "custom"
