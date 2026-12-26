# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Regression coverage for short reads, range refusal and logging transitions."""

import gc
import io
import logging
import struct
from types import SimpleNamespace
from weakref import ref

import pytest

from tests.test_http_failure_sequences import empty_range_error
from tests.test_http_source import Opener, Response, URL
from vdiskprobe import ByteSource, DetectorRegistry, FormatDetector, configure_logging, detect
from vdiskprobe.errors import RangeNotSupportedError, RemoteSourceError
from vdiskprobe.http_source import HttpRangeReader


def test_detector_debug_logging(caplog):
    with caplog.at_level(logging.DEBUG, logger="vdiskprobe.detectors"):
        detect(io.BytesIO(b"KDMV"), name="sample")
    assert "trying detector=QcowV1Detector source=sample" in caplog.messages
    assert "detector=VmdkDetector matched format=vmdk source=sample" in caplog.messages


def test_short_prefix_preserves_later_bytes_and_exact_cache():
    payload = b"a" * 512 + b"later"
    requests: list[tuple[int, int]] = []

    def read(offset, size):
        requests.append((offset, size))
        return payload[offset : offset + min(size, 512)]

    source = ByteSource(SimpleNamespace(read=read))
    assert source.read(0, 65536) == payload[:512]
    assert source.read(512, 5) == b"later"
    assert source.read(0, 65536) == payload[:512]
    assert requests == [(0, 65536), (512, 5)]


def test_unknown_short_descriptor_capacity_is_not_partial():
    payload = b"# Disk DescriptorFile\nRW 2 FLAT first\n" + b"#padding\n" * 100 + b"RW 3 FLAT last\n"
    reader = SimpleNamespace(read=lambda offset, size: payload[offset : offset + min(size, 512)])
    info = detect(reader)
    assert info.format == "vmdk"
    assert info.virtual_size is None


@pytest.mark.parametrize(
    "prefix, expected",
    [
        (b"LUKS\xba\xbe", "luks"),
        (b"Bochs Virtual HD Image", "bochs"),
        (b"WithoutFreeSpace", "parallels"),
        (b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop ", "cloop"),
        (b"vhdxfile", "vhdx"),
    ],
)
def test_header_match_survives_range_refusal(prefix, expected):
    payload = prefix.ljust(300000, b"\0")
    responses = [Response(200, payload, {"Content-Length": str(len(payload))}) for _ in range(12)]
    assert detect(HttpRangeReader(URL, opener=Opener(*responses))).format == expected


@pytest.mark.parametrize("outcome", ["header", "refused", "empty"])
def test_handled_range_errors_release_reader(outcome):
    """An exception traceback must not retain the reader until cyclic collection."""

    if outcome == "empty":
        opener = Opener(empty_range_error(io.BytesIO()))
    else:
        prefix = b"LUKS\xba\xbe" if outcome == "header" else b"raw"
        opener = Opener(*(Response(200, prefix.ljust(1024, b"\0"), {"Content-Length": "100000"}) for _ in range(6)))
    reader = HttpRangeReader(URL, opener=opener)
    reference = ref(reader)
    enabled = gc.isenabled()
    gc.disable()
    try:
        if outcome == "refused":
            with pytest.raises(RangeNotSupportedError):
                detect(reader)
        else:
            assert detect(reader).format == ("luks" if outcome == "header" else "raw")
        del reader
        assert reference() is None
    finally:
        if enabled:
            gc.enable()


def test_range_refusal_does_not_become_raw():
    responses = [Response(200, b"x" * 100000, {"Content-Length": "100000"}) for _ in range(12)]
    with pytest.raises(RemoteSourceError):
        detect(HttpRangeReader(URL, opener=Opener(*responses)))


def test_range_refusal_without_fallback_preserves_error():
    class NeedsRange(FormatDetector):
        def detect(self, source):
            source.read(100, 1)

    reader = HttpRangeReader(URL, opener=Opener(Response(200, b"x" * 200, {"Content-Length": "200"})))
    with pytest.raises(RemoteSourceError):
        detect(reader, registry=DetectorRegistry([NeedsRange()]))


def test_outer_vhd_precedes_guest_signature():
    payload = bytearray(100000)
    payload[:6] = b"LUKS\xba\xbe"
    payload[-512:-504] = b"conectix"
    struct.pack_into(">Q", payload, len(payload) - 496, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into(">I", payload, len(payload) - 452, 2)
    assert detect(io.BytesIO(payload)).format == "vpc"


def test_propagation_removes_only_package_handler(monkeypatch):
    logger = logging.getLogger("vdiskprobe")
    root = logging.getLogger()
    dedicated, inherited, application = io.StringIO(), io.StringIO(), io.StringIO()
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logger, "level", logger.level)
    monkeypatch.setattr(logger, "propagate", logger.propagate)
    monkeypatch.setattr(root, "handlers", [logging.StreamHandler(inherited)])
    configure_logging(logging.DEBUG, stream=dedicated)
    logger.addHandler(logging.StreamHandler(application))
    configure_logging(logging.DEBUG, propagate=True)
    logger.warning("one message")
    assert dedicated.getvalue() == ""
    assert inherited.getvalue() == application.getvalue() == "one message\n"


@pytest.mark.parametrize("close_previous", [False, True])
def test_logging_reconfiguration_replaces_explicit_stream(monkeypatch, close_previous):
    logger = logging.getLogger("vdiskprobe")
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logger, "level", logger.level)
    monkeypatch.setattr(logger, "propagate", logger.propagate)
    first, second, application = io.StringIO(), io.StringIO(), io.StringIO()
    configure_logging(logging.INFO, stream=first)
    owned = next(h for h in logger.handlers if getattr(h, "_vdiskprobe_handler", False))
    assert isinstance(owned, logging.StreamHandler)
    custom = logging.StreamHandler(application)
    logger.addHandler(custom)
    logger.info("before switch")
    assert first.getvalue().count("before switch") == 1
    if close_previous:
        first.close()

    configure_logging(logging.DEBUG, stream=second)
    assert owned.stream is second
    assert custom in logger.handlers
    assert [h for h in logger.handlers if getattr(h, "_vdiskprobe_handler", False)] == [owned]
    logger.debug("after switch")
    assert second.getvalue().count("after switch") == 1
    assert application.getvalue().count("after switch") == 1
    if not close_previous:
        assert not first.closed
        assert "after switch" not in first.getvalue()

    configure_logging(logging.ERROR)
    assert owned.stream is second
    logger.warning("filtered message")
    assert "filtered message" not in second.getvalue()
    configure_logging(logging.INFO, stream=second)
    logger.info("same stream")
    assert second.getvalue().count("same stream") == 1
    configure_logging(stream=first, propagate=True)
    assert owned not in logger.handlers
    assert custom in logger.handlers


@pytest.mark.parametrize("signature,expected", [(b"conectix", "vpc"), (b"koly", "dmg"), (b"", "raw")])
def test_small_footer_probes_without_ranges(signature, expected):
    payload = b"\0" * 3584 + signature.ljust(512, b"\0")
    responses = [Response(200, payload, {"Content-Length": "4096"}) for _ in range(8)]
    assert detect(HttpRangeReader(URL, opener=Opener(*responses))).format == expected


def test_sparse_vmdk_after_short_first_read():
    payload = b"KDMV" + struct.pack("<8xQQ", 4096, 128)
    reader = SimpleNamespace(read=lambda offset, size: payload[offset : offset + (6 if size == 33 else size)])
    info = detect(reader)
    assert (info.format, info.virtual_size, info.cluster_size) == ("vmdk", 2097152, 65536)


def test_transport_failure_is_not_deferred():
    payload = b"LUKS\xba\xbe" + b"\0" * 99994
    responses = [
        Response(206, payload, {"Content-Range": "bytes 0-32/100000"}),
        Response(206, payload, {"Content-Range": "bytes 0-1023/100000"}),
        OSError("backend failed"),
    ]
    with pytest.raises(RemoteSourceError, match="backend failed"):
        detect(HttpRangeReader(URL, opener=Opener(*responses), max_retries=0))


@pytest.mark.parametrize("known_length", [True, False])
def test_short_cloop_keeps_recognition_without_optional_ranges(known_length):
    payload = b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop "
    headers = {"Content-Length": str(len(payload))} if known_length else {}
    responses = [Response(200, payload, headers) for _ in range(20)]
    info = detect(HttpRangeReader(URL, opener=Opener(*responses)))
    assert info.format == "cloop"
    assert info.virtual_size is info.cluster_size is None


def test_short_descriptor_keeps_recognition_when_end_probe_is_refused():
    payload = b"# Disk DescriptorFile\nRW 2 FLAT disk\n"

    def read(offset, size):
        if offset:
            raise RangeNotSupportedError("range refused")
        return payload[:size]

    info = detect(SimpleNamespace(read=read))
    assert info.format == "vmdk"
    assert info.virtual_size is None


@pytest.mark.parametrize("operation", ["read", "size", "detect"])
def test_unsatisfied_range_cannot_contradict_source_length(operation):
    response = Response(416, b"", {"Content-Range": "bytes */100"})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="416"):
        if operation == "read":
            reader.read(0, 1)
        elif operation == "size":
            reader.size()
        else:
            detect(reader)
    assert response.closed


@pytest.mark.parametrize("extent", [b"RW\n2 FLAT disk", b"RW 2\nFLAT disk", b"RW 2\r\nFLAT disk"])
def test_vmdk_extent_fields_cannot_cross_lines(extent):
    info = detect(io.BytesIO(b"# Disk DescriptorFile\n" + extent + b"\n"))
    assert info.format == "vmdk"
    assert info.virtual_size is None


@pytest.mark.parametrize("broken", [b"RW\n4 FLAT b", b"RDONLY 4\r\nFLAT b", b"NOACCESS -1 ZERO", b"RW"])
def test_incomplete_vmdk_extent_prevents_partial_total(broken):
    """A complete extent must not hide a missing count or type on another line."""
    data = b"# Disk DescriptorFile\nRW 8 FLAT a\n" + broken
    assert detect(io.BytesIO(data)).virtual_size is None


def test_vmdk_positive_extent_sign():
    """Count both extents when one sector count has an explicit plus sign."""
    payload = b'# Disk DescriptorFile\nRW 16384 FLAT "a.vmdk" 0\nRW +16384 FLAT "b.vmdk" 0\n'
    assert detect(io.BytesIO(payload)).virtual_size == 16777216


@pytest.mark.parametrize("extent", [b'\vRW\f+4\rFLAT "b.vmdk" 0', b'RW 4FLAT "b.vmdk" 0', b'RW 4SPARSE "b.vmdk"'])
def test_vmdk_extent_separators(extent):
    """Include the second extent even when its fields use unusual separators."""
    prefix = b'# Disk DescriptorFile\nRW 8 FLAT "a.vmdk" 0\n'
    assert detect(io.BytesIO(prefix + extent + b"\r\n")).virtual_size == 6144


@pytest.mark.parametrize("count", [b"4.5", b"4x", b"4FLATTER", b"4"])
def test_vmdk_invalid_sector_suffix(count):
    """Do not treat a numeric prefix as a complete sector count."""
    assert detect(io.BytesIO(b"# Disk DescriptorFile\nRW " + count + b"\n")).virtual_size is None


def test_vmdk_horizontal_whitespace_and_crlf():
    payload = b"# Disk DescriptorFile\r\n\t RW\t2\tFLAT disk\r\n  rdonly 3 ZERO\r\n"
    assert detect(io.BytesIO(payload)).virtual_size == 2560


def test_vmdk_blank_lines_within_descriptor_window():
    payload = b"# Disk DescriptorFile\nRW 2 FLAT disk\n" + b"\n" * 65000 + b"# end\n"
    requests: list[tuple[int, int]] = []

    def read(offset, size):
        requests.append((offset, size))
        return payload[offset : offset + size]

    info = detect(SimpleNamespace(read=read, size=len(payload)))
    assert info.format == "vmdk"
    assert info.virtual_size == 1024
    assert max(size for _, size in requests) <= 65536
