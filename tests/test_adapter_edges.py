# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Failure and fallback contracts for adapters."""

import io
import logging
import os
from types import SimpleNamespace
from urllib.error import URLError

import pytest

from tests.test_detection import LateHeaderReader, ShortReadReader
from tests.test_http_source import Opener, Response, URL
from vdiskprobe import configure_logging, detect
from vdiskprobe.errors import InvalidSourceError, RangeNotSupportedError, RemoteSourceError
from vdiskprobe.http_source import HttpRangeReader
from vdiskprobe.source import ByteSource


class Chunk(bytes):
    """A byte string whose truth value is independent of its length."""

    def __bool__(self):
        return False


def test_refused_descriptor_probe():
    """The first read supplied the entire descriptor before the larger request failed."""
    reader = LateHeaderReader(b"# Disk DescriptorFile\nRW 8 ZERO\n", None)
    width = 64 * 1024
    reader.refused = width
    source = ByteSource(reader)
    info = detect(source)
    assert (info.format, info.virtual_size) == ("vmdk", 4096)
    assert reader.requests.count((0, width)) <= 1
    requests = list(reader.requests)
    assert detect(source).to_dict() == info.to_dict()
    assert reader.requests == requests


def test_refused_descriptor_precedes_vhd_footer():
    """A lower-priority footer must not win while the cached descriptor is usable."""
    header = b"# Disk DescriptorFile\nRW 8 ZERO\n".ljust(88, b"\0")
    reader = LateHeaderReader(header + b"conectix".ljust(512, b"\0"), None)
    reader.refused = 64 * 1024
    source = ByteSource(reader)
    source.read(0, 1024)
    assert detect(source).format == "vmdk"


def test_refused_first_probe_before_short_read():
    """A shorter read can supply the whole image after the first request fails."""
    reader = LateHeaderReader(b"QFI\xfb\0\0\0\1", None)
    reader.refused = 33
    assert detect(reader).format == "qcow"
    assert reader.requests.count((0, 33)) == 1


def test_unmatched_prefix_preserves_range_error():
    """Confirming the length cannot turn an earlier refusal into a raw result."""
    reader = LateHeaderReader(b"unknown", None)
    reader.refused = 33
    with pytest.raises(RangeNotSupportedError):
        detect(reader)


def test_cached_dmg_trailer():
    """Use the cached penultimate sector when the final sector is unavailable."""

    class Reader:
        size = 128 * 1024

        def read_at(self, offset, size):
            if offset == self.size - 512:
                raise RangeNotSupportedError("final sector unavailable")
            if offset == self.size - 1024:
                return Chunk(b"koly".ljust(size, b"\0"))
            return b"\0" * size

    source = ByteSource(Reader())
    trailer_offset = Reader.size - 1024
    trailer = source.read(trailer_offset, 512)
    assert source.read_probe(trailer_offset, 512, cached_only=True) == trailer
    assert detect(source).format == "dmg"


def test_transformed_partial_probe():
    """Apply the adapter's transformation to the available part of a short probe."""

    class UpperCaseSource(ByteSource):
        def read(self, offset, size):
            return super().read(offset, size).upper()

        def read_cached(self, offset, size):
            data = super().read_cached(offset, size)
            return None if data is None else Chunk(data.upper())

    source = UpperCaseSource(ShortReadReader(b"abcdefgh", 6))
    assert source.read(0, 6) == b"ABCDEF"
    assert source.read_probe(1, 8, cached_only=True) == b"BCDEF"
    assert source.read_cached(1, 8) is None
    assert source.read_probe(1, 8) == b"BCDEF"
    assert source.read_probe(1, 8, cached_only=True) == b"BCDEF"


def test_partial_descriptor_with_another_byte():
    """The next byte rules out a complete VMDK descriptor."""
    first = b"# Disk DescriptorFile\nRW 4 ZERO\n"
    payload = first + b"RW 8 ZERO\n"

    def read_at(offset, size):
        return Chunk(payload[offset : offset + min(size, len(first))])

    info = detect(SimpleNamespace(read_at=read_at))
    assert info.format == "vmdk"
    assert info.virtual_size is None


def test_http_preserves_the_last_chunk():
    """An HTTP response can supply a non-empty final chunk."""

    class FinalResponse(Response):
        def read(self, size=-1):
            return Chunk(super().read(size))

    header = b"QFI\xfb\0\0\0\3"
    reader = HttpRangeReader(URL, opener=Opener(FinalResponse(200, header)))
    assert reader.read(0, 33) == header
    assert reader.known_size == len(header)


def test_logging_default_level_preserves_existing_handler(package_logger):
    output = io.StringIO()
    package_logger.addHandler(logging.StreamHandler(output))
    configure_logging(level=None, propagate=True)
    package_logger.info("existing handler still works")
    assert output.getvalue() == "existing handler still works\n"
    assert package_logger.level == logging.INFO


def test_unusable_random_access_method_rejected():
    with pytest.raises(InvalidSourceError):
        ByteSource(SimpleNamespace(read_at=None)).read(0, 1)


def test_size_method_with_required_argument_falls_back_to_length():
    source = ByteSource(SimpleNamespace(read=lambda o, s: b"", size=lambda required: 8, length=12))
    assert source.get_size() == 12


@pytest.mark.parametrize("failure", ["tell", "seek_end", "restore"])
def test_size_discovery_handles_seek_failures(failure):
    class Reader:
        position = 3

        @staticmethod
        def read(_size):
            return b""

        def tell(self):
            if failure == "tell":
                raise OSError("position unavailable")
            return self.position

        def seek(self, offset, whence):
            if whence == os.SEEK_END:
                if failure == "seek_end":
                    raise OSError("size unavailable")
                self.position = 20
            else:
                if failure == "restore":
                    raise OSError("restore unavailable")
                self.position = offset

    reader = Reader()
    source = ByteSource(reader)
    assert source.get_size() == (20 if failure == "restore" else None)
    if failure == "seek_end":
        assert reader.position == 3


def test_http_full_response_length_is_cached():
    response = Response(200, b"abcd", {"Content-Length": "40"})
    opener = Opener(response)
    reader = HttpRangeReader(URL, opener=opener)
    assert reader.read(0, 2) == b"ab"
    assert reader.size() == 40
    assert len(opener.requests) == 1


@pytest.mark.parametrize("status", [201, 503])
def test_http_unexpected_final_status_closes_response(status):
    response = Response(status)
    with pytest.raises(RemoteSourceError, match=f"status {status}"):
        HttpRangeReader(URL, max_retries=0, opener=Opener(response)).read(0, 1)
    assert response.closed


def test_unsatisfied_range_without_total_remains_unknown():
    response = Response(416, b"")
    assert HttpRangeReader(URL, opener=Opener(response)).size() is None
    assert response.closed


def test_transport_exhaustion_and_zero_backoff():
    opener = Opener(URLError("offline"), URLError("offline"))
    sleeps = []
    with pytest.raises(RemoteSourceError, match="offline"):
        HttpRangeReader(URL, max_retries=1, retry_backoff=0, opener=opener, sleep_func=sleeps.append).read(0, 1)
    assert len(opener.requests) == 2
    assert sleeps == []


def test_reader_with_no_remaining_attempts_fails_without_network():
    opener = Opener()
    reader = HttpRangeReader(URL, opener=opener)
    reader.max_retries = -1
    with pytest.raises(RemoteSourceError, match="no request attempts"):
        reader.read(0, 1)
    assert opener.requests == []


@pytest.mark.parametrize("headers", [None, object(), {"content-range": "invalid", "content-length": "-1"}])
def test_unusable_headers_do_not_invent_size(headers):
    response = Response(206, b"x")
    response.headers = headers
    head = Response(200, b"")
    assert HttpRangeReader(URL, opener=Opener(response, head)).size() is None
    assert response.closed and head.closed
