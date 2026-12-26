# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Interrupted or inconsistent HTTP responses."""

import io
from email.message import Message
from http.client import IncompleteRead
from urllib.error import HTTPError

import pytest

from tests.test_http_source import Opener, Response, URL
from vdiskprobe import ByteSource, detect
from vdiskprobe.errors import RemoteSourceError
from vdiskprobe.http_source import HttpRangeReader


def empty_range_error(body: io.BytesIO) -> HTTPError:
    """Return a real HTTP error carrying an unsatisfied range response."""
    headers = Message()
    headers["Content-Range"] = "bytes */0"
    return HTTPError(URL, 416, "range", headers, body)


class FailingBody(io.BytesIO):
    """Fail during body consumption, after the HTTP status is available."""

    def __init__(self, error):
        super().__init__()
        self.error = error

    def read(self, size=-1):
        raise self.error


@pytest.mark.parametrize("operation", ["read", "size"])
@pytest.mark.parametrize("error_type", [TimeoutError, OSError, IncompleteRead])
@pytest.mark.parametrize("recover", [False, True])
def test_allowed_error_body_uses_transport_retry_policy(operation, error_type, recover):
    bodies = [
        FailingBody(error_type(b"body failed")),
        io.BytesIO() if recover else FailingBody(error_type(b"body failed")),
    ]
    errors = [empty_range_error(body) for body in bodies]
    # A later call after exhaustion must discover size afresh, not reuse false EOF.
    later = None if recover else io.BytesIO()
    if later is not None:
        errors.append(empty_range_error(later))
    opener = Opener(*errors)
    pauses = []

    def sleep(delay):
        assert bodies[0].closed
        pauses.append(delay)

    reader = HttpRangeReader(URL, opener=opener, max_retries=1, sleep_func=sleep)

    def inspect():
        return reader.read(0, 8) if operation == "read" else reader.size()

    if recover:
        assert inspect() == (b"" if operation == "read" else 0)
    else:
        with pytest.raises(RemoteSourceError) as caught:
            inspect()
        assert caught.value.__context__ is bodies[-1].error
        assert str(bodies[-1].error) in str(caught.value)
    assert len(opener.requests) == 2
    assert pauses == [0.25]
    assert all(body.closed for body in bodies)
    assert reader.size() == 0
    assert len(opener.requests) == (2 if recover else 3)
    if later is not None:
        assert later.closed


@pytest.mark.parametrize("operation", ["read", "size"])
def test_allowed_error_body_without_retries_maps_transport_error(operation):
    body = FailingBody(TimeoutError("body timed out"))
    opener = Opener(empty_range_error(body))
    pauses = []
    reader = HttpRangeReader(URL, opener=opener, max_retries=0, sleep_func=pauses.append)
    with pytest.raises(RemoteSourceError, match="body timed out"):
        reader.read(0, 8) if operation == "read" else reader.size()
    assert body.closed
    assert len(opener.requests) == 1
    assert pauses == []


@pytest.mark.parametrize(
    "status,data,headers,expected",
    [
        (416, b"", {"Content-Range": "bytes */0"}, "raw"),
        (206, b"x", {"Content-Range": "bytes 0-0/1"}, "raw"),
        (200, b"QFI\xfb\0\0\0\3", {"Content-Length": "8"}, "qcow2"),
    ],
)
def test_complete_http_prefix_needs_one_request(status, data, headers, expected):
    opener = Opener(Response(status, data, headers))
    info = detect(HttpRangeReader(URL, opener=opener))
    assert (info.format, info.file_size) == (expected, len(data))
    assert len(opener.requests) == 1


def test_length_learned_through_shared_http_reader():
    opener = Opener(
        Response(206, b"a", {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(206, b"b", {"Content-Range": "bytes 1-1/2"}),
    )
    reader = HttpRangeReader(URL, opener=opener)
    source = ByteSource(reader)
    assert reader.known_size is None
    assert not opener.requests
    assert source.get_size() is None
    assert reader.read(1, 1) == b"b"
    assert source.get_size() == 2
    assert len(opener.requests) == 3


@pytest.mark.parametrize("status", [200, 206])
def test_truncated_response_retries(status):
    first = Response(status, b"QFI", {"Content-Length": "8"})
    second = Response(206, b"QFI\xfb", {"Content-Length": "4", "Content-Range": "bytes 0-3/100"})
    pauses = []
    reader = HttpRangeReader(URL, opener=Opener(first, second), sleep_func=pauses.append)
    assert reader.read(0, 8) == b"QFI\xfb"
    assert pauses == [0.25]
    assert first.closed and second.closed
    assert reader.size() == 100


def test_interrupted_image_is_not_raw():
    first = Response(206, b"Q", {"Content-Length": "33", "Content-Range": "bytes 0-32/100"})
    with pytest.raises(RemoteSourceError, match="incomplete HTTP response"):
        detect(HttpRangeReader(URL, opener=Opener(first), max_retries=0))
    assert first.closed


@pytest.mark.parametrize(
    "status,headers", [(206, {"Content-Range": "bytes 0-3/200"}), (200, {"Content-Length": "200"}), (416, {})]
)
def test_inconsistent_length(status, headers):
    first = Response(206, b"a", {"Content-Range": "bytes 0-0/100"})
    second = Response(status, b"abcd", headers)
    reader = HttpRangeReader(URL, opener=Opener(first, second))
    assert reader.size() == 100
    with pytest.raises(RemoteSourceError):
        reader.read(0, 4)
    assert reader.size() == 100
    assert second.closed


@pytest.mark.parametrize("headers", [{"Content-Range": "bytes 3-3/4"}, {"Content-Range": "bytes 3-4/*"}, {}])
def test_partial_body_respects_range_and_known_size(headers):
    first = Response(206, b"a", {"Content-Range": "bytes 0-0/4"})
    second = Response(206, b"de", headers)
    reader = HttpRangeReader(URL, opener=Opener(first, second))
    assert reader.size() == 4
    with pytest.raises(RemoteSourceError):
        reader.read(3, 2)
    assert second.closed
    assert reader.size() == 4


def test_partial_body_longer_than_interval():
    """Do not let extra bytes supply an image signature."""
    response = Response(206, b"KDMV", {"Content-Range": "bytes 0-1/100"})
    with pytest.raises(RemoteSourceError):
        HttpRangeReader(URL, opener=Opener(response)).read(0, 4)
    assert response.closed


def test_retry_closes_http_error_before_backoff():
    body = io.BytesIO()
    error = HTTPError(URL, 503, "retry", Message(), body)

    def sleep(delay):
        assert body.closed
        assert delay == 0.25

    reader = HttpRangeReader(URL, opener=Opener(error, Response()), sleep_func=sleep)
    assert reader.read(0, 1) == b"a"


def test_method_only_response():
    """An injected opener may expose only the original response methods."""

    class MethodResponse(io.BytesIO):
        @staticmethod
        def getcode():
            return 206

        @staticmethod
        def info():
            return {"Content-Range": "bytes 0-1/8"}

    response = MethodResponse(b"ab")
    reader = HttpRangeReader(URL, opener=Opener(response))
    assert reader.read(0, 2) == b"ab"
    assert reader.size() == 8
    assert response.closed


def test_image_length_change_during_range_refusal():
    """A changed image cannot be accepted through a later header match."""
    header = b"LUKS\xba\xbe" + b"\0" * 1024
    opener = Opener(
        Response(206, header, {"Content-Range": "bytes 0-32/100000"}),
        Response(206, header, {"Content-Range": "bytes 0-1023/100000"}),
        Response(200, header, {"Content-Length": "100001"}),
    )
    with pytest.raises(RemoteSourceError, match="length changed"):
        detect(HttpRangeReader(URL, opener=opener))


@pytest.mark.parametrize("operation", ["read", "size"])
def test_unsatisfied_interval_on_partial_response(operation):
    response = Response(206, b"x", {"Content-Range": "bytes */8"})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.read(0, 1) if operation == "read" else reader.size()


def test_oversized_partial_response_cannot_supply_a_footer():
    """A server returning the entire image for a tail read could repeat the prefix."""
    prefix = b"koly".ljust(1024, b"\0")
    oversized = Response(206, prefix.ljust(65537, b"\0"), {"Content-Length": "65537"})
    opener = Opener(
        Response(206, prefix, {"Content-Range": "bytes 0-32/65537"}),
        Response(206, prefix, {"Content-Range": "bytes 0-1023/65537"}),
        oversized,
        Response(206, bytes(512), {"Content-Range": "bytes 65025-65536/65537"}),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    with pytest.raises(RemoteSourceError):
        detect(source)
    assert oversized.closed
    assert source.read(65025, 512) == bytes(512)
    assert source.get_size() == 65537


def test_late_length_enables_footer_detection():
    """A later range can reveal the end after GET and HEAD were inconclusive."""
    prefix = bytes(1024)
    footer = (b"conectix" + bytes(8) + b"\xff" * 8).ljust(512, b"\0")
    opener = Opener(
        Response(206, prefix, {"Content-Range": "bytes 0-32/*"}),
        Response(206, prefix, {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(206, prefix, {"Content-Range": "bytes 0-1023/4096"}),
        Response(206, footer, {"Content-Range": "bytes 3584-4095/4096"}),
    )
    info = detect(HttpRangeReader(URL, opener=opener))
    assert (info.format, info.file_size) == ("vpc", 4096)
    assert len(opener.requests) == 5


@pytest.mark.parametrize("operation", ["read", "size"])
def test_rejected_headers_leave_size_discoverable(operation):
    conflict = Response(200, b"a", {"Content-Range": "bytes 0-0/22", "Content-Length": "101"})
    good = Response(206, b"a", {"Content-Range": "bytes 0-0/101"})
    reader = HttpRangeReader(URL, opener=Opener(conflict, good))
    with pytest.raises(RemoteSourceError):
        reader.read(0, 1) if operation == "read" else reader.size()
    assert reader.size() == 101
    assert conflict.closed and good.closed


@pytest.mark.parametrize("body, interval", [(b"ab", "0-0"), (b"a", "0-1")])
def test_partial_length_disagreement_is_not_cached(body, interval):
    headers = {"Content-Range": f"bytes {interval}/42", "Content-Length": str(len(body))}
    conflict = Response(206, body, headers)
    good = Response(206, b"a", {"Content-Range": "bytes 0-0/101"})
    reader = HttpRangeReader(URL, opener=Opener(conflict, good))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.read(0, 2) if len(body) == 1 else reader.size()
    assert reader.size() == 101
    assert conflict.closed and good.closed


def test_full_response_exceeds_known_length():
    probe = Response(206, b"a", {"Content-Range": "bytes 0-0/2"})
    reader = HttpRangeReader(URL, opener=Opener(probe, Response(200, b"KDMV")))
    assert reader.size() == 2
    with pytest.raises(RemoteSourceError):
        reader.read(0, 4)
    assert reader.size() == 2


def test_unsatisfied_range_before_header():
    """An initial 416 must not let the qcow v1 detector miss a valid header silently."""
    header = b"QFI\xfb\0\0\0\1".ljust(33, b"\0")
    opener = Opener(
        Response(416, b""),
        Response(206, header, {"Content-Range": "bytes 0-31/33"}),
        Response(206, header, {"Content-Range": "bytes 0-32/33"}),
    )
    with pytest.raises(RemoteSourceError):
        detect(HttpRangeReader(URL, opener=opener))
    assert len(opener.requests) == 2


@pytest.mark.parametrize("body, headers", [(b"abcd", {}), (b"a", {"Content-Range": "bytes 0-0/4"})])
def test_unsatisfied_range_limits_later_reads(body, headers):
    """Keep the tightest bound without treating it as the exact size."""
    conflict = Response(206, body, headers)
    good = Response(206, b"abc", {"Content-Range": "bytes 0-2/3"})
    responses = [Response(416, b""), Response(416, b""), Response(416, b""), conflict, good]
    reader = HttpRangeReader(URL, opener=Opener(*responses))
    for offset in (5, 3, 4):
        assert reader.read(offset, 1) == b""
    with pytest.raises(RemoteSourceError):
        reader.read(0, 4)
    assert reader.known_size is None
    assert reader.read(0, 4) == b"abc"
    assert reader.size() == 3
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("operation", ["get", "head", "eof", "unknown-eof"])
def test_later_size_cannot_exclude_bytes_already_read(operation):
    sequence = [Response(206, b"abcdef", {"Content-Range": "bytes 0-5/*"})]
    if operation == "get":
        sequence.append(Response(206, b"a", {"Content-Range": "bytes 0-0/3"}))
    elif operation == "head":
        sequence.extend([Response(206, b"a"), Response(200, b"", {"Content-Length": "3"})])
    else:
        sequence.append(Response(416, b"", {"Content-Range": "bytes */3"} if operation == "eof" else {}))
    reader = HttpRangeReader(URL, opener=Opener(*sequence))
    assert reader.read(0, 6) == b"abcdef"
    with pytest.raises(RemoteSourceError):
        reader.read(3, 1) if operation.endswith("eof") else reader.size()
    assert all(response.closed for response in sequence)


def test_empty_opener_is_not_replaced():
    class RecordingOpener(Opener):
        def __len__(self):
            return len(self.requests)

    class RecordingSleep(list):
        def __call__(self, delay: float) -> None:
            self.append(delay)

    pauses = RecordingSleep()
    opener = RecordingOpener(Response(503), Response(206, b"a"))
    reader = HttpRangeReader(URL, opener=opener, sleep_func=pauses)
    # Check identity before any request to avoid a real connection on failure.
    assert getattr(reader, "_opener") is opener
    assert reader.read(0, 1) == b"a"
    assert len(opener) == 2
    assert pauses == [0.25]
