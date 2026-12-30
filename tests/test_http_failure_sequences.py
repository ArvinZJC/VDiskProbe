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
from vdiskprobe.detectors.formats import DmgDetector, QcowV1Detector, QedDetector, VdiDetector, VhdxDetector
from vdiskprobe.errors import RangeNotSupportedError, RemoteSourceError
from vdiskprobe.http_source import HttpRangeReader


@pytest.mark.parametrize("detector", [QcowV1Detector(), QedDetector(), VdiDetector(), VhdxDetector()])
def test_skip_signature_that_cannot_fit_after_short_http_response(detector):
    """A short response can rule out the next request by supplying the image length."""
    responses = []
    if isinstance(detector, VdiDetector):
        responses.extend([Response(206, b"Q", {"Content-Range": "bytes 0-0/*"}), Response(405)])
    responses.append(Response(206, b"Q", {"Content-Range": "bytes 0-0/3"}))
    opener = Opener(*responses, Response(400))
    reader = HttpRangeReader(URL, opener=opener)
    source = ByteSource(reader)
    if isinstance(detector, QedDetector):
        source.read(0, 33)
    elif isinstance(detector, VhdxDetector):
        assert reader.size() == 3
    assert detector.detect(source) is None
    assert len(opener.requests) == len(responses)
    assert source.get_size() == 3
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("count", [1, 23, 31])
@pytest.mark.parametrize("length_from", ["range", "probe", "head"])
def test_short_response_confirms_a_complete_descriptor(count, length_from):
    """Keep the complete descriptor when the shorter reply or a separate probe reveals the length."""
    descriptor = b"# Disk DescriptorFile\nRW 2 ZERO\n"
    total = "32" if length_from == "range" else "*"
    responses = [
        Response(206, descriptor, {"Content-Range": "bytes 0-31/*"}),
        Response(206, descriptor[:count], {"Content-Range": f"bytes 0-{count - 1}/{total}"}),
    ]
    if length_from != "range":
        total = "32" if length_from == "probe" else "*"
        responses.append(Response(206, b"#", {"Content-Range": f"bytes 0-0/{total}"}))
    if length_from == "head":
        responses.append(Response(200, b"", {"Content-Length": "32"}))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    info = detect(source)
    assert (info.format, info.file_size, info.virtual_size) == ("vmdk", 32, 1024)
    assert detect(source).to_dict() == info.to_dict()
    assert len(opener.requests) == len(responses)
    assert all(response.closed for response in responses)


@pytest.mark.parametrize(
    "signature, distance, expected", [(b"conectix", 512, "vpc"), (b"koly", 512, "dmg"), (b"koly", 1024, "dmg")]
)
def test_cached_footer_signature_survives_range_refusal(signature, distance, expected):
    """A cached footer can identify an image without the whole sector."""
    prefix = bytes(1024) + signature
    size = 1024 + distance
    headers = {"Content-Range": f"bytes 0-{len(prefix) - 1}/{size}"}
    body = prefix.ljust(size, b"\0")
    responses = [Response(206, prefix, headers), Response(206, prefix, headers)]
    responses.extend(Response(200, body, {"Content-Length": str(size)}) for _ in range(1 if expected == "vpc" else 2))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    assert source.read(0, len(prefix)) == prefix
    info = detect(source)
    assert (info.format, info.virtual_size) == (expected, None)
    assert all(response.closed for response in responses)
    assert len(opener.requests) == len(responses)


@pytest.mark.parametrize("size, expected", [(65536, b"bcd"), (65537, b"b")])
def test_short_offset_read_confirms_a_complete_prefix(size, expected):
    """An oversized read can confirm the length but must still bypass the cache."""
    opener = Opener(
        Response(206, b"abcd", {"Content-Range": "bytes 0-3/*"}),
        Response(206, b"b", {"Content-Range": "bytes 1-1/4"}),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    assert source.read(0, 4) == b"abcd"
    assert source.read(1, size) == expected
    assert source.read_cached(1, 65536) == b"bcd"
    assert source.read(1, 65536) == b"bcd"
    assert len(opener.requests) == 2


def test_cache_only_reads_follow_the_shared_reader_without_making_requests():
    """Distinguish a miss from EOF and respect short reads until the length is known."""
    responses = [
        Response(206, b"b", {"Content-Range": "bytes 1-1/*"}),
        Response(206, b"abc", {"Content-Range": "bytes 0-2/*"}),
        Response(416, b"", {"Content-Range": "bytes */3"}),
    ]
    opener = Opener(*responses)
    reader = HttpRangeReader(URL, opener=opener)
    source = ByteSource(reader)
    for offset, size in ((-1, 0), (1, -1)):
        with pytest.raises(ValueError):
            source.read_cached(offset, size)
    assert source.read_cached(2, 0) == b""
    assert source.read_cached(0, 3) is None
    assert source.read(1, 4) == b"b"
    assert source.read(0, 4) == b"abc"
    assert source.read_cached(0, 4) == b"abc"
    assert source.read_cached(0, 5) is None
    assert source.read_cached(1, 4) == b"b"
    assert source.read_cached(1, 2) == b"bc"
    assert source.read_cached(3, 1) is None
    assert len(opener.requests) == 2
    assert reader.read(3, 1) == b""
    assert source.read_cached(1, 4) == b"bc"
    assert source.read_cached(3, 1) == b""
    assert source.read_cached(0, 65537) is None
    assert len(opener.requests) == 3


@pytest.mark.parametrize("size", [513, 1536])
def test_dmg_refusal_does_not_probe_outside_the_last_two_sectors(size):
    """A cached signature at the wrong offset cannot mask a refused range."""
    body = b"koly".ljust(size, b"\0")
    headers = {"Content-Length": str(size)}
    responses = [Response(200, body, headers)]
    if size == 1536:
        responses.append(Response(206, body[-512:], {"Content-Range": "bytes 1024-1535/1536"}))
    responses.append(Response(200, body, headers))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    source.read(0, 512)
    with pytest.raises(RangeNotSupportedError):
        DmgDetector().detect(source)
    assert all(response.closed for response in responses)
    assert len(opener.requests) == len(responses)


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


@pytest.mark.parametrize("length", [1, 65537])
def test_late_eof_completes_a_cached_prefix(length):
    """A later unsatisfied range can establish the exact end of the cached bytes."""
    opener = Opener(
        Response(206, b"b", {"Content-Range": "bytes 1-1/*"}),
        Response(206, b"abc", {"Content-Range": "bytes 0-2/*"}),
        Response(416, b"", {"Content-Range": "bytes */3"}),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    assert source.read(1, 512) == b"b"
    assert source.read(0, 3) == b"abc"
    assert source.read(3, length) == b""
    assert source.read(1, 512) == b"bc"
    assert source.read(0, 512) == b"abc"
    assert source.get_size() == 3
    assert len(opener.requests) == 3


@pytest.mark.parametrize("value", ["4L", "1_0", "+1", "-0", "１２", "\v4", "4\f", "4\xa0", "4\v, 4\v"])
def test_non_decimal_content_length_cannot_mask_a_valid_head(value):
    """Ignore language-specific integer syntax when discovering the HTTP length."""
    opener = Opener(
        Response(200, b"a", {"Content-Length": value}),
        Response(200, b"", {"Content-Length": "01024"}),
    )
    reader = HttpRangeReader(URL, opener=opener)
    assert reader.size() == 1024
    assert len(opener.requests) == 2


def test_malformed_length_cannot_establish_eof():
    """Older transports can stop at a signed length before reaching the footer."""
    short = Response(200, b"abcd", {"Content-Length": "+4"})
    probe = Response(200, b"a", {"Content-Length": "+4"})
    head = Response(200, b"", {"Content-Length": "1024"})
    truncated = Response(200, b"abcd", {"Content-Length": "+4"})
    reader = HttpRangeReader(URL, opener=Opener(short, probe, head, truncated))
    assert reader.read(0, 33) == b"abcd"
    assert reader.known_size is None
    assert reader.size() == 1024
    with pytest.raises(RemoteSourceError):
        reader.read(0, 1024)
    assert reader.known_size == 1024
    assert all(response.closed for response in (short, probe, head, truncated))


@pytest.mark.parametrize("shared", [False, True])
def test_refused_range_completes_a_cached_prefix(shared):
    """An ignored range can reveal the length without supplying the requested bytes."""
    opener = Opener(
        Response(206, b"a", {"Content-Range": "bytes 0-0/*"}),
        Response(206, b"c", {"Content-Range": "bytes 2-2/*"}),
        Response(206, b"ab", {"Content-Range": "bytes 0-1/*"}),
        Response(206, b"abcd", {"Content-Range": "bytes 0-3/*"}),
        Response(200, b"abcd", {"Content-Length": "4"}),
    )
    reader = HttpRangeReader(URL, opener=opener)
    source = ByteSource(reader)
    assert source.read(0, 512) == b"a"
    assert source.read(2, 512) == b"c"
    assert source.read(0, 256) == b"ab"
    assert source.read(0, 4) == b"abcd"
    assert source.read(0, 512) == b"a"
    assert source.read(0, 256) == b"ab"
    target = reader if shared else source
    with pytest.raises(RangeNotSupportedError):
        target.read(4, 1)
    assert reader.known_size == 4
    if shared:
        assert source.read(5, 1) == b""
    assert source.read(0, 512) == b"abcd"
    assert source.read(0, 256) == b"abcd"
    assert source.read(2, 512) == b"cd"
    assert source.read(3, 512) == b"d"
    assert len(opener.requests) == 5


def test_complete_http_prefix_precedes_random_access_methods():
    """Checking for a new length must precede selection of a reader interface."""

    class IndexedReader(HttpRangeReader):
        read_at = HttpRangeReader.read

    opener = Opener(
        Response(206, b"abc", {"Content-Range": "bytes 0-2/*"}),
        Response(200, b"abc", {"Content-Length": "3"}),
        Response(200, b"abc", {"Content-Length": "3"}),
    )
    reader = IndexedReader(URL, opener=opener)
    source = ByteSource(reader)
    assert source.read(0, 3) == b"abc"
    with pytest.raises(RangeNotSupportedError):
        reader.read(3, 1)
    assert source.read(4, 1) == b""
    assert len(opener.requests) == 2
    assert source.read(0, 65537) == b"abc"
    assert len(opener.requests) == 3


@pytest.mark.parametrize("suffix, expected", [(b"", 1536), (b"RW 4 ZERO\n", None)])
def test_descriptor_length_from_refused_end_probe(suffix, expected):
    """Report capacity only if the new length confirms the descriptor is complete."""
    header = b"# Disk DescriptorFile\nversion=1\nRW 3 ZERO\n"
    data = header + suffix
    opener = Opener(
        Response(206, header[:33], {"Content-Range": "bytes 0-32/*"}),
        Response(206, header, {"Content-Range": f"bytes 0-{len(header) - 1}/*"}),
        Response(206, header[:1], {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(200, data, {"Content-Length": str(len(data))}),
    )
    info = detect(HttpRangeReader(URL, opener=opener))
    assert (info.format, info.file_size, info.virtual_size) == ("vmdk", len(data), expected)
    assert len(opener.requests) == 5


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


def test_partial_body_exceeds_declared_length_without_interval():
    """Extra bytes must not supply a signature or enter the cache."""
    bad = Response(206, b"KDMV", {"Content-Length": "1"})
    good = Response(206, b"x", {"Content-Range": "bytes 0-0/1"})
    reader = HttpRangeReader(URL, opener=Opener(bad, good))
    source = ByteSource(reader)
    with pytest.raises(RemoteSourceError):
        source.read(0, 4)
    assert bad.closed
    assert reader.known_size is None
    assert source.read(0, 4) == b"x"
    assert source.get_size() == 1


def test_partial_body_longer_than_interval():
    """Do not let extra bytes supply an image signature."""
    response = Response(206, b"KDMV", {"Content-Range": "bytes 0-1/100"})
    with pytest.raises(RemoteSourceError):
        HttpRangeReader(URL, opener=Opener(response)).read(0, 4)
    assert response.closed


@pytest.mark.parametrize("close_fails", [False, True])
def test_http_error_during_read_closes_both_responses(close_fails):
    """An opener can defer I/O until the caller reads the body."""
    body = io.BytesIO()

    class DeferredFailure(Response):
        error = HTTPError(URL, 503, "retry", Message(), body)

        def read(self, size=-1):
            raise self.error

        def close(self):
            super().close()
            if close_fails:
                raise OSError("close failed")

    failed = DeferredFailure(200)
    opener = Opener(failed, Response(200, b"x"))
    pauses = []

    def pause(delay):
        assert failed.closed and body.closed
        pauses.append(delay)

    assert HttpRangeReader(URL, opener=opener, sleep_func=pause).read(0, 1) == b"x"
    assert pauses == [0.25]


@pytest.mark.parametrize("retries", [0, 1])
def test_error_close_failure_uses_transport_retry_policy(retries):
    """A failed close follows the same retry rules as a failed read."""

    class BadClose(io.BytesIO):
        def close(self):
            super().close()
            raise OSError("close failed")

    body = BadClose()
    error = HTTPError(URL, 503, "retry", Message(), body)
    opener = Opener(error, Response(200, b"x"))
    pauses = []
    reader = HttpRangeReader(URL, opener=opener, max_retries=retries, sleep_func=pauses.append)
    if retries:
        assert reader.read(0, 1) == b"x"
    else:
        with pytest.raises(RemoteSourceError, match="close failed"):
            reader.read(0, 1)
    assert pauses == [0.25] * retries
    assert body.closed


def test_failed_backoff_does_not_repeat_the_request():
    """An exception from the retry callback must reach the caller."""
    pauses = []

    def cancel(delay):
        pauses.append(delay)
        raise OSError("cancel backoff")

    failed = Response(503)
    opener = Opener(failed, Response(200, b"x"))
    reader = HttpRangeReader(URL, opener=opener, sleep_func=cancel)
    with pytest.raises(OSError, match="cancel backoff"):
        reader.read(0, 1)
    assert failed.closed and pauses == [0.25]
    assert len(opener.requests) == 1
    assert reader.read(0, 1) == b"x"


def test_initial_http_size_probe_preserves_callback_type_error():
    """A failed retry callback is not an incompatible size method."""

    def cancel(_delay):
        raise TypeError("cancel backoff")

    failed = Response(503)
    good = Response(206, b"x", {"Content-Range": "bytes 0-0/8"})
    opener = Opener(failed, good)
    source = ByteSource(HttpRangeReader(URL, opener=opener, sleep_func=cancel))
    with pytest.raises(TypeError, match="cancel backoff"):
        source.get_size()
    assert failed.closed and len(opener.requests) == 1
    assert source.get_size() == 8
    assert good.closed and len(opener.requests) == 2


def test_retry_closes_http_error_before_backoff():
    body = io.BytesIO()
    error = HTTPError(URL, 503, "retry", Message(), body)

    def sleep(delay):
        assert body.closed
        assert delay == 0.25

    reader = HttpRangeReader(URL, opener=Opener(error, Response()), sleep_func=sleep)
    assert reader.read(0, 1) == b"a"


def test_response_headers_are_read_once():
    """A property backed by a header iterator can only provide the fields once."""
    fields = iter([("Content-Encoding", "gzip")])

    class StreamingResponse(io.BytesIO):
        status = 206

        @property
        def headers(self):
            return dict(fields)

    response = StreamingResponse(b"\x1f\x8b")
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Encoding"):
        reader.read(0, 2)
    assert response.closed
    assert reader.known_size is None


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
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    info = detect(source)
    assert (info.format, info.file_size) == ("vpc", 4096)
    assert detect(source).to_dict() == info.to_dict()
    assert len(opener.requests) == 5


@pytest.mark.parametrize("status, retries", [(404, 0), (503, 1)])
def test_failed_head_does_not_cache_an_unknown_length(status, retries):
    """A returned error status must have the same effect as a raised HTTP error."""
    responses = [Response(206, b"a")] + [Response(status) for _ in range(retries + 1)]
    good = Response(206, b"a", {"Content-Range": "bytes 0-0/42"})
    pauses = []
    reader = HttpRangeReader(URL, opener=Opener(*responses, good), max_retries=1, sleep_func=pauses.append)
    with pytest.raises(RemoteSourceError, match=str(status)):
        reader.size()
    assert all(response.closed for response in responses)
    assert pauses == [0.25] * retries
    assert reader.size() == 42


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


@pytest.mark.parametrize("interval", ["64-96/128", "1-33/100", "0-127/33", "0-7/128", "64-96/*"])
def test_full_response_cannot_supply_a_misplaced_header(interval):
    """A signature at another offset must not be cached as the image header."""
    data = bytes(64) + b"QFI\xfb\0\0\0\3" + bytes(56)
    bad = Response(200, data[64:], {"Content-Range": "bytes " + interval})
    prefix = Response(200, data, {"Content-Length": "128"})
    good = Response(200, data, {"Content-Length": "128"})
    reader = HttpRangeReader(URL, opener=Opener(bad, prefix, good))
    source = ByteSource(reader)
    with pytest.raises(RemoteSourceError):
        detect(source)
    assert bad.closed and reader.known_size is None
    info = detect(source)
    assert (info.format, info.file_size) == ("raw", 128)
    assert prefix.closed and good.closed


@pytest.mark.parametrize("declared", [False, True])
def test_full_response_reports_a_consistent_total(declared):
    """The complete interval can be longer than the bounded read."""
    headers = {"Content-Range": "bytes 0-3/4"}
    if declared:
        headers["Content-Length"] = "4"
    reader = HttpRangeReader(URL, opener=Opener(Response(200, b"abcd", headers)))
    assert reader.read(0, 2) == b"ab"
    assert reader.known_size == 4


def test_full_response_checks_the_total_before_inferring_eof():
    response = Response(200, b"abcdefgh", {"Content-Range": "bytes 0-7/4"})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError):
        reader.read(0, 33)
    assert response.closed and reader.known_size is None


def test_full_response_preserves_the_advertised_bound():
    first = Response(200, b"abcd", {"Content-Range": "bytes 0-3/*"})
    conflict = Response(416, b"", {})
    reader = HttpRangeReader(URL, opener=Opener(first, conflict))
    assert reader.read(0, 2) == b"ab"
    assert reader.known_size is None
    with pytest.raises(RemoteSourceError):
        reader.read(3, 1)
    assert first.closed and conflict.closed


def test_full_response_rejects_conflicting_head_length():
    head = Response(200, b"", {"Content-Length": "33", "Content-Range": "bytes 0-0/128"})
    good = Response(206, b"a", {"Content-Range": "bytes 0-0/128"})
    reader = HttpRangeReader(URL, opener=Opener(Response(206, b"a"), head, good))
    with pytest.raises(RemoteSourceError):
        reader.size()
    assert head.closed and reader.known_size is None
    assert reader.size() == 128


@pytest.mark.parametrize("declared, expected", [(None, None), ("+4", None), ("4", 4)])
def test_head_interval_alone_does_not_establish_length(declared, expected):
    """Only a valid Content-Length can establish the length on HEAD."""
    headers = {"Content-Range": "bytes 0-3/4"}
    if declared is not None:
        headers["Content-Length"] = declared
    head = Response(200, b"", headers)
    reader = HttpRangeReader(URL, opener=Opener(Response(206, b"a"), head))
    assert reader.size() == expected
    assert reader.known_size == expected
    assert head.closed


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


@pytest.mark.parametrize(
    "status, headers", [(416, {}), (416, {"Content-Range": "bytes */1"}), (206, {"Content-Range": "bytes 0-0/1"})]
)
def test_short_response_preserves_advertised_range(status, headers):
    """A short body does not make the rest of its advertised interval disappear."""
    first = Response(206, b"a", {"Content-Range": "bytes 0-7/*"})
    conflict = Response(status, b"" if status == 416 else b"a", headers)
    good = Response(206, b"h", {"Content-Range": "bytes 7-7/8"})
    reader = HttpRangeReader(URL, opener=Opener(first, conflict, good))
    assert reader.read(0, 8) == b"a"
    with pytest.raises(RemoteSourceError):
        reader.read(1 if status == 416 else 0, 1)
    assert reader.known_size is None
    assert reader.read(7, 1) == b"h"
    assert reader.size() == 8
    assert first.closed and conflict.closed and good.closed


@pytest.mark.parametrize("interval", ["bytes 2-3", "bytes 2-3 / 4", "bytes 2-3/", "items 0-1/4"])
def test_wrong_partial_interval_cannot_supply_a_signature(interval):
    """Do not trust a byte interval just because the total is absent or malformed."""
    response = Response(206, b"xy", {"Content-Range": interval})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.read(0, 2)
    assert reader.known_size is None
    assert response.closed


@pytest.mark.parametrize("status", [200, 206])
def test_unbounded_response_without_interval_is_rejected(status):
    """An opener that ignores its read limit cannot supply extra bytes."""

    class OversizedResponse(Response):
        def read(self, size=-1):
            return b"KDMV"

    response = OversizedResponse(status)
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError):
        reader.read(0, 1)
    assert reader.known_size is None
    assert response.closed


def test_matching_interval_without_total_is_usable():
    response = Response(206, b"ab", {"Content-Range": "bytes 0-1"})
    reader = HttpRangeReader(URL, opener=Opener(response))
    assert reader.read(0, 2) == b"ab"
    assert reader.known_size is None


@pytest.mark.parametrize("status", [200, 206])
def test_content_coding_cannot_turn_an_image_into_raw(status):
    """A server can ignore the identity encoding requested by the reader."""
    response = Response(status, b"\x1f\x8b", {"Content-Encoding": "GZip", "Content-Length": "2"})
    good = Response(200, b"KDMV", {"Content-Encoding": "identity", "Content-Length": "4"})
    opener = Opener(response, good)
    reader = HttpRangeReader(URL, opener=opener)
    with pytest.raises(RemoteSourceError, match="Content-Encoding"):
        detect(reader)
    assert response.closed
    assert reader.known_size is None
    assert len(opener.requests) == 1
    assert detect(reader).format == "vmdk"


@pytest.mark.parametrize(
    "name, first, second", [("Content-Length", "8", "1"), ("Content-Range", "bytes 0-7/8", "bytes 0-7/9")]
)
@pytest.mark.parametrize("combined", [False, True])
def test_conflicting_response_headers(name, first, second, combined):
    headers = Message()
    if combined:
        headers[name] = f"{first}, {second}"
    else:
        headers[name] = first
        headers[name] = second
    response = Response(206, b"abcdefgh", headers)
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match=name):
        reader.read(0, 8)
    assert response.closed
    assert reader.known_size is None


def test_repeated_identical_lengths_are_usable():
    response = Response(200, b"abcd", {"Content-Length": "4, 4"})
    assert HttpRangeReader(URL, opener=Opener(response)).size() == 4


def test_empty_partial_response_does_not_complete_a_descriptor():
    """An empty 206 during the end probe cannot establish EOF."""
    data = b"# Disk DescriptorFile\nRW 2 FLAT x\n"
    end = len(data)
    responses = [
        Response(206, data, {"Content-Range": "bytes 0-32/*"}),
        Response(206, data, {"Content-Range": f"bytes 0-{end - 1}/*"}),
        Response(206, data, {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(206, b"", {"Content-Range": f"bytes {end}-{end}/44"}),
    ]
    reader = HttpRangeReader(URL, opener=Opener(*responses))
    with pytest.raises(RemoteSourceError):
        detect(reader)
    assert reader.known_size is None
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("header", ["items */4", "bytes 0-3/4"])
def test_only_unsatisfied_byte_ranges_can_supply_a_416_length(header):
    response = Response(416, b"", {"Content-Range": header})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="416"):
        reader.read(8, 1)
    assert reader.known_size is None


@pytest.mark.parametrize("header", ["items 0-3/4", "invalid"])
def test_unrelated_range_on_full_response_is_not_a_byte_count(header):
    response = Response(200, b"abcd", {"Content-Range": header})
    reader = HttpRangeReader(URL, opener=Opener(response))
    assert reader.read(0, 4) == b"abcd"
    assert reader.known_size is None


@pytest.mark.parametrize("as_view", [False, True])
def test_response_can_release_body_on_close(as_view):
    """Keep the signature if close clears the buffer returned by read."""

    class BorrowedResponse:
        status = 206
        headers = {"Content-Range": "bytes 0-7/8"}

        def __init__(self):
            self.buffer = bytearray(b"QFI\xfb\0\0\0\3")

        def read(self, size):
            return memoryview(self.buffer)[:size] if as_view else self.buffer

        def close(self):
            self.buffer.clear()

    response = BorrowedResponse()
    opener = Opener(response)
    info = detect(HttpRangeReader(URL, opener=opener))
    assert (info.format, info.file_size) == ("qcow2", 8)
    assert not response.buffer
    assert len(opener.requests) == 1


def test_response_can_release_headers_on_close():
    """Validate the original headers even if close clears them."""

    class TransientHeaders(Response):
        def close(self):
            self.headers.clear()
            super().close()

    response = TransientHeaders(206, b"KDMV", {"Other": "ignored", "Content-Range": "bytes 1-4/8"})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.read(0, 4)
    assert response.closed
    assert reader.known_size is None
