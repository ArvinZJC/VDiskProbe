# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Bounded HTTP reads, retry ownership, and verified TLS contracts."""

import io
from email.message import Message
import ssl
import struct
import threading
from http.client import InvalidURL
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from tests._helpers import decimal_limit
from vdiskprobe import ByteSource, DetectorRegistry, FormatDetector, detect, http_source
from vdiskprobe.detectors.formats import DmgDetector, RawDetector, VdiDetector, VpcDetector
from vdiskprobe.errors import InvalidSourceError, RangeNotSupportedError, RemoteSourceError
from vdiskprobe.http_source import HttpRangeReader, is_http_url

URL = "https://example.com/disk"


class Response(io.BytesIO):
    """HTTP-like response that records bounded body reads and closure."""

    def __init__(self, status=206, body=b"abc", headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}
        self.read_sizes = []

    def getcode(self):
        return self.status

    def info(self):
        return self.headers

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


class Opener:
    """Return or raise each configured response in sequence."""

    def __init__(self, *responses):
        self.responses = iter(responses)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        response = next(self.responses)
        if isinstance(response, BaseException):
            raise response
        return response


class RangeProbe(FormatDetector):
    """Request a range once the built-in trailer detector has run."""

    priority = 120

    def __init__(self, offset: int, size: int) -> None:
        self.offset = offset
        self.size = size
        self.calls = 0

    def detect(self, source: ByteSource) -> None:
        self.calls += 1
        source.read(self.offset, self.size)


@pytest.mark.parametrize(
    "value, expected",
    [
        (URL, True),
        ("HTTP://example.com/a", True),
        ("ftp://example.com/a", False),
        (b"https://example.com/a", False),
        (None, False),
    ],
)
def test_url_recognition(value, expected):
    assert is_http_url(value) is expected


def test_url_name_is_text():
    """A URL never identifies an open descriptor."""

    class Address(str):
        def __index__(self):
            return 0

    response = Response(200, b"QED\0", {"Content-Length": "4"})
    reader = HttpRangeReader(Address(URL), opener=Opener(response))
    assert detect(reader).to_dict()["source_name"] == URL


def test_url_string_subclasses():
    """URL handling needs the string contents, without hashing or custom formatting."""

    class Filename(str):
        __hash__ = None

        def __bool__(self):
            raise AssertionError("paths need no truth test")

        def __str__(self):
            return "alias"

    assert not is_http_url(Filename("disk.raw"))
    url = Filename(URL)
    opener = Opener(Response(body=b"x"))
    reader = HttpRangeReader(url, opener=opener)
    assert reader.read(0, 1) == b"x"
    assert opener.requests[0][0].get_full_url() == URL
    assert reader.name is url


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_missing_authority_rejected_before_transport(scheme):
    url = f"{scheme}:///a"
    assert not is_http_url(url)
    with pytest.raises(InvalidSourceError, match="HTTP or HTTPS.*host"):
        HttpRangeReader(url, opener=Opener())


@pytest.mark.parametrize("url", ["https://:443/disk", "https://user@/disk"])
def test_missing_host_rejected_before_transport(url):
    """A port or username cannot stand in for an HTTP host."""
    with pytest.raises(InvalidSourceError, match="host"):
        HttpRangeReader(url, opener=Opener())


@pytest.mark.parametrize("url", ["ht\ntps://example.com/disk", "https:\t//example.com/disk"])
def test_unusable_request_is_not_retried(url):
    """urlparse strips controls that can invalidate the actual request."""
    pauses = []
    opener = Opener(Response(200, b"x"))
    reader = HttpRangeReader(url, opener=opener, sleep_func=pauses.append)
    with pytest.raises(RemoteSourceError, match="URL"):
        reader.read(0, 1)
    assert not opener.requests
    assert not pauses


@pytest.mark.parametrize("port", ["65536", "9" * 25, "invalid", "\uff18\uff10"])
def test_invalid_port_rejected_before_transport(port):
    with pytest.raises(InvalidSourceError, match="URL"):
        HttpRangeReader(f"https://[::1]:{port}/disk", opener=Opener())


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("method", ["HEAD", "GET"])
def test_redirect_preserves_request_without_reading_the_body(monkeypatch, code, method):
    """Exercise the default redirect handler without contacting a server."""
    opener = http_source._build_default_opener()
    forwarded = Opener(Response(200))
    monkeypatch.setattr(opener, "open", forwarded.open)
    request = Request(URL, headers={"Range": "bytes=1-2"} if method == "GET" else {}, method=method)
    request.timeout = 1
    headers = Message()
    headers["Location"] = "/other"
    body = Response(code, b"unused")
    opener.error("http", request, body, code, "redirect", headers).close()
    assert body.closed and not body.read_sizes
    [(redirect, timeout)] = forwarded.requests
    assert timeout == 1
    assert redirect.full_url == "https://example.com/other"
    assert redirect.get_method() == method
    assert redirect.get_header("Range") == request.get_header("Range")


@pytest.mark.parametrize(
    "target", ["https://[bad", "https://example.com:65536/disk", "https://:443/disk", "https:///disk"]
)
def test_malformed_redirect_closes_response_without_following(monkeypatch, target):
    """Invalid redirect targets are remote failures, including invalid ports."""
    opener = http_source._build_default_opener()
    forwarded = Opener()
    monkeypatch.setattr(opener, "open", forwarded.open)
    request = Request("http://127.0.0.1/origin")
    request.timeout = 1
    headers = Message()
    headers["Location"] = target
    body = Response(302)
    with pytest.raises(RemoteSourceError, match="redirect"):
        opener.error("http", request, body, 302, "redirect", headers)
    assert body.closed
    assert not forwarded.requests


@pytest.mark.parametrize(
    "headers", [{"CONTENT-RANGE": "bytes 4-7/8"}, {"Content-ENCODING": "gzip"}, {"CONTENT-LENGTH": "8"}]
)
def test_custom_opener_uses_case_insensitive_header_names(headers):
    """A case-sensitive mapping must not hide the response interval or encoding."""
    response = Response(206, b"KDMV", headers)
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError):
        reader.read(0, 4)
    assert response.closed
    assert reader.known_size is None


def test_get_only_header_lookup():
    headers = SimpleNamespace(get={"content-range": "bytes 0-3/8", "Content-Length": "4"}.get)
    response = Response(206, b"KDMV", headers)
    reader = HttpRangeReader(URL, opener=Opener(response))
    assert reader.read(0, 4) == b"KDMV"
    assert reader.known_size == 8


@pytest.mark.parametrize(
    "name,first,second",
    [
        ("Content-Length", "4", "8"),
        ("Content-Range", "bytes 0-3/8", "bytes 4-7/8"),
        ("Content-Encoding", "identity", "gzip"),
    ],
)
def test_get_only_header_conflicts(name, first, second):
    """A second spelling must not conceal a contradictory field."""
    headers = SimpleNamespace(get={name: first, name.lower(): second}.get)
    response = Response(206, b"KDMV", headers)
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="conflicting HTTP " + name):
        reader.read(0, 4)
    assert response.closed
    assert reader.known_size is None


def test_maximum_port_with_user_info():
    assert is_http_url("https://user:pass@[::1]:65535/disk")


@pytest.mark.parametrize("status, offset, expected", [(206, 1, b"abc"), (200, 0, b"abc"), (416, 100, b"")])
def test_bounded_range_read(status, offset, expected):
    interval = "*/100" if status == 416 else f"{offset}-{offset + 2}/100"
    response = Response(status, b"abcdef", {"Content-Range": "bytes " + interval})
    opener = Opener(response)
    reader = HttpRangeReader(URL, opener=opener)
    assert reader.read(offset, 3) == expected
    assert response.closed
    assert response.read_sizes == [3]
    request, timeout = opener.requests[0]
    assert request.get_header("Range") == f"bytes={offset}-{offset + 2}"
    assert request.get_header("Accept-encoding") == "identity"
    assert request.get_header("User-agent").startswith("vdiskprobe/")
    assert timeout == 10.0
    assert reader.size() == 100


def test_nonzero_offset_requires_range_support():
    response = Response(200, b"x" * 1000)
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="did not honour"):
        reader.read(12, 4)
    assert response.closed
    assert response.read_sizes == [4]


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_retry_exhaustion_closes_responses(status):
    bodies = [Response(status) for _ in range(4)]
    errors = [HTTPError(URL, status, "retry", Message(), body) for body in bodies]
    opener = Opener(*errors)
    sleeps = []
    with pytest.raises(RemoteSourceError):
        HttpRangeReader(URL, opener=opener, sleep_func=sleeps.append).read(0, 1)
    assert len(opener.requests) == 4
    assert sleeps == [0.25, 0.5, 1.0]
    assert all(body.closed for body in bodies)


@pytest.mark.parametrize("error", [URLError("offline"), OSError("offline")])
def test_transport_retry_recovers(error):
    response = Response()
    opener = Opener(error, response)
    sleeps = []
    assert HttpRangeReader(URL, opener=opener, sleep_func=sleeps.append).read(0, 2) == b"ab"
    assert sleeps == [0.25]
    assert response.closed


def test_unexpected_status_does_not_require_headers():
    response = Response(204, b"")
    response.headers = None
    with pytest.raises(RemoteSourceError, match="204"):
        HttpRangeReader(URL, opener=Opener(response)).read(0, 4)
    assert response.closed


def test_status_response_retry_and_nonretryable_error():
    responses = [Response(503), Response()]
    sleeps = []
    assert HttpRangeReader(URL, opener=Opener(*responses), sleep_func=sleeps.append).read(0, 1) == b"a"
    assert sleeps == [0.25]
    assert all(r.closed for r in responses)
    body = Response(404)
    with pytest.raises(RemoteSourceError, match="404"):
        HttpRangeReader(
            URL, opener=Opener(HTTPError(URL, 404, "missing", Message(), body)), sleep_func=sleeps.append
        ).read(0, 1)
    assert body.closed
    assert sleeps == [0.25]


@pytest.mark.parametrize("status", [403, 405, 501])
def test_size_probe_before_head_with_unsupported_head(status):
    get = Response(200, b"a")
    head = Response(status, b"")
    opener = Opener(get, HTTPError(URL, status, "unsupported", Message(), head))
    reader = HttpRangeReader(URL, opener=opener)
    assert reader.size() is reader.size() is None
    assert [r.get_method() for r, _ in opener.requests] == ["GET", "HEAD"]
    assert get.read_sizes == [1]
    assert head.read_sizes == [0]
    assert get.closed and head.closed


@pytest.mark.parametrize(
    "responses, expected",
    [
        ([Response(206, b"a", {"Content-Range": "bytes 0-0/42"})], 42),
        ([Response(200, b"a", {"Content-Length": "42"})], 42),
        ([Response(200, b"")], 0),
        ([Response(416, b"", {"Content-Range": "bytes */0"})], 0),
        ([Response(200, b"a", {"Content-Length": "invalid"}), Response(200, b"", {"Content-Length": "91"})], 91),
        ([Response(200, b"a", {"Content-Length": "-1"}), Response(200, b"", {"Content-Length": "91"})], 91),
    ],
)
def test_size_discovery_paths(responses, expected):
    reader = HttpRangeReader(URL, opener=Opener(*responses))
    assert reader.size() == expected
    assert reader.size() == expected
    assert all(r.closed for r in responses)


def test_prefix_without_content_length_and_zero_reads():
    reader = HttpRangeReader(URL, opener=Opener(Response(200, b"abc")))
    assert reader.read(0, 10) == b"abc"
    assert reader.size() == 3
    assert reader.read(0, 0) == b""
    with pytest.raises(InvalidSourceError):
        HttpRangeReader("ftp://example.com/disk")
    with pytest.raises(ValueError):
        HttpRangeReader(URL, max_retries=-1)


def test_tls_context_verifies_peer():
    context = http_source._build_ssl_context(environ={})
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_trust_store_precedence(tmp_path):
    env_file = tmp_path / "env.pem"
    default_file = tmp_path / "default.pem"
    env_file.touch()
    default_file.touch()
    defaults = SimpleNamespace(cafile=str(default_file), capath=None)
    env = {"SSL_CERT_FILE": str(env_file), "SSL_CERT_DIR": str(tmp_path)}
    assert http_source._discover_ca_locations(environ=env, verify_paths=defaults) == (str(env_file), str(tmp_path))
    loaded = []
    context = SimpleNamespace(load_verify_locations=lambda **kw: loaded.append(kw))
    assert (
        http_source._build_ssl_context(environ=env, verify_paths=defaults, context_factory=lambda: context) is context
    )
    assert loaded == [{"cafile": str(env_file), "capath": str(tmp_path)}]
    for env_name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        assert http_source._discover_ca_locations(environ={env_name: str(env_file)}, verify_paths=defaults)[0] == str(
            env_file
        )


def test_unknown_ca_locations_retain_default_context():
    context = http_source._build_ssl_context(
        environ={}, verify_paths=SimpleNamespace(), isfile=lambda p: False, isdir=lambda p: False
    )
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert http_source._discover_ca_locations(
        environ={"SSL_CERT_FILE": "/missing"},
        verify_paths=SimpleNamespace(),
        isfile=lambda p: p == "/etc/ssl/cert.pem",
        isdir=lambda p: p == "/etc/ssl/certs",
    ) == ("/etc/ssl/cert.pem", "/etc/ssl/certs")


def test_real_loopback_range_and_ignored_range(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")

    class Handler(SimpleHTTPRequestHandler):
        def send_head(self):
            payload = b"abcdef"
            start, end = map(int, self.headers["Range"][6:].split("-"))
            ranged = self.path == "/range"
            self.send_response(206 if ranged else 200)
            self.send_header("Content-Length", str(end - start + 1 if ranged else len(payload)))
            if ranged:
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
            self.end_headers()
            return io.BytesIO(payload[start : end + 1] if ranged else payload)

        def log_message(self, *_args, **_kwargs):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            opener = build_opener(ProxyHandler({}))
            prefix = f"http://127.0.0.1:{server.server_port}"
            reader = HttpRangeReader(prefix + "/range", opener=opener)
            assert reader.read(1, 3) == b"bcd"
            assert reader.size() == 6
            with pytest.raises(RemoteSourceError):
                HttpRangeReader(prefix + "/ignored").read(1, 3)
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("content_range", [None, "bytes 0-0/*"])
@pytest.mark.parametrize("head_status, expected", [(200, 10000), (405, None)])
def test_partial_length_is_not_total_size(content_range, head_status, expected):
    headers = {"Content-Length": "1"}
    if content_range:
        headers["Content-Range"] = content_range
    probe = Response(206, b"x", headers)
    head = Response(head_status, b"", {"Content-Length": "10000"} if head_status == 200 else {})
    opener = Opener(probe, head)
    assert HttpRangeReader(URL, opener=opener).size() == expected
    assert [r.get_method() for r, _ in opener.requests] == ["GET", "HEAD"]
    assert probe.closed and head.closed


@pytest.mark.parametrize(
    "content_range",
    [
        "bytes 0-2/100",
        " bytes 0-2/100 ",
        "bytes 80-83/100",
        "bytes 80-79/100",
        "bytes 80-82/82",
    ],
)
def test_contradictory_partial_range_is_rejected(content_range):
    response = Response(206, b"abc", {"Content-Range": content_range})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.read(80, 3)
    assert response.closed


@decimal_limit(640)
def test_oversized_interval_total_is_a_source_error():
    response = Response(206, b"a", {"Content-Range": "bytes 0-0/" + "9" * 641})
    reader = HttpRangeReader(URL, opener=Opener(response))
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        reader.size()
    assert response.closed
    assert reader.known_size is None


@pytest.mark.parametrize(
    "status, name, prefix",
    [(200, "Content-Length", ""), (206, "Content-Length", ""), (416, "Content-Range", "bytes */")],
)
def test_oversized_length_is_not_treated_as_missing(status, name, prefix):
    with decimal_limit(640):
        response = Response(status, b"x", {name: prefix + "9" * 641})
        reader = HttpRangeReader(URL, opener=Opener(response))
        with pytest.raises(RemoteSourceError):
            reader.read(0, 1)
        assert response.closed
        assert reader.known_size is None


def test_size_probe_rejects_wrong_range_start():
    response = Response(206, b"x", {"Content-Range": "bytes 80-80/100"})
    with pytest.raises(RemoteSourceError, match="Content-Range"):
        HttpRangeReader(URL, opener=Opener(response)).size()
    assert response.closed


@pytest.mark.parametrize("content_range", ["bytes 80-81/100", "bytes 80-81/*", None])
def test_short_partial_read_remains_usable(content_range):
    headers = {} if content_range is None else {"Content-Range": content_range}
    response = Response(206, b"a", headers)
    assert HttpRangeReader(URL, opener=Opener(response)).read(80, 3) == b"a"
    assert response.closed


def test_invalid_request_target_is_not_retried():
    """A rejected URL must not consume a later response or wait for backoff."""
    opener = Opener(InvalidURL("invalid target"), Response(200, b"x"))
    pauses = []
    reader = HttpRangeReader(URL, opener=opener, sleep_func=pauses.append)
    with pytest.raises(RemoteSourceError, match="invalid target"):
        reader.read(0, 1)
    assert not pauses
    assert len(opener.requests) == 1
    assert reader.known_size is None
    assert reader.read(0, 1) == b"x"


def test_url_encoding_failure_is_not_retried():
    failure = UnicodeEncodeError("ascii", "磁盘", 0, 2, "ordinal not in range(128)")
    opener = Opener(failure)
    sleeps = []
    with pytest.raises(RemoteSourceError, match="ascii") as exc:
        HttpRangeReader(URL, opener=opener, sleep_func=sleeps.append).read(0, 8)
    assert exc.value.__cause__ is failure
    assert len(opener.requests) == 1
    assert sleeps == []


def test_percent_encoded_url_is_preserved():
    url = URL + "/%E7%A3%81%E7%9B%98.qcow2"
    opener = Opener(Response(206, b"abc", {"Content-Range": "bytes 0-2/3"}))
    assert HttpRangeReader(url, opener=opener).read(0, 3) == b"abc"
    request, _ = opener.requests[0]
    assert request.full_url == url
    assert request.selector == "/disk/%E7%A3%81%E7%9B%98.qcow2"


def unknown_length_responses(image):
    """Supply the initial prefix and leave the length unknown after GET and HEAD."""
    return [
        Response(206, image[:33], {"Content-Range": "bytes 0-32/*"}),
        Response(206, image[:1], {"Content-Range": "bytes 0-0/*"}),
        Response(405),
    ]


@pytest.mark.parametrize("first, second", [(72, None), (68, 72), (68, 68), (65, 1)])
def test_late_length_completes_short_vdi_header(first, second):
    """The length can arrive during either header request, after GET and HEAD failed to establish it."""
    payload = bytearray(2048)
    struct.pack_into("<IHH", payload, 64, 0xBEDA107F, 1, 1)
    struct.pack_into("<QI", payload, 368, 8388608, 1048576)
    image = bytes(payload)
    total = "*" if second else "2048"
    responses = unknown_length_responses(image) + [
        Response(206, image[:first], {"Content-Range": f"bytes 0-{first - 1}/{total}"}),
    ]
    if second:
        responses.append(Response(206, image[:second], {"Content-Range": f"bytes 0-{second - 1}/2048"}))
    responses.append(Response(206, image, {"Content-Range": "bytes 0-2047/2048"}))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    info = detect(source)
    assert (info.format, info.virtual_size, info.cluster_size) == ("vdi", 8388608, 1048576)
    assert detect(source).to_dict() == info.to_dict()
    assert opener.requests[-1][0].get_header("Range") == "bytes=0-2047"
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("major, minor, end", [(0, 2, 364), (1, 1, 380)])
def test_late_length_with_complete_vdi_fields(major, minor, end):
    """A short response can already contain every size field for this VDI version."""
    payload = bytearray(end)
    struct.pack_into("<IHH", payload, 64, 0xBEDA107F, minor, major)
    struct.pack_into("<QI", payload, end - 12, 8192, 4096)
    header = bytes(payload)
    opener = Opener(
        *unknown_length_responses(header),
        Response(206, header, {"Content-Range": f"bytes 0-{end - 1}/4096"}),
        Response(404),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    for _ in range(2):
        info = detect(source)
        assert (info.format, info.virtual_size, info.cluster_size) == ("vdi", 8192, 4096)
        assert len(opener.requests) == 4


def test_late_length_preserves_complete_short_signature():
    """An unsupported VDI version needs no size fields, even after a short initial probe."""
    header = bytes(64) + struct.pack("<IHH", 0xBEDA107F, 0, 2)
    opener = Opener(
        *unknown_length_responses(header),
        Response(206, header[:68], {"Content-Range": "bytes 0-67/4096"}),
        Response(206, header, {"Content-Range": "bytes 0-71/4096"}),
        Response(404),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    for _ in range(2):
        info = detect(source)
        assert (info.format, info.virtual_size, info.cluster_size) == ("vdi", None, None)
    assert len(opener.requests) == 5


def test_late_length_preserves_mismatched_vdi_byte():
    """A shorter retry must not hide the byte that ruled out VDI."""
    image = b"vhdxfile".ljust(4096, b"\0")
    opener = Opener(
        *unknown_length_responses(image),
        Response(206, image[:65], {"Content-Range": "bytes 0-64/4096"}),
        Response(206, image[:1], {"Content-Range": "bytes 0-0/4096"}),
        Response(206, image[:512], {"Content-Range": "bytes 0-511/4096"}),
        Response(206, image[-512:], {"Content-Range": "bytes 3584-4095/4096"}),
        Response(404),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    for _ in range(2):
        assert detect(source).format == "vhdx"
    assert all(request.get_header("Range") != "bytes=0-4095" for request, _ in opener.requests)


def test_late_length_with_non_matching_sectors():
    """One byte can rule out all the footer signatures without a wider request."""
    opener = Opener(
        *unknown_length_responses(bytes(33)),
        Response(206, bytes(1024), {"Content-Range": "bytes 0-1023/4096"}),
        Response(206, bytes(1), {"Content-Range": "bytes 3584-3584/4096"}),
        Response(206, bytes(1), {"Content-Range": "bytes 3072-3072/4096"}),
        Response(404),
    )
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    for _ in range(2):
        assert detect(source).format == "raw"
    assert len(opener.requests) == 6


def test_late_length_completes_luks_header():
    """The shared header probe can also recover the LUKS payload offset."""
    image = (b"LUKS\xba\xbe\0\1" + bytes(96) + struct.pack(">I", 1)).ljust(4096, b"\0")
    responses = unknown_length_responses(image) + [
        Response(206, image[:72], {"Content-Range": "bytes 0-71/4096"}),
        Response(206, image, {"Content-Range": "bytes 0-4095/4096"}),
    ]
    source = ByteSource(HttpRangeReader(URL, opener=Opener(*responses)))
    info = detect(source)
    assert (info.format, info.virtual_size) == ("luks", 3584)
    assert detect(source).to_dict() == info.to_dict()


def test_late_length_recovers_refused_penultimate_sector():
    """The cache covers only the start of the refused sector. Check the whole range before falling back."""
    image = bytes(1800)
    responses = unknown_length_responses(image) + [
        Response(206, image[:1024], {"Content-Range": "bytes 0-1023/1800"}),
        Response(206, image[1288:], {"Content-Range": "bytes 1288-1799/1800"}),
        Response(200, image, {"Content-Length": "1800"}),
        Response(206, image, {"Content-Range": "bytes 0-1799/1800"}),
    ]
    source = ByteSource(HttpRangeReader(URL, opener=Opener(*responses)))
    assert detect(source).format == "raw"
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("signature, expected", [(b"conectix", "vpc"), (b"koly", "dmg"), (b"", "raw")])
@pytest.mark.parametrize("default_registry", [True, False])
def test_late_length_recovers_small_image_after_range_refusal(signature, expected, default_registry):
    """The two-sector request can be the first header probe in a smaller registry."""
    image = bytes(1536) + signature.ljust(512, b"\0")
    responses = [Response(200, image), Response(405)]
    registry = None
    if default_registry:
        responses.insert(0, Response(200, image))
    else:
        registry = DetectorRegistry([VdiDetector(), VpcDetector(), DmgDetector(), RawDetector()])
    responses.extend(Response(200, image, {"Content-Length": "2048"}) for _ in range(3))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    info = detect(source, registry=registry)
    assert (info.format, info.file_size) == (expected, 2048)
    assert detect(source, registry=registry).to_dict() == info.to_dict()
    assert opener.requests[-1][0].get_header("Range") == "bytes=0-2047"
    assert all(response.closed for response in responses)


@pytest.mark.parametrize(
    "signature, distance, expected", [(b"conectix", 512, "vpc"), (b"koly", 512, "dmg"), (b"koly", 1024, "dmg")]
)
def test_cached_footer_fields_do_not_need_a_wider_request(signature, distance, expected):
    """The first 1024 bytes already cover the signature and all size fields."""
    image = bytes(1032 - distance) + signature.ljust(distance, b"\0")
    responses = [Response(200, image), Response(200, image), Response(405)]
    responses.extend(Response(200, image, {"Content-Length": "1032"}) for _ in range(3))
    opener = Opener(*responses)
    info = detect(HttpRangeReader(URL, opener=opener))
    assert info.format == expected
    assert all(request.get_header("Range") != "bytes=0-1031" for request, _ in opener.requests)


@pytest.mark.parametrize("offset, count", [(3584, 8), (3584, 56), (3072, 4), (3072, 0)])
def test_late_length_completes_short_footer(offset, count):
    """A wider prefix can supply a missing disk type or size in either of the last two sectors."""
    payload = bytearray(4096)
    if offset == 3584:
        expected = "vpc"
        payload[offset : offset + 8] = b"conectix"
        struct.pack_into(">Q", payload, offset + 48, 8192)
        struct.pack_into(">I", payload, offset + 60, 4)
    else:
        expected = "dmg"
        payload[offset : offset + 4] = b"koly"
        struct.pack_into(">Q", payload, offset + 492, 16)
    image = bytes(payload)
    responses = unknown_length_responses(image) + [
        Response(206, image[:1024], {"Content-Range": "bytes 0-1023/4096"}),
    ]
    if offset == 3072:
        # Nine bytes rule out either cookie and the DMG signature in the final sector.
        responses.append(Response(206, image[3584:3593], {"Content-Range": "bytes 3584-3592/4096"}))
    if count:
        interval = f"bytes {offset}-{offset + count - 1}/4096"
        responses.append(Response(206, image[offset : offset + count], {"Content-Range": interval}))
    else:
        responses.append(Response(200, image, {"Content-Length": "4096"}))
    responses.append(Response(206, image, {"Content-Range": "bytes 0-4095/4096"}))
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    info = detect(source)
    assert (info.format, info.virtual_size) == (expected, 8192)
    if expected == "vpc":
        assert info.details["subformat"] == "differencing"
    assert detect(source).to_dict() == info.to_dict()
    assert opener.requests[-1][0].get_header("Range") == "bytes=0-4095"
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("length", [2048, 1024, 7])
def test_footer_probe_completes_leading_vhd_copy(length):
    """A wider prefix can complete the leading copy even if the final sector stays unavailable."""
    registry = DetectorRegistry([VpcDetector(), RawDetector()])
    header = b"conectix" + bytes(8) + b"\xff" * 8 + bytes(24) + struct.pack(">Q", 8192)
    image = header.ljust(1536, b"\0") + b"koly".ljust(512, b"\0")
    responses = [
        Response(206, image[:4], {"Content-Range": "bytes 0-3/*"}),
        Response(206, image[:4], {"Content-Range": "bytes 0-3/2048"}),
        Response(206, image[:4], {"Content-Range": "bytes 0-3/2048"}),
        (
            Response(206, b"ko", {"Content-Range": "bytes 1536-1537/2048"})
            if length == 2048
            else Response(200, image, {"Content-Length": "2048"})
        ),
        Response(206, image[:length], {"Content-Range": f"bytes 0-{length - 1}/2048"}),
    ]
    opener = Opener(*responses)
    source = ByteSource(HttpRangeReader(URL, opener=opener))
    assert source.read(0, 1024) == b"cone"
    if length == 7:
        with pytest.raises(RangeNotSupportedError):
            detect(source, registry=registry)
    else:
        info = detect(source, registry=registry)
        assert (info.format, info.virtual_size) == ("vpc", 8192)
        assert info.details["subformat"] == "footer"
        assert detect(source).to_dict() == info.to_dict()
    assert opener.requests[-1][0].get_header("Range") == "bytes=0-2047"
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("length", [1528, 1536])
def test_late_length_resolves_competing_footer_signatures(length):
    """A cached penultimate trailer must not hide a VHD footer or its size."""
    footer = b"conectix" + bytes(8) + b"\xff" * 8 + bytes(24) + struct.pack(">Q", 8192)
    image = bytes(length - 1024) + b"koly".ljust(512, b"\0") + footer.ljust(512, b"\0")
    responses = [Response(200, image), Response(200, image), Response(405)]
    responses.extend(Response(200, image, {"Content-Length": str(length)}) for _ in range(3))
    source = ByteSource(HttpRangeReader(URL, opener=Opener(*responses)))
    info = detect(source)
    assert (info.format, info.virtual_size) == ("vpc", 8192)
    assert detect(source).to_dict() == info.to_dict()
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("length", [1032, 65536, 65537])
def test_late_length_keeps_refusal_when_prefix_cannot_supply_footer(length):
    """A short or oversized prefix must not turn a refused footer into a raw match."""
    image = bytes(length)
    headers = {"Content-Length": str(length)}
    responses = [Response(200, image), Response(200, image), Response(405)]
    responses.extend(Response(200, image, headers) for _ in range(2))
    if length <= 65536:
        responses.append(Response(206, image[:1024], {"Content-Range": f"bytes 0-1023/{length}"}))
    responses.append(Response(200, image, headers))
    opener = Opener(*responses)
    with pytest.raises(RangeNotSupportedError):
        detect(HttpRangeReader(URL, opener=opener))
    ranges = [request.get_header("Range") for request, _ in opener.requests]
    assert ranges.count(f"bytes=0-{length - 1}") == (1 if length <= 65536 else 0)
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("complete", [False, True])
def test_length_after_vhd_probe(complete):
    """A late length can reveal a higher-priority header or locate the footer after another short read."""
    prefix = bytes(33)
    footer = (b"conectix" + bytes(8) + b"\xff" * 8).ljust(512, b"\0")
    responses = unknown_length_responses(prefix)
    # The VDI and VHD probes get the same prefix. Only the cloop request reveals the length.
    responses.extend(Response(206, prefix, {"Content-Range": "bytes 0-32/*"}) for _ in range(5))
    responses.append(Response(206, prefix, {"Content-Range": "bytes 0-32/4096"}))
    if complete:
        header = bytes(64) + struct.pack("<IHH", 0xBEDA107F, 1, 1)
        responses.append(Response(206, header.ljust(3584, b"\0") + footer, {"Content-Range": "bytes 0-4095/4096"}))
    else:
        responses.append(Response(206, prefix, {"Content-Range": "bytes 0-32/4096"}))
        responses.append(Response(206, footer, {"Content-Range": "bytes 3584-4095/4096"}))
    opener = Opener(*responses)
    info = detect(HttpRangeReader(URL, opener=opener))
    assert (info.format, info.file_size) == ("vdi" if complete else "vpc", 4096)
    assert [request.get_header("Range") for request, _ in opener.requests].count("bytes=0-4095") == 1
    assert all(response.closed for response in responses)


@pytest.mark.parametrize("offset, width", [(0, 16), (8, 16), (0, 65537), (2048, 1), (2048, 65537)])
def test_first_read_after_inconclusive_length_probe(offset, width):
    """A later detector can establish the trailer position even if its own range is refused."""
    trailer = b"koly" + bytes(488) + struct.pack(">Q", 12) + bytes(12)
    image = bytes(1536) + trailer
    if offset == len(image):
        response = Response(200, image, {"Content-Length": "2048"})
    else:
        last = min(offset + width, len(image)) - 1
        response = Response(206, image[offset : last + 1], {"Content-Range": f"bytes {offset}-{last}/2048"})
    responses = [
        Response(206, image[:1], {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        response,
        Response(206, trailer, {"Content-Range": "bytes 1536-2047/2048"}),
    ]
    opener = Opener(*responses)
    adapter = ByteSource(HttpRangeReader(URL, opener=opener))
    probe = RangeProbe(offset, width)
    registry = DetectorRegistry([DmgDetector(), probe])
    for _ in range(2):
        result = registry.detect(adapter)
        assert (result.format, result.file_size, result.virtual_size) == ("dmg", 2048, 6144)
    assert probe.calls == 1
    assert [req.get_header("Range") for req, _ in opener.requests] == [
        "bytes=0-0",
        None,
        f"bytes={offset}-{offset + width - 1}",
        "bytes=1536-2047",
    ]
    assert all(reply.closed for reply in responses)


def test_late_zero_length_needs_a_prefix_read():
    """A non-zero range can supply the length without supplying a prefix."""
    opener = Opener(Response(416), Response(416, headers={"Content-Range": "bytes */0"}), Response(416))
    adapter = ByteSource(HttpRangeReader(URL, opener=opener))
    assert adapter.get_size() is None
    assert adapter.read(5, 1) == b""
    assert adapter.get_size() == 0
    assert adapter.read_cached(0, 16) is None
    assert adapter.read(0, 16) == b""
    assert adapter.read_cached(0, 32) == b""
    assert len(opener.requests) == 3


def test_longer_prefix_replaces_short_trailer_after_length_probe():
    """Keep track of an incomplete sector while the HTTP length is unknown."""
    image = bytes(1536) + b"koly" + bytes(488) + struct.pack(">Q", 12) + bytes(12)
    replies = [
        Response(206, image[:4], {"Content-Range": "bytes 0-3/*"}),
        Response(206, image[:1], {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(206, b"k", {"Content-Range": "bytes 1536-1536/2048"}),
        Response(206, image[1024:1536], {"Content-Range": "bytes 1024-1535/2048"}),
        Response(206, image, {"Content-Range": "bytes 0-2047/2048"}),
    ]
    opener = Opener(*replies)
    adapter = ByteSource(HttpRangeReader(URL, opener=opener))
    adapter.read(0, 4)
    sector = RangeProbe(1536, 512)
    prefix = RangeProbe(0, 2048)
    registry = DetectorRegistry([DmgDetector(), sector, prefix, RawDetector()])
    result = registry.detect(adapter)
    assert (result.format, result.virtual_size) == ("dmg", 6144)
    assert (sector.calls, prefix.calls) == (1, 1)
    assert all(reply.closed for reply in replies)


def test_direct_read_reveals_length_before_first_prefix():
    """Learning the size from a different offset does not supply the header."""
    responses = [
        Response(206, b"a", {"Content-Range": "bytes 0-0/*"}),
        Response(405),
        Response(206, b"z", {"Content-Range": "bytes 127-127/128"}),
        Response(206, b"abc", {"Content-Range": "bytes 0-2/128"}),
    ]
    reader = HttpRangeReader(URL, opener=Opener(*responses))
    source = ByteSource(reader)
    assert source.get_size() is None
    assert reader.read(127, 1) == b"z"
    assert source.get_size() == 128
    assert source.read(0, 3) == b"abc"
    assert all(response.closed for response in responses)
