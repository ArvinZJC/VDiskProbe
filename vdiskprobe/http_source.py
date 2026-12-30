# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""HTTP/HTTPS-backed byte source helpers."""

__lazy_modules__ = {"http.client", "ssl", "urllib.request"}

import http.client as http_client
import io
import os
import re
import ssl
import time
from collections.abc import Callable
from typing import Any
import urllib.request as urllib_request
import urllib.error
import urllib.parse
from vdiskprobe.errors import InvalidSourceError, RangeNotSupportedError, RemoteSourceError
from vdiskprobe.log import get_logger
from vdiskprobe.version import __version__

LOG = get_logger("http")
_UNKNOWN_SIZE = object()
_REQUEST_HEADERS = {"Accept-Encoding": "identity", "User-Agent": "vdiskprobe/" + __version__}
_RESPONSE_FIELDS = {name.lower(): name for name in ("Content-Length", "Content-Range", "Content-Encoding")}
_CONTENT_RANGE_RE = re.compile(r"bytes\s+([0-9]+)-([0-9]+)(?:/([0-9]+|\*))?\Z", re.IGNORECASE)
_CA_FILE_ENV_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
_CA_DIR_ENV_VARS = ("SSL_CERT_DIR",)
_COMMON_CA_FILES = (
    "/etc/ssl/cert.pem",
    "/private/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
)
_COMMON_CA_DIRS = ("/etc/ssl/certs", "/private/etc/ssl/certs")


def is_http_url(value: Any) -> bool:
    """Return whether a value is an HTTP or HTTPS URL."""
    if type(value) is not str:
        if not isinstance(value, str):
            return False
        # Give the parser plain text. A subclass can be unhashable or hold extra state in a cache.
        value = str.__str__(value)
    try:
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        # Without a port or user information, the non-empty authority is the host.
        if ":" in parsed.netloc or "@" in parsed.netloc or "[" in parsed.netloc:
            if not parsed.hostname:
                raise ValueError("missing host")
            # Python validates an explicit port only when this property is read.
            _ = parsed.port
    except ValueError as exc:
        raise InvalidSourceError("invalid source URL: {0}".format(exc)) from exc
    return True


class HttpRangeReader:
    """Random-access reader backed by HTTP range requests."""

    DEFAULT_TIMEOUT = 10.0
    DEFAULT_MAX_RETRIES = 3
    DEFAULT_RETRY_BACKOFF = 0.25
    RETRYABLE_STATUS_CODES = frozenset((408, 429, 500, 502, 503, 504))

    def __init__(
        self,
        url: str,
        timeout: float | None = DEFAULT_TIMEOUT,
        max_retries: int | None = DEFAULT_MAX_RETRIES,
        retry_backoff: float | None = DEFAULT_RETRY_BACKOFF,
        opener: Any = None,
        sleep_func: Callable[[float], object] | None = None,
    ) -> None:
        """Initialise the HTTP-backed reader."""
        if not is_http_url(url):
            raise InvalidSourceError("reader URL must use HTTP or HTTPS and include a host")
        retries = self.DEFAULT_MAX_RETRIES if max_retries is None else int(max_retries)
        if retries < 0:
            raise ValueError("max_retries must be >= 0")
        # urllib converts the request target with str(), which a subclass may override.
        self.url = url if type(url) is str else str.__str__(url)
        # A URL is a label, even if its type also supplies a descriptor.
        self.name = self.url if type(url) is not str and hasattr(type(url), "__index__") else url
        self.timeout = self.DEFAULT_TIMEOUT if timeout is None else float(timeout)
        self.max_retries = retries
        self.retry_backoff = self.DEFAULT_RETRY_BACKOFF if retry_backoff is None else float(retry_backoff)
        self._opener = _build_default_opener() if opener is None else opener
        self._sleep = time.sleep if sleep_func is None else sleep_func
        self._request_origin: tuple[str | None, str | None] = (None, None)
        self._size = _UNKNOWN_SIZE
        self._minimum_size = 0
        self._unsatisfied_offset: int | None = None

    def read(self, offset: int, size: int) -> bytes:
        """Read up to ``size`` bytes from ``offset``."""
        if size <= 0:
            return b""
        data = self._read_range(int(offset), int(size))
        return b"" if data is None else data

    def _read_range(self, start: int, length: int) -> bytes | None:
        """Return the bounded response body or None for an unsatisfied range."""
        end = start + length - 1
        status, headers, data = self._request(
            "GET", headers={"Range": f"bytes={start}-{end}"}, read_size=length, allow_statuses=(416,)
        )
        if status == 206:
            content_range = headers.get("Content-Range")
            if isinstance(self._size, int):
                length = min(length, self._size - start)
            elif self._unsatisfied_offset is not None:
                length = min(length, self._unsatisfied_offset - start)
            declared = _parse_non_negative_int(headers.get("Content-Length"))
            total_size, minimum = _validate_content_range(content_range, start, length, len(data), declared)
            self._record_size(total_size, minimum)
            return data

        if status == 416:
            total_size = _unsatisfied_total(headers.get("Content-Range"))
            known_size = self._size if total_size is None else total_size
            if start < self._minimum_size or (isinstance(known_size, int) and start < known_size):
                raise RemoteSourceError("HTTP 416 contradicts the requested byte range")
            self._record_size(total_size)
            # Without a total, the requested offset still gives an upper bound on the image length.
            if total_size is None and (self._unsatisfied_offset is None or start < self._unsatisfied_offset):
                self._unsatisfied_offset = start
            return None

        if status == 200:
            # Check for a changed length even when the server ignored Range.
            self._record_full_response(headers, length, len(data))
            if start != 0:
                raise RangeNotSupportedError("HTTP server did not honour a byte-range request for {0}".format(self.url))
            return data

        raise RemoteSourceError("unexpected HTTP status {0} for {1}".format(status, self.url))

    def _record_full_response(self, headers: dict[str, str], requested: int = 0, received: int = 0) -> None:
        """Check the length of a 200 response. Both byte counts are zero for HEAD."""
        if received > requested:
            raise RemoteSourceError("HTTP 200 response exceeds the read limit")
        length = _parse_non_negative_int(headers.get("Content-Length"))
        if length is None and received < requested and "Content-Length" not in headers:
            length = received
        minimum = received
        value = headers.get("Content-Range")
        # Some servers include a byte interval on a 200 response. HEAD still needs Content-Length.
        match = _CONTENT_RANGE_RE.match(value) if value else None
        if match is not None and (requested or length is not None):
            first, last, total = _byte_interval(match)
            minimum = last + 1
            if first or minimum < received:
                raise RemoteSourceError("HTTP 200 Content-Range does not describe the image prefix")
            if length is None:
                length = total
            elif total is not None and total != length:
                raise RemoteSourceError("conflicting HTTP image lengths")
        # Older transports can truncate a body at a malformed length such as "+4".
        if received < requested and received < max(self._minimum_size, minimum, length or self.known_size or 0):
            raise RemoteSourceError("incomplete HTTP response body")
        self._record_size(length, minimum)

    def _record_size(self, size: int | None, end: int = 0) -> None:
        """Check a response against the exact image length or the bounds established so far."""
        known = self._size
        if isinstance(known, int):
            # An exact length already satisfies the earlier lower and upper bounds.
            if end > known or (size is not None and size != known):
                raise RemoteSourceError("HTTP image length changed during inspection")
            return
        limit = self._unsatisfied_offset
        if limit is not None and (end > limit or (size is not None and size > limit)):
            raise RemoteSourceError("HTTP response contradicts an earlier HTTP 416")
        if size is not None:
            if end > size or self._minimum_size > size:
                raise RemoteSourceError("HTTP image length changed during inspection")
            self._size = size
        elif end > self._minimum_size:
            self._minimum_size = end

    @property
    def known_size(self) -> int | None:
        """Return the length learned from previous responses without making a request."""
        return self._size if isinstance(self._size, int) else None

    def size(self) -> int | None:
        """Return the total content length when it can be discovered."""
        if self._size is _UNKNOWN_SIZE:
            data = self._read_range(0, 1)
            if self._size is _UNKNOWN_SIZE and data is not None:
                unsupported = (403, 405, 501)
                status, headers, _ = self._request("HEAD", read_size=0, allow_statuses=unsupported)
                if status == 200:
                    self._record_full_response(headers)
                elif status >= 400 and status not in unsupported:
                    raise RemoteSourceError("unable to determine image length: HEAD returned HTTP {0}".format(status))
            if self._size is _UNKNOWN_SIZE:
                self._size = None
        return self._size

    def _request(
        self,
        method: str,
        headers: dict[str, str] | None = None,
        read_size: int | None = None,
        allow_statuses: tuple = (),
    ) -> tuple:
        """Issue an HTTP request with bounded retries."""
        attempts = self.max_retries + 1
        for attempt in range(attempts):
            try:
                request = self._build_request(method, headers=headers)
                try:
                    result = self._read_response(request, read_size, allow_statuses)
                except urllib.error.HTTPError as exc:
                    result = _close_http_error(exc)
                status, response_headers, _ = result
                if status not in self.RETRYABLE_STATUS_CODES or attempt + 1 >= attempts:
                    if response_headers is None:
                        raise RemoteSourceError("unable to read {0}: HTTP {1}".format(self.url, status))
                    return result
                reason = "status={0}".format(status)
            except UnicodeError as exc:
                raise RemoteSourceError("unable to encode request URL: {0}".format(exc)) from exc
            except (
                OSError,
                urllib.error.URLError,
                http_client.HTTPException,
            ) as exc:
                # Backoff cannot make the same invalid request target usable.
                if attempt + 1 >= attempts or isinstance(exc, http_client.InvalidURL):
                    raise RemoteSourceError("unable to read {0}: {1}".format(self.url, _error_text(exc)))
                reason = _error_text(exc)
            # Keep callback errors outside the transport exception handlers.
            self._retry(attempt, reason)
        raise RemoteSourceError("unable to read {0}: no request attempts configured".format(self.url))

    def _read_response(self, request: urllib_request.Request, read_size: int | None, allow_statuses: tuple) -> tuple:
        """Read one bounded response and release it before returning or retrying."""
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code not in allow_statuses:
                raise
            # Treat this error as a response without retaining the request frame through its traceback.
            response = exc.with_traceback(None)
        try:
            status, response_headers = _response_metadata(response)
            response_headers = _response_headers(response_headers) if status in (200, 206, 416) else {}
            if status in (200, 206):
                encoding = response_headers.get("Content-Encoding")
                if encoding and encoding.lower() != "identity":
                    raise RemoteSourceError("unsupported HTTP Content-Encoding for byte ranges")
            data = response.read() if read_size is None else response.read(read_size)
            # A custom response may reuse or release its read buffer on close.
            if isinstance(data, (bytearray, memoryview)):
                data = bytes(data)
        except urllib.error.HTTPError as exc:
            # A deferred HTTP error owns a second body. Release it even if closing the first one fails.
            return _close_http_error(exc)
        finally:
            response.close()
        # A bounded read can return early without raising IncompleteRead.
        if status in (200, 206) and read_size is not None and len(data) < read_size:
            declared = _parse_non_negative_int(response_headers.get("Content-Length"))
            if declared is not None and len(data) < declared:
                raise OSError("incomplete HTTP response body")
        return status, response_headers, data

    def _build_request(self, method: str, headers: dict[str, str] | None = None) -> urllib_request.Request:
        """Build a request with the standard headers we need."""
        base_headers = _REQUEST_HEADERS
        if headers:
            base_headers = {**base_headers, **headers}
        # Let the standard library compute the origin host once for successive ranges of the same URL.
        url = self.url
        previous_url, origin = self._request_origin
        if url is not previous_url:
            origin = None
        request = urllib_request.Request(url, headers=base_headers, method=method, origin_req_host=origin)
        # urlparse strips control characters that Request can retain in the scheme or before the host.
        if request.type not in ("http", "https") or not request.host:
            raise RemoteSourceError("invalid HTTP request URL")
        if origin is None:
            self._request_origin = url, request.origin_req_host
        return request

    def _retry(self, attempt: int, reason: str) -> None:
        """Sleep before the next retry attempt."""
        delay = self.retry_backoff * 2**attempt
        LOG.debug("retrying url=%s attempt=%s reason=%s delay=%s", self.url, attempt + 2, reason, delay)
        if delay > 0:
            self._sleep(delay)


def _close_http_error(exc: urllib.error.HTTPError) -> tuple[int, None, None]:
    """Close the body and mark a raised error with None in place of the response header mapping."""
    exc.close()
    return exc.code, None, None


def _response_metadata(response: Any) -> tuple[int, Any]:
    """Use modern HTTP attributes, retaining method-only custom openers."""
    try:
        return response.status or 200, response.headers
    except AttributeError:
        return response.getcode() or 200, response.info()


def _byte_interval(match: re.Match[str]) -> tuple[int, int, int | None]:
    """Parse the inclusive endpoints and optional total of a byte interval."""
    try:
        first, last, count = match.groups()
        start, end = int(first), int(last)
        total = None if count in (None, "*") else int(count)
    except ValueError as exc:
        raise RemoteSourceError("unusable HTTP Content-Range integer") from exc
    return start, end, total


def _validate_content_range(
    value: Any, offset: int, size: int, received: int, declared: int | None
) -> tuple[int | None, int]:
    """Return the total length, if known, and the minimum length implied by this interval."""
    # A bounded read can hide an oversized body, and a custom opener can return more than it declared.
    if not received or received > size or (declared is not None and declared != received):
        raise RemoteSourceError("HTTP 206 body conflicts with the requested range, Content-Range or Content-Length")
    text = value or ""
    match = _CONTENT_RANGE_RE.match(text)
    if match is None:
        if "/" in text or text.lower().startswith("bytes"):
            raise RemoteSourceError("invalid HTTP 206 Content-Range")
        return None, offset + received
    start, end, total = _byte_interval(match)
    span = end - start + 1
    if (
        start != offset
        or received > span
        or (declared is not None and declared != span)
        or span > size
        or (total is not None and end >= total)
    ):
        raise RemoteSourceError("HTTP Content-Range contradicts the requested byte range")
    # A short read can still establish a lower bound beyond the bytes returned.
    return total, end + 1


def _response_headers(headers: Any) -> dict[str, str]:
    """Snapshot the fields needed for range validation before closing the response."""
    if hasattr(headers, "items"):
        # HTTPMessage exposes repeated fields separately or as a comma-separated value.
        fields = headers.items()
    else:
        # Some custom openers provide only a case-sensitive get method.
        if not hasattr(headers, "get"):
            return {}
        fields = []
        for lower, name in _RESPONSE_FIELDS.items():
            value = headers.get(name)
            if value is not None:
                fields.append((name, value))
            # Check both spellings for conflicts. A case-insensitive lookup may return the same object.
            alternate = headers.get(lower)
            if alternate is not None and alternate is not value:
                fields.append((name, alternate))
    result = {}
    for field, value in fields:
        name = _RESPONSE_FIELDS.get(field.lower())
        if name is None:
            continue
        value = str(value).strip(" \t")
        if "," in value:
            values = {part.strip(" \t") for part in value.split(",")}
            if len(values) != 1:
                raise RemoteSourceError("conflicting HTTP {0} values".format(name))
            value = values.pop()
        if name in result and result[name] != value:
            raise RemoteSourceError("conflicting HTTP {0} values".format(name))
        result[name] = value
    return result


def _parse_non_negative_int(value: str | None) -> int | None:
    """Parse a non-negative integer header value."""
    if not value or not value.isascii() or not value.isdecimal():
        return None
    try:
        return int(value)
    except ValueError as exc:
        raise RemoteSourceError("HTTP length exceeds the integer conversion limit") from exc


def _unsatisfied_total(value: str | None) -> int | None:
    """Return the length advertised by an unsatisfied range response."""
    if not value:
        return None
    match = re.match(r"bytes\s+\*/([0-9]+|\*)\Z", value, re.IGNORECASE)
    if match is None:
        raise RemoteSourceError("invalid HTTP 416 Content-Range")
    return _parse_non_negative_int(match.group(1))


def _error_text(exc: BaseException) -> str:
    """Return a compact textual description for an exception."""
    reason = getattr(exc, "reason", None)
    if reason is not None and reason is not exc:
        return str(reason)
    return str(exc)


def _build_default_opener() -> Any:
    """Build the default opener with an explicit HTTPS context."""

    # Define the subclass on first transport use so local detection keeps urllib.request lazy.
    class RedirectHandler(urllib_request.HTTPRedirectHandler):
        """Keep the standard redirect policy without downloading redirect bodies."""

        def http_error_302(self, req, fp, code, msg, headers):
            """Close the unused body before urllib parses or follows the target."""
            fp.close()
            # urllib drains the body before following a redirect. Give it an empty stream.
            with io.BytesIO() as empty:
                try:
                    return super().http_error_302(req, empty, code, msg, headers)
                except (ValueError, InvalidSourceError) as exc:
                    raise RemoteSourceError(f"unable to follow HTTP redirect: {exc}") from exc

        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            """Validate HTTP ports and preserve HEAD probes on Python 3.11 and 3.12."""
            if not is_http_url(newurl) and newurl.lower().startswith(("http:", "https:")):
                raise ValueError("missing host")
            redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
            redirected.method = req.get_method()
            return redirected

    context = _build_ssl_context()
    return urllib_request.build_opener(RedirectHandler(), urllib_request.HTTPSHandler(context=context))


def _build_ssl_context(environ=None, verify_paths=None, context_factory=None, isfile=None, isdir=None):
    """Build a verified SSL context using configured and system CA bundles."""
    factory = context_factory or ssl.create_default_context
    context = factory()
    cafile, capath = _discover_ca_locations(environ=environ, verify_paths=verify_paths, isfile=isfile, isdir=isdir)
    if cafile is not None or capath is not None:
        context.load_verify_locations(cafile=cafile, capath=capath)
        LOG.debug("using HTTPS trust store cafile=%s capath=%s", cafile, capath)
    return context


def _discover_ca_locations(environ=None, verify_paths=None, isfile=None, isdir=None):
    """Discover CA bundle locations from env vars, OpenSSL defaults, and common paths."""
    if environ is None:
        environment = os.environ
    else:
        environment = environ
    environment_get = getattr(environment, "get")
    defaults = ssl.get_default_verify_paths() if verify_paths is None else verify_paths
    file_exists = os.path.isfile if isfile is None else isfile
    dir_exists = os.path.isdir if isdir is None else isdir
    cafile_candidates = []
    capath_candidates = []
    for env_name in _CA_FILE_ENV_VARS:
        _append_candidate(cafile_candidates, environment_get(env_name))
    for env_name in _CA_DIR_ENV_VARS:
        _append_candidate(capath_candidates, environment_get(env_name))
    _append_candidate(cafile_candidates, getattr(defaults, "cafile", None))
    _append_candidate(capath_candidates, getattr(defaults, "capath", None))
    cafile_candidates.extend(_COMMON_CA_FILES)
    capath_candidates.extend(_COMMON_CA_DIRS)
    cafile = _first_existing_path(cafile_candidates, file_exists)
    capath = _first_existing_path(capath_candidates, dir_exists)
    return cafile, capath


def _append_candidate(candidates: list, value: Any) -> None:
    """Append a non-empty candidate path."""
    if value:
        candidates.append(value)


def _first_existing_path(candidates, exists):
    """Return the first candidate path that exists."""
    for candidate in candidates:
        if exists(candidate):
            return candidate
    return None
