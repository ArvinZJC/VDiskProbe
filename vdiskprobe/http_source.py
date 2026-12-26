# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""HTTP/HTTPS-backed byte source helpers."""

__lazy_modules__ = {"http.client", "ssl", "urllib.request"}

import http.client as http_client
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
    if not isinstance(value, str):
        return False
    try:
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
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
            # URL syntax only; this literal is never used for a network request.
            # noinspection HttpUrlsUsage
            raise InvalidSourceError("reader URL must use http:// or https://")
        retries = self.DEFAULT_MAX_RETRIES if max_retries is None else int(max_retries)
        if retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.url = url
        self.name = url
        self.timeout = self.DEFAULT_TIMEOUT if timeout is None else float(timeout)
        self.max_retries = retries
        self.retry_backoff = self.DEFAULT_RETRY_BACKOFF if retry_backoff is None else float(retry_backoff)
        self._opener = _build_default_opener() if opener is None else opener
        self._sleep = time.sleep if sleep_func is None else sleep_func
        self._size = _UNKNOWN_SIZE
        self._minimum_size = 0
        self._unsatisfied_offset: int | None = None

    def read(self, offset: int, size: int) -> bytes:
        """Read up to ``size`` bytes from ``offset``."""
        if size <= 0:
            return b""
        return self._read_range(int(offset), int(size)) or b""

    def _read_range(self, start: int, length: int) -> bytes | None:
        """Return the bounded response body or None for an unsatisfied range."""
        end = start + int(length) - 1
        status, headers, data = self._request(
            "GET", headers={"Range": "bytes={0}-{1}".format(start, end)}, read_size=length, allow_statuses=(416,)
        )
        content_range = _header_value(headers, "Content-Range")
        if status == 206:
            if isinstance(self._size, int):
                length = min(length, self._size - start)
            elif self._unsatisfied_offset is not None:
                length = min(length, self._unsatisfied_offset - start)
            declared = _parse_non_negative_int(_header_value(headers, "Content-Length"))
            total_size = _validate_content_range(content_range, start, length, len(data), declared)
            self._record_size(total_size, start + len(data) if data else 0)
            return data

        total_size = _content_range_total(content_range)
        if status == 416:
            known_size = self._size if total_size is None else total_size
            if start < self._minimum_size or (isinstance(known_size, int) and start < known_size):
                raise RemoteSourceError("HTTP 416 contradicts the requested byte range")
            self._record_size(total_size)
            # Without a total, the requested offset still gives an upper bound on the image length.
            if total_size is None and (self._unsatisfied_offset is None or start < self._unsatisfied_offset):
                self._unsatisfied_offset = start
            return None

        if status == 200:
            content_length = _parse_non_negative_int(_header_value(headers, "Content-Length"))
            if content_length is None and len(data) < length:
                content_length = len(data)
            if content_length is not None:
                if total_size is not None and total_size != content_length:
                    raise RemoteSourceError("conflicting HTTP image lengths")
                total_size = content_length
            # A changed length is a source failure even when the server ignored Range.
            self._record_size(total_size, len(data))
            if start != 0:
                raise RangeNotSupportedError("HTTP server did not honour a byte-range request for {0}".format(self.url))
            return data

        raise RemoteSourceError("unexpected HTTP status {0} for {1}".format(status, self.url))

    def _record_size(self, size: int | None, end: int = 0) -> None:
        """Validate the total against all received bytes before updating either bound."""
        limit = self._unsatisfied_offset
        if limit is not None and (end > limit or (size is not None and size > limit)):
            raise RemoteSourceError("HTTP response contradicts an earlier HTTP 416")
        minimum = max(self._minimum_size, end)
        total = self._size if size is None else size
        if self._size not in (_UNKNOWN_SIZE, None, total) or (isinstance(total, int) and total < minimum):
            raise RemoteSourceError("HTTP image length changed during inspection")
        self._minimum_size = minimum
        self._size = total

    @property
    def known_size(self) -> int | None:
        """Return the length learned from previous responses without making a request."""
        return self._size if isinstance(self._size, int) else None

    def size(self) -> int | None:
        """Return the total content length when it can be discovered."""
        if self._size is _UNKNOWN_SIZE:
            data = self._read_range(0, 1)
            if self._size is _UNKNOWN_SIZE and data is not None:
                status, headers, _ = self._request("HEAD", read_size=0, allow_statuses=(403, 405, 501))
                if status == 200:
                    self._record_size(_parse_non_negative_int(_header_value(headers, "Content-Length")))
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
            request = self._build_request(method, headers=headers)
            try:
                try:
                    response = self._opener.open(request, timeout=self.timeout)
                except urllib.error.HTTPError as exc:
                    if exc.code not in allow_statuses:
                        raise
                    # Treat this error as a response without retaining the request frame through its traceback.
                    response = exc.with_traceback(None)
                try:
                    status, response_headers = _response_metadata(response)
                    data = response.read() if read_size is None else response.read(read_size)
                finally:
                    response.close()
                # A bounded read can return early without raising IncompleteRead.
                if status in (200, 206) and read_size is not None and len(data) < read_size:
                    declared = _parse_non_negative_int(_header_value(response_headers, "Content-Length"))
                    if declared is not None and len(data) < declared:
                        raise OSError("incomplete HTTP response body")
                if status in self.RETRYABLE_STATUS_CODES and attempt + 1 < attempts:
                    self._retry(attempt, "status={0}".format(status))
                    continue
                return status, response_headers, data
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code in self.RETRYABLE_STATUS_CODES and attempt + 1 < attempts:
                    self._retry(attempt, "status={0}".format(exc.code))
                    continue
                raise RemoteSourceError("unable to read {0}: HTTP {1}".format(self.url, exc.code))
            except UnicodeError as exc:
                raise RemoteSourceError("unable to encode request URL: {0}".format(exc)) from exc
            except (
                OSError,
                urllib.error.URLError,
                http_client.HTTPException,
            ) as exc:
                if attempt + 1 < attempts:
                    self._retry(attempt, _error_text(exc))
                    continue
                raise RemoteSourceError("unable to read {0}: {1}".format(self.url, _error_text(exc)))
        raise RemoteSourceError("unable to read {0}: no request attempts configured".format(self.url))

    def _build_request(self, method: str, headers: dict[str, str] | None = None) -> urllib_request.Request:
        """Build a request with the standard headers we need."""
        base_headers = {"Accept-Encoding": "identity", "User-Agent": "vdiskprobe/{0}".format(__version__)}
        if headers:
            base_headers.update(headers)
        return urllib_request.Request(self.url, headers=base_headers, method=method)

    def _retry(self, attempt: int, reason: str) -> None:
        """Sleep before the next retry attempt."""
        delay = self.retry_backoff * 2**attempt
        LOG.debug("retrying url=%s attempt=%s reason=%s delay=%s", self.url, attempt + 2, reason, delay)
        if delay > 0:
            self._sleep(delay)


def _response_metadata(response: Any) -> tuple[int, Any]:
    """Use modern HTTP attributes, retaining method-only custom openers."""
    if hasattr(response, "status") and hasattr(response, "headers"):
        return response.status or 200, response.headers
    return response.getcode() or 200, response.info()


def _validate_content_range(value: Any, offset: int, size: int, received: int, declared: int | None) -> int | None:
    """Validate the partial response and return its total image length, if known."""
    # A bounded read can hide an oversized body when Content-Range is missing.
    if declared is not None and declared > size:
        raise RemoteSourceError("HTTP Content-Length exceeds the allowed Content-Range")
    match = re.fullmatch(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", str(value).strip(), re.IGNORECASE)
    if match is None:
        if re.match(r"bytes\s+\*/", str(value).strip(), re.IGNORECASE):
            raise RemoteSourceError("HTTP 206 has an unsatisfied Content-Range")
        return _content_range_total(value)
    try:
        start, end = int(match[1]), int(match[2])
        total = None if match[3] == "*" else int(match[3])
    except ValueError as exc:
        raise RemoteSourceError("unusable HTTP Content-Range integer") from exc
    if (
        start != offset
        or end < start
        or received > end - start + 1
        or (declared is not None and declared != end - start + 1)
        or end >= offset + size
        or (total is not None and end >= total)
    ):
        raise RemoteSourceError("HTTP Content-Range contradicts the requested byte range")
    return total


def _header_value(headers: Any, name: str) -> Any:
    """Look up an HTTP header value defensively."""
    if headers is None:
        return None
    getter: Callable[[str], Any] | None = getattr(headers, "get", None)
    if getter is None:
        return None
    value = getter(name)
    if value is not None:
        return value
    return getter(name.lower())


def _parse_non_negative_int(value: Any) -> int | None:
    """Parse a non-negative integer header value."""
    if value in (None, ""):
        return None
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if parsed < 0:
        return None
    return parsed


def _content_range_total(value: Any) -> int | None:
    """Extract the total size from a ``Content-Range`` header."""
    if not value:
        return None
    content_range = str(value)
    if "/" not in content_range:
        return None
    total_text = content_range.rsplit("/", 1)[1]
    return _parse_non_negative_int(total_text)


def _error_text(exc: BaseException) -> str:
    """Return a compact textual description for an exception."""
    reason = getattr(exc, "reason", None)
    if reason is not None and reason is not exc:
        return str(reason)
    return str(exc)


def _build_default_opener() -> Any:
    """Build the default opener with an explicit HTTPS context."""
    context = _build_ssl_context()
    return urllib_request.build_opener(urllib_request.HTTPSHandler(context=context))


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
