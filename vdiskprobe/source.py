# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Byte source adapter abstractions."""

import io
import os
import sys

# Module bindings reduce repeated built-in lookups when probing a reader on a cache miss.
from builtins import callable, getattr, isinstance, len, type
from collections.abc import Callable
from os import SEEK_END
from types import BuiltinMethodType, EllipsisType
from typing import Any
from vdiskprobe.errors import InvalidSourceError, RangeNotSupportedError
from vdiskprobe.http_source import HttpRangeReader

# Negative sizes are invalid, so this key cannot conflict with an actual read.
_INCOMPLETE_READ = -1
_ReadCache = dict[int | tuple[int, int], Any]
_BUFFER_TYPES = (bytearray, memoryview)
_DEFAULT_METHODS = ("read_at", "pread", "read_range")
_UNAVAILABLE_DESCRIPTOR_ERRORS = (TypeError, ValueError, AttributeError)
_MISSING_READ = "reader must support seek()+read(), read(offset, size), read_at(), pread(), or read_range()"


def _find_method(reader: Any, names: tuple[str, ...]) -> Callable[..., Any] | None:
    """Look up a callable using a custom priority order."""
    for name in names:
        if callable(method := getattr(reader, name, None)):
            return method
    return None


class ByteSource:
    """Adapt file-like objects and random-access readers to a common interface.

    Parameters
    ----------
    reader : object
        Underlying reader object.
    name : str, optional
        Friendly source name.
    """

    RANDOM_ACCESS_METHODS = _DEFAULT_METHODS
    CACHEABLE_READ_LIMIT = 64 * 1024

    def __init__(self, reader: Any, name: str | None = None) -> None:
        """Initialise the byte source adapter.

        Parameters
        ----------
        reader : object
            Underlying reader object.
        name : str, optional
            Friendly source name.

        Raises
        ------
        InvalidSourceError
            If the reader does not implement any supported access pattern.
        """
        if reader is None:
            raise InvalidSourceError("reader cannot be None")
        try:
            read = getattr(reader, "read", None)
        except io.UnsupportedOperation:
            # A random-access reader may explicitly disable sequential reads.
            read = None
        if read is None or not callable(read):
            for method_name in self.RANDOM_ACCESS_METHODS:
                if callable(getattr(reader, method_name, None)):
                    break
            else:
                raise InvalidSourceError("reader must provide read(), seek()+read(), or a random-access method")
        # Initialising the fields together lets CPython share dictionary keys even when
        # many adapters are created before any of them is used.
        self._reader = reader
        # A later HTTP response can make a wider prefix probe possible.
        self.http_size_was_unknown = False
        # Retain only the requested range, never the exception or its traceback.
        self.last_refused_range: tuple[int, int] | None = None
        self._pending_cache: _ReadCache | None = None
        # Notify the registry when a longer prefix or a newly known length can resolve an earlier miss.
        self.probe_revision = 0
        # An empty read at offset zero supplies a prefix. A size hint alone does not.
        self._prefix_data = b""
        self._prefix_limit = 0
        # (offset, size) maps to bytes. For short reads at offset zero, size maps to the length alone.
        # An inconclusive HTTP length probe leaves this cache pending until a response supplies the total.
        self._cache: _ReadCache | None = {}
        # A negative size is unprobed. None records an inconclusive probe.
        self._size: int | None = -1
        # Ellipsis marks an untried lookup. None records an unavailable result.
        self._disk_size: int | None | EllipsisType = ...
        self._stat_result: os.stat_result | None | EllipsisType = ...
        if name is None or type(name) is str:
            self.name = name or getattr(reader, "name", None)
        else:
            # Check the underlying text without calling a subclass's truth or comparison methods.
            text = str.__str__(name) if isinstance(name, str) else name
            # A supplied label denotes text even when FileIO could use it as a descriptor.
            if hasattr(type(name), "__index__"):
                name = text
            self.name = name if text else getattr(reader, "name", None)

    def __repr__(self) -> str:
        """Return a debugging representation.

        Returns
        -------
        str
            Debugging representation.
        """
        return "ByteSource(name={0!r})".format(self.name)

    def read(self, offset: int, size: int) -> bytes:
        """Read bytes from the source without changing the caller-visible cursor.

        Parameters
        ----------
        offset : int
            Byte offset to start reading from.
        size : int
            Number of bytes to read.

        Returns
        -------
        bytes
            Byte string containing up to ``size`` bytes.

        Raises
        ------
        ValueError
            If ``offset`` or ``size`` is negative.
        InvalidSourceError
            If no read method is available or the reader returns an invalid cursor position.
        """
        if size <= 0:
            if offset < 0:
                raise ValueError("offset must be >= 0")
            if size < 0:
                raise ValueError("size must be >= 0")
            return b""
        # Disjoint reads go straight to the exact range cache.
        if offset > self._prefix_limit:
            key = offset, size
            cache = self._cache
            if cache is not None and key in cache:
                return cache[key]
        elif not offset:
            if size <= self._prefix_limit:
                return self._prefix_data[:size]
            cache = self._cache
            if cache and size in cache:
                return self._prefix_data[: cache[size]]
            key = size
        elif offset > 0:
            if self._prefix_limit >= (end := offset + size):
                return self._prefix_data[offset:end]
            # A range crossing the prefix boundary can still have an exact match.
            key = offset, size
            cache = self._cache
            if cache is not None and key in cache:
                return cache[key]
        else:
            raise ValueError("offset must be >= 0")
        if cache is None and size <= self.CACHEABLE_READ_LIMIT:
            # A refused range or a direct read on the same HTTP reader may have revealed the length.
            cache = self._pending_cache
            if cache is None or ((total := self._reader.known_size) is not None and self._resolve_prefix(total)):
                return self._prefix_data[offset : offset + size]
            if key in cache:
                return cache[key] if offset else self._prefix_data[: cache[key]]
            # A prefix read checks the length after storing any new bytes. Other reads may confirm EOF.
            if offset:
                cache = self._cache

        # Resolve methods on each miss because a reader can change which interfaces it offers.
        try:
            reader = self._reader
            names = self.RANDOM_ACCESS_METHODS
            # Check the standard names directly to avoid a loop on every stream read.
            if (
                (
                    ((method := getattr(reader, "read_at", None)) is not None and callable(method))
                    or ((method := getattr(reader, "pread", None)) is not None and callable(method))
                    or ((method := getattr(reader, "read_range", None)) is not None and callable(method))
                )
                if names is _DEFAULT_METHODS
                else (method := _find_method(reader, names)) is not None
            ):
                data = method(offset, size)
                if not isinstance(data, bytes):
                    data = _coerce_bytes(data)
            else:
                seek: Callable[..., Any] | None = getattr(reader, "seek", None)
                tell: Callable[[], int | None] | None
                if seek is not None and callable(seek) and (tell := getattr(reader, "tell", None)) is not None:
                    try:
                        position = tell()
                    except TypeError as exc:
                        # Only a disabled tell permits falling back to read(offset, size).
                        if callable(tell) or _has_reader_frame(exc):
                            raise
                        seek = position = None
                else:
                    seek = position = None
                if seek is not None:
                    if position is None or position < 0:
                        raise InvalidSourceError("cannot save the reader's position")
                    try:
                        seek(offset, 0)
                        try:
                            method = reader.read
                        except AttributeError:
                            raise InvalidSourceError("seekable reader must provide read(size)") from None
                        try:
                            data = method(size)
                        except TypeError as exc:
                            # Native stream methods can fail without adding a Python frame.
                            if callable(method) or _has_reader_frame(exc):
                                raise
                            raise InvalidSourceError("seekable reader must provide read(size)") from None
                        # Restoring the cursor can overwrite a borrowed buffer or resize its storage.
                        if not isinstance(data, bytes):
                            data = _coerce_bytes(data)
                    finally:
                        seek(position, 0)
                else:
                    # Python looks up read before evaluating its arguments. The assignment
                    # distinguishes a missing method from a failing call without a second lookup.
                    requested = None
                    try:
                        data = reader.read(offset, requested := size)
                    except AttributeError:
                        if requested is not None:
                            raise
                        raise InvalidSourceError(_MISSING_READ) from None
                    except TypeError as exc:
                        if _has_reader_frame(exc):
                            raise
                        raise InvalidSourceError(_MISSING_READ) from None
                    if not isinstance(data, bytes):
                        data = _coerce_bytes(data)
        except RangeNotSupportedError:
            # A later probe can supply a range that was initially refused.
            self.last_refused_range = (offset, size)
            if self._pending_cache is not None:
                # A server ignoring Range can still reveal the image length.
                cache = self._pending_cache
                self._resolve_prefix()
            if cache is not None and size <= self.CACHEABLE_READ_LIMIT:
                cache[_INCOMPLETE_READ] = 0
            raise

        length = len(data)
        if cache is None:
            cache = self._pending_cache
            if cache is None:
                return data[:size]
            total = reader.known_size
            if total is not None and self._resolve_prefix(total):
                # This request extended past the prefix. Reuse the response if it
                # reached EOF, and always bypass the cache for oversized reads.
                if offset + length < total and size <= self.CACHEABLE_READ_LIMIT:
                    return self._prefix_data[offset:]
                return data[:size]
        if length != size:
            if length > size:
                data = data[:size]
                length = len(data)
            elif offset and size <= self.CACHEABLE_READ_LIMIT:
                cache[_INCOMPLETE_READ] = 0
        if size > self.CACHEABLE_READ_LIMIT:
            return data
        if offset:
            cache[key] = data
            return data
        if length > self._prefix_limit:
            # A longer prefix can complete a previously unavailable header or footer.
            if cache and _INCOMPLETE_READ in cache:
                self.probe_revision += 1
            self._prefix_data = data
            self._prefix_limit = length
        elif not self._prefix_limit and 0 not in cache:
            # A zero-byte request never consults the cache. Reserve its key to distinguish
            # an observed empty prefix from a size hint with no read.
            cache[0] = 0
            self._prefix_data = data
        if length < size:
            cache[key] = length
            cache[_INCOMPLETE_READ] = 0
        if isinstance(reader, HttpRangeReader):
            if self._cache is None:
                # The entire prefix fits because this request exceeded the old prefix length.
                return self._prefix_data if self._resolve_prefix() else data
            self._size = reader.known_size
            if self._size is None:
                self._track_http_length()
                return data
        if self._size == self._prefix_limit:
            self._complete_prefix()
        return data

    def read_probe(self, offset: int, size: int, cached_only: bool = False) -> bytes:
        """Read a probe, reusing a longer cached prefix after a short read.

        Parameters
        ----------
        offset : int
            Starting byte offset.
        size : int
            Maximum number of bytes to return.
        cached_only : bool, optional
            Use only cached bytes, including a partial prefix. Return an empty
            byte string if no bytes are available for the range or if ``size``
            exceeds 64 KiB.

        Returns
        -------
        bytes
            Up to ``size`` bytes from ``offset``. A short read may expose less
            of the image than an earlier probe. For cacheable requests, use
            the longer contiguous slice without making another request.

        Raises
        ------
        ValueError
            If ``offset`` or ``size`` is negative.
        InvalidSourceError
            If no read method is available or the reader returns an invalid cursor position.
        """
        # Check the upper bound first so longer probes fall through immediately.
        # Subclasses may transform the bytes in read() or read_cached().
        if not offset and size <= self._prefix_limit and type(self) is ByteSource and size >= 0:
            return self._prefix_data[:size]
        if not cached_only:
            data = self.read(offset, size)
        else:
            # Only None signals a cache miss. A byte string can define its own truth value.
            data = self.read_cached(offset, size)
            if data is None:
                if offset >= self._prefix_limit:
                    return b""
                data = b""
        # A short read that supplied the cached prefix already has all its bytes.
        if not offset and self._prefix_data is data:
            return data
        if len(data) < size <= self.CACHEABLE_READ_LIMIT and offset + len(data) < len(self._prefix_data):
            if type(self) is ByteSource:
                return self._prefix_data[offset : offset + size]
            # Read the cached part through the same interface so that overrides still apply.
            available = min(size, len(self._prefix_data) - offset)
            if cached_only:
                data = self.read_cached(offset, available)
                return b"" if data is None else data
            return self.read(offset, available)
        return data

    def read_signature(self, size: int) -> bytes:
        """Read a leading signature if it can fit in the known image length.

        Parameters
        ----------
        size : int
            Number of bytes needed to identify the format.

        Returns
        -------
        bytes
            Up to ``size`` leading bytes. A match requires all ``size`` bytes.
            Skip the request when the known image length is too small,
            without starting length discovery.

        Raises
        ------
        ValueError
            If ``size`` is negative.
        InvalidSourceError
            If no read method is available or the reader returns an invalid cursor position.
        """
        if size > self._prefix_limit:
            total = self._reader.known_size if isinstance(self._reader, HttpRangeReader) else self._size
            if total is not None and total != -1 and total < size:
                return b""
        elif size >= 0 and type(self) is ByteSource:
            return self._prefix_data[:size]
        return self.read(0, size)

    def read_cached(self, offset: int, size: int) -> bytes | None:
        """Return what a read can supply from the cache without issuing a request.

        Parameters
        ----------
        offset : int
            Starting byte offset.
        size : int
            Number of bytes to read.

        Returns
        -------
        bytes or None
            Cached bytes, possibly empty, or ``None`` if the read would require I/O.

        Raises
        ------
        ValueError
            If ``offset`` or ``size`` is negative.
        """
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be >= 0")
        if not size:
            return b""
        if size > self.CACHEABLE_READ_LIMIT:
            return None
        end = offset + size
        if end <= self._prefix_limit:
            return self._prefix_data[offset:end]
        cache = self._cache
        if cache is None:
            cache = self._pending_cache
            if cache is None or self._resolve_prefix():
                return self._prefix_data[offset:end]
        if offset:
            return cache.get((offset, size))
        if size in cache:
            return self._prefix_data[: cache[size]]
        return None

    def _track_http_length(self) -> None:
        """Watch for a late length even when size discovery preceded the first prefix read."""
        self.http_size_was_unknown = True
        self._pending_cache = self._cache
        self._cache = None

    def _resolve_prefix(self, total: int | None = None) -> bool:
        """Resolve a pending HTTP length and check whether the prefix covers the image."""
        if total is None:
            total = self._reader.known_size
            if total is None:
                return False
        # A late HTTP length can locate a footer even when the prefix did not grow.
        self.probe_revision += 1
        self._cache = self._pending_cache
        self._pending_cache = None
        self._size = total
        return total == self._prefix_limit and self._complete_prefix()

    def _complete_prefix(self) -> bool:
        """Serve cacheable reads from the prefix once it reaches the known length."""
        # A zero length alone is not evidence that we have read the prefix.
        if not self._prefix_limit and self._cache is not None and 0 not in self._cache:
            return False
        self._cache = None
        # Slicing clips reads at EOF. Larger requests must still bypass the cache.
        self._prefix_limit = self.CACHEABLE_READ_LIMIT
        return True

    def get_size(self) -> int | None:
        """Return the total source size when discoverable.

        Returns
        -------
        object
            ``int`` byte size or ``None`` when unknown.
        """
        size = self._size
        if size == -1:
            size = self._discover_size()
            self._size = size
            if size is None:
                if isinstance(self._reader, HttpRangeReader):
                    self._track_http_length()
            elif size == self._prefix_limit:
                # Confirming EOF can satisfy a refused probe without extending the prefix.
                if self._complete_prefix() and self.last_refused_range is not None:
                    self.probe_revision += 1
        elif size is None and isinstance(self._reader, HttpRangeReader):
            # The HTTP reader caches discovery, including an unknown result.
            size = self._reader.size()
            if size is not None:
                self._resolve_prefix(size)
        return size

    def get_disk_size(self) -> int | None:
        """Return the host disk allocation when discoverable.

        Returns
        -------
        object
            ``int`` byte size or ``None`` when discovery is not possible.
        """
        size = self._disk_size
        if isinstance(size, EllipsisType):
            size = self._discover_disk_size()
            self._disk_size = size
        return size

    def _discover_size(self) -> int | None:
        """Discover the total source size.

        Returns
        -------
        object
            ``int`` byte size or ``None`` when discovery is not possible.
        """
        reader = self._reader
        for name in ("size", "length"):
            candidate = getattr(reader, name, None)
            if candidate is None:
                continue
            if callable(candidate):
                # mmap.size() reports the backing file's length and can fail for anonymous maps.
                # Match the bound method so a subclass can still supply its own size hint.
                if type(candidate) is BuiltinMethodType:
                    map_type = getattr(sys.modules.get("mmap"), "mmap", None)
                    if type(reader) is map_type or (
                        map_type is not None
                        and issubclass(type(reader), map_type)
                        and candidate == map_type.size.__get__(reader)
                    ):
                        return len(reader)
                try:
                    candidate = candidate()
                except TypeError:
                    # HttpRangeReader.size takes no arguments. Propagate errors from its opener or retry callback.
                    if not isinstance(reader, HttpRangeReader):
                        continue
                    raise
                if candidate is None:
                    continue
            length = candidate if type(candidate) is int else int(str(candidate))
            if length >= 0:
                return length
        # Avoid a TypeError on plain BytesIO streams. Subclasses can implement __len__.
        if type(reader) is io.BytesIO:
            # The built-in fileno always raises UnsupportedOperation. Honour instance overrides.
            attributes = getattr(reader, "__dict__", None)
            if attributes is not None and "fileno" not in attributes:
                self._stat_result = None
        else:
            try:
                return len(reader)
            except (AttributeError, TypeError):
                pass
        stat_result = self._file_stat()
        if stat_result is not None:
            return int(stat_result.st_size)

        seek: Callable[..., Any] | None = getattr(reader, "seek", None)
        if not callable(seek):
            return None
        tell: Callable[..., Any] | None = getattr(reader, "tell", None)
        if not callable(tell):
            return None

        position = None
        try:
            start = tell()
            if start is None or start < 0:
                return None
            position = start
            seek(0, SEEK_END)
            length = int(tell())
            return length if length >= 0 else None
        except (IOError, OSError, TypeError, ValueError):
            return None
        finally:
            if position is not None:
                try:
                    seek(position, 0)
                except (IOError, OSError, TypeError, ValueError):
                    pass

    def _discover_disk_size(self) -> int | None:
        """Discover the host disk allocation.

        Returns
        -------
        object
            ``int`` allocated byte size, or ``None`` when allocation cannot
            be inspected.
        """
        stat_result = self._file_stat()
        if stat_result is None:
            return None
        blocks = getattr(stat_result, "st_blocks", None)
        if blocks is not None:
            return int(blocks) * 512
        return int(stat_result.st_size)

    def _file_stat(self) -> os.stat_result | None:
        """Reuse a successful file status lookup for length and allocation."""
        result = self._stat_result
        if result is ...:
            # A lazy wrapper can fail when we look up fileno, before we call it.
            try:
                fileno: Callable[[], int] | None = getattr(self._reader, "fileno", None)
            except OSError as exc:
                fileno = self._retry_fileno(exc)
                retry = False
            else:
                if fileno is None:
                    return None
                retry = True
            if fileno is None or not callable(fileno):
                self._stat_result = None
                return None
            # Before the first seek/read, pending writes can make fstat report a stale length.
            # A refused first request leaves only a marker, with no bytes read.
            cache = self._cache
            if (
                not self._prefix_limit
                and cache is not None
                and (not cache or len(cache) == 1 and _INCOMPLETE_READ in cache)
            ):
                mode = getattr(self._reader, "mode", None)
                if isinstance(mode, str) and "+" in mode:
                    flush = getattr(self._reader, "flush", None)
                    if callable(flush):
                        flush()
            # Looking up fileno, calling it and reading the file status share one retry.
            while True:
                try:
                    result = os.fstat(fileno())
                except _UNAVAILABLE_DESCRIPTOR_ERRORS:
                    # A wrapper can delegate fileno() to a stream that lacks the method.
                    # io.UnsupportedOperation is also a ValueError.
                    result = None
                except OSError:
                    if retry:
                        retry = False
                        continue
                    result = None
                self._stat_result = result
                break
        return result

    def _retry_fileno(self, error: OSError) -> Any:
        """Retry a failed descriptor lookup unless the stream explicitly has no descriptor."""
        if isinstance(error, io.UnsupportedOperation):
            return None
        try:
            return getattr(self._reader, "fileno", None)
        except OSError:
            return None


def _coerce_bytes(data: Any) -> bytes:
    """Convert non-bytes reader results to bytes at the input boundary.

    Parameters
    ----------
    data : object
        Byte container, text with a Latin-1 byte mapping, or a provider.

    Returns
    -------
    bytes
        Normalised payload; ``None`` denotes an empty read.
    """
    if data is None:
        return b""
    if isinstance(data, str):
        return data.encode("latin-1")
    if isinstance(data, _BUFFER_TYPES):
        return bytes(data)
    for name in ("tobytes", "tostring"):
        method: Callable[..., Any] | None = getattr(data, name, None)
        if method is not None:
            result = method()
            return result.encode("latin-1") if isinstance(result, str) else bytes(result)
    return str(data).encode("latin-1")


def _has_reader_frame(exc: TypeError) -> bool:
    """A TypeError from inside a Python reader has a frame beyond the call site."""
    return exc.__traceback__ is not None and exc.__traceback__.tb_next is not None
