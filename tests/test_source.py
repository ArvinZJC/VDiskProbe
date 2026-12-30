# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Reader dispatch, conversion, caching and resource contracts."""

import io
import mmap
import os
import tarfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from tests._helpers import CountingReader, ValueReader
from vdiskprobe import detect
from vdiskprobe.errors import InvalidSourceError, RangeNotSupportedError
from vdiskprobe.source import ByteSource


@pytest.mark.parametrize(
    "value, expected",
    [(None, b""), (b"abc", b"abc"), (bytearray(b"abc"), b"abc"), (memoryview(b"abc"), b"abc"), ("\xff", b"\xff")],
)
def test_reader_conversion(value, expected):
    assert ByteSource(ValueReader(value)).read(0, 3) == expected


def test_provider_conversion_and_textual_fallback():
    class Fallback:
        def __str__(self):
            return "fallback"

    for method in ("tobytes", "tostring"):
        for payload in (b"abc", "abc", bytearray(b"abc"), memoryview(b"abc")):
            value = SimpleNamespace(**{method: lambda: payload})
            result = ByteSource(ValueReader(value)).read(0, 3)
            assert isinstance(result, bytes)
            assert result == b"abc"
    assert ByteSource(ValueReader(Fallback())).read(0, 8) == b"fallback"
    with pytest.raises(UnicodeEncodeError):
        ByteSource(ValueReader("\u20ac")).read(0, 1)


@pytest.mark.parametrize("method", ["read_at", "pread", "read_range", "read"])
def test_random_access_methods(method):
    calls = []

    def read(offset, size):
        calls.append((offset, size))
        return b"abcdef"[offset : offset + size]

    source = ByteSource(SimpleNamespace(**{method: read}))
    assert source.read(1, 3) == b"bcd"
    assert calls == [(1, 3)]


@pytest.mark.parametrize("missing", [None, -1])
def test_unknown_cursor_does_not_move_on_size_probe_or_read(missing):
    stream = io.BytesIO(b"abcd")
    stream.seek(1)
    source = ByteSource(SimpleNamespace(read=stream.read, seek=stream.seek, tell=lambda: missing))
    assert source.get_size() is None
    assert stream.tell() == 1
    with pytest.raises(InvalidSourceError):
        source.read(0, 2)
    assert stream.tell() == 1


def test_mapped_window_ends_at_the_vhd_footer(tmp_path):
    """Locate a trailing VHD footer relative to the mapped bytes."""

    class NamedMap(mmap.mmap):
        name = "disk.vhd"

    image = (b"\0" * 512 + b"conectix").ljust(1024, b"\0")
    path = tmp_path / "container"
    path.write_bytes(image + b"\0" * 4096)
    with path.open("rb") as stream:
        for map_type in (mmap.mmap, NamedMap):
            with map_type(stream.fileno(), len(image), access=mmap.ACCESS_READ) as reader:
                reader.seek(7)
                info = detect(reader)
                assert (info.format, info.file_size, reader.tell()) == ("vpc", len(image), 7)


def test_anonymous_mapping_length():
    """A memory map can have a length even without a backing file."""
    with mmap.mmap(-1, 513) as reader:
        info = detect(reader)
        assert (info.format, info.file_size, info.virtual_size) == ("raw", 513, 1024)


def test_native_size_hint():
    """A native size method on a custom reader still takes precedence."""

    class Reader(mmap.mmap):
        size = mmap.mmap.tell

    with Reader(-1, 5) as reader:
        reader.seek(3)
        assert ByteSource(reader).get_size() == 3


def test_bytesio_subclass_length_precedes_seeking():
    """A stream can supply a logical length or decline the length probe."""

    class LogicalStream(io.BytesIO):
        def __len__(self):
            return 42

    class UnsizedStream(io.BytesIO):
        def __len__(self):
            raise TypeError("unknown length")

    for stream, expected in ((LogicalStream, 42), (UnsizedStream, 3), (io.BytesIO, 3)):
        reader = stream(b"abc")
        reader.seek(1)
        assert ByteSource(reader).get_size() == expected
        assert reader.tell() == 1


@pytest.mark.parametrize("allocation_first", [False, True])
def test_bytesio_instance_can_supply_a_file_descriptor(tmp_path, allocation_first):
    """The built-in fileno is unsupported, but readers can override it per instance."""
    path = tmp_path / "image"
    path.write_bytes(b"abc")
    with path.open("rb") as stream:
        reader = io.BytesIO(b"abc")
        setattr(reader, "fileno", stream.fileno)
        source = ByteSource(reader)
        stat = os.fstat(stream.fileno())
        expected = stat.st_blocks * 512 if hasattr(stat, "st_blocks") else stat.st_size
        if allocation_first:
            assert source.get_disk_size() == expected
        assert source.get_size() == 3
        assert source.get_disk_size() == expected


def test_negative_end_position_is_not_an_image_length():
    class UnknownEnd(io.BytesIO):
        def tell(self):
            position = super().tell()
            return -1 if position == 4 else position

    reader = UnknownEnd(b"abcd")
    reader.seek(1)
    assert ByteSource(reader).get_size() is None
    assert reader.tell() == 1


@pytest.mark.parametrize("failure, expected", [(io.UnsupportedOperation, 1), (AttributeError, 1), (OSError, 2)])
@pytest.mark.parametrize("allocation_first", [False, True])
def test_size_probes_share_unsupported_fileno_but_retry_io_failures(failure, expected, allocation_first):
    class Probe(io.BytesIO):
        calls = 0

        def fileno(self):
            self.calls += 1
            raise failure("no descriptor")

    reader = Probe(b"abcd")
    source = ByteSource(reader)
    if allocation_first:
        assert source.get_disk_size() is None
    assert source.get_size() == 4
    assert source.get_disk_size() is None
    assert reader.calls == expected


def test_detect_archive_member_without_a_file_descriptor():
    """A buffered tar member can seek even though the underlying stream lacks fileno()."""
    with io.BytesIO() as data:
        entry = tarfile.TarInfo("disk.qcow2")
        header = b"QFI\xfb\0\0\0\3"
        entry.size = len(header)
        with tarfile.open(fileobj=data, mode="w") as archive:
            archive.addfile(entry, io.BytesIO(header))
        data.seek(0)
        with tarfile.open(fileobj=data) as archive:
            member = archive.extractfile(entry.name)
            assert member is not None
            with member:
                member.seek(3)
                info = detect(member)
                assert (info.format, info.file_size, info.disk_size) == ("qcow2", len(header), None)
                assert member.tell() == 3


@pytest.mark.parametrize("failure, attempts", [(io.UnsupportedOperation, 1), (OSError, 2), (None, 2)])
@pytest.mark.parametrize("allocation_first", [False, True])
def test_unavailable_fileno_property_allows_seeking(failure, attempts, allocation_first):
    """A wrapper may raise when looking up the method, before it can be called."""

    class Wrapper:
        def __init__(self, inner):
            self.read, self.tell, self.seek = inner.read, inner.tell, inner.seek
            self.calls = 0

        @property
        def fileno(self):
            self.calls += 1
            if failure is None:
                if self.calls == 1:
                    raise OSError("temporary failure")
                return None
            raise failure("no descriptor")

    with io.BytesIO(b"QFI\xfb\0\0\0\3") as stream:
        stream.seek(3)
        reader = Wrapper(stream)
        source = ByteSource(reader)
        if allocation_first:
            assert source.get_disk_size() is None
        info = detect(source)
        assert (info.format, info.file_size, info.disk_size) == ("qcow2", 8, None)
        assert (stream.tell(), reader.calls) == (3, attempts)


def test_descriptor_lookup_and_call_share_one_retry(tmp_path):
    """An I/O failure during lookup uses one of the two attempts."""

    class Wrapper:
        def __init__(self, inner, response):
            self.read = inner.read
            self.calls = 0
            self.descriptor = Mock(side_effect=[response])

        @property
        def fileno(self):
            self.calls += 1
            if self.calls == 1:
                raise OSError("temporary failure")
            return self.descriptor

    path = tmp_path / "disk"
    path.write_bytes(b"abcd")
    with path.open("rb") as stream:
        for outcome in (stream.fileno(), OSError("still unavailable")):
            reader = Wrapper(stream, outcome)
            source = ByteSource(reader)
            expected = 4 if isinstance(outcome, int) else None
            assert source.get_size() == expected
            assert (source.get_disk_size() is None) == (expected is None)
            assert (reader.calls, reader.descriptor.call_count) == (2, 1)


def test_noncallable_fileno_does_not_trigger_a_flush():
    """Skip file status lookup when an adapter exposes a number instead of a method."""
    with io.BytesIO(b"abcd") as stream:
        reader = SimpleNamespace(
            mode="r+b", fileno=-1, read=stream.read, seek=stream.seek, tell=stream.tell, flush=Mock()
        )
        source = ByteSource(reader)
        assert source.get_size() == 4
        assert source.get_disk_size() is None
        reader.flush.assert_not_called()


def test_noncallable_attributes_do_not_hide_reader_methods():
    """A counter or disabled method is not a supported access pattern."""
    reader = SimpleNamespace(read_at=10, pread=lambda o, s: b"xyz"[o : o + s], read=lambda o, s: b"abc"[o : o + s])
    source = ByteSource(reader)
    assert source.read(0, 2) == b"xy"
    del reader.pread
    reader.seek = reader.tell = None
    assert source.read(2, 1) == b"c"
    reader.read = None
    with pytest.raises(InvalidSourceError):
        ByteSource(reader)
    del reader.read
    with pytest.raises(InvalidSourceError):
        source.read(3, 1)


def test_method_order_changes_only_affect_misses():
    """Custom adapters can change priority or fall back to the stream between reads."""

    class Adapter(ByteSource):
        RANDOM_ACCESS_METHODS = ("custom", "pread")

    stream = io.BytesIO(b"abcdef")
    stream.seek(5)
    reader = SimpleNamespace(
        seek=stream.seek,
        tell=stream.tell,
        read=stream.read,
        custom=None,
        pread=lambda *_: b"p",
        read_at=lambda *_: b"a",
    )
    source = Adapter(reader)
    assert source.read(1, 1) == b"p"
    reader.custom = lambda *_: b"c"
    assert source.read(1, 1) == b"p"
    assert source.read(2, 1) == b"c"
    source.RANDOM_ACCESS_METHODS = ()
    assert source.read(3, 1) == b"d"
    source.RANDOM_ACCESS_METHODS = ByteSource.RANDOM_ACCESS_METHODS
    assert source.read(4, 1) == b"a"
    assert stream.tell() == 5


def test_stream_fallback_after_range_methods_are_disabled():
    stream = io.BytesIO(b"abcdef")
    stream.seek(4)
    reader = SimpleNamespace(seek=stream.seek, tell=stream.tell, read=stream.read, pread=0, read_range=False)
    source = ByteSource(reader)
    assert source.read(0, 1) == b"a"
    reader.read_range = lambda *_: b"x"
    assert source.read(1, 1) == b"x"
    reader.pread = lambda *_: b"y"
    assert source.read(2, 1) == b"y"
    assert stream.tell() == 4


def test_disabled_tell_and_native_tell_failure():
    reader = SimpleNamespace(read=lambda o, s: b"abc"[o : o + s], seek=Mock(), tell=0)
    source = ByteSource(reader)
    assert source.read(1, 1) == b"b"
    reader.tell = len
    with pytest.raises(TypeError):
        source.read(2, 1)
    reader.seek.assert_not_called()
    assert source.read_cached(2, 1) is None


def test_incomplete_seek_interface_cannot_break_size_discovery():
    """A random-access reader needs neither a cursor nor a seek method."""

    def unavailable(*_args):
        raise RuntimeError("no stream position")

    for seek, tell in ((None, unavailable), (unavailable, None)):
        reader = SimpleNamespace(read=lambda o, s: b"QFI\xfb\0\0\0\3"[o : o + s], seek=seek, tell=tell)
        info = detect(reader)
        assert info.format == "qcow2"
        assert info.file_size is None


@pytest.mark.parametrize("disabled", [False, True])
def test_unavailable_stream_read_restores_cursor_and_can_recover(disabled):
    stream = io.BytesIO(b"abc")
    stream.seek(2)
    reader = SimpleNamespace(seek=stream.seek, tell=stream.tell, read=stream.read)
    source = ByteSource(reader)
    assert source.read(0, 1) == b"a"
    if disabled:
        reader.read = None
    else:
        del reader.read
    with pytest.raises(InvalidSourceError):
        source.read(1, 1)
    assert stream.tell() == 2
    reader.read = stream.read
    assert source.read(1, 1) == b"b"
    assert stream.tell() == 2


@pytest.mark.parametrize("seekable", [False, True])
@pytest.mark.parametrize("error", [AttributeError, TypeError])
def test_reader_removing_its_own_method_preserves_backend_error(seekable, error):
    """Inspecting read again after failure would misclassify a backend exception."""
    stream = io.BytesIO(b"abc")
    stream.seek(2)
    reader = SimpleNamespace()

    def fail(*_args):
        del reader.read
        raise error("backend stopped")

    reader.read = fail
    if seekable:
        reader.seek, reader.tell = stream.seek, stream.tell
    source = ByteSource(reader)
    with pytest.raises(error, match="backend stopped"):
        source.read(0, 1)
    assert stream.tell() == 2
    with pytest.raises(InvalidSourceError):
        source.read(0, 1)
    assert stream.tell() == 2


@pytest.mark.parametrize("seekable", [False, True])
def test_failed_read_lookup_is_not_repeated(seekable):
    """A forwarding reader can expose a method only on its first lookup."""
    stream = io.BytesIO(b"abc")
    stream.seek(2)

    class Reader:
        calls = 0

        @property
        def read(self):
            self.calls += 1
            if self.calls == 1:
                return stream.read if seekable else lambda offset, size: b"abc"[offset : offset + size]
            if self.calls == 2:
                raise AttributeError("read")
            raise AssertionError("read resolved twice after disappearing")

        if seekable:
            seek = stream.seek
            tell = stream.tell

    class Proxy:
        def __getattr__(self, name):
            return getattr(reader, name)

    for forwarded in (False, True):
        reader = Reader()
        source = ByteSource(Proxy() if forwarded else reader)
        with pytest.raises(InvalidSourceError):
            source.read(0, 1)
        assert reader.calls == 2
        assert stream.tell() == 2


def test_stream_read_disables_itself_during_a_call():
    """A failed callable need not remain callable after the failure."""
    stream = io.BytesIO(b"abc")
    stream.seek(2)

    class Once:
        def __call__(self, _size):
            del Once.__call__
            raise TypeError("backend stopped")

    source = ByteSource(SimpleNamespace(seek=stream.seek, tell=stream.tell, read=Once()))
    with pytest.raises(TypeError, match="backend stopped"):
        source.read(0, 1)
    assert stream.tell() == 2
    with pytest.raises(InvalidSourceError):
        source.read(0, 1)
    assert stream.tell() == 2


def test_seekable_native_read_error_propagates():
    """A TypeError raised by a native callable is still a backend failure."""
    stream = io.BytesIO(b"abc")
    stream.seek(2)
    reader = SimpleNamespace(seek=stream.seek, tell=stream.tell, read=len)
    with pytest.raises(TypeError):
        ByteSource(reader).read(0, 1)
    assert stream.tell() == 2


def test_reader_type_error_is_not_a_missing_method():
    def fail(_offset, _size):
        raise TypeError("backend failure")

    reader = SimpleNamespace(read_at=fail, read=lambda o, s: b"abc"[o : o + s])
    with pytest.raises(TypeError, match="backend failure"):
        ByteSource(reader).read(0, 2)


@pytest.mark.parametrize("error", [TypeError, AttributeError])
def test_offset_read_preserves_backend_errors(error):
    """Distinguish failures in a reader from a missing or incompatible method."""

    def read(_offset, _size):
        raise error("invalid backend buffer")

    with pytest.raises(error, match="invalid backend buffer"):
        detect(SimpleNamespace(read=read))


def test_negative_reader_size_cannot_mask_a_valid_length():
    reader = SimpleNamespace(read=lambda o, s: b"KDMV"[o : o + s], size=-1, length=4)
    assert detect(reader).file_size == 4
    del reader.length
    assert detect(reader).file_size is None


def test_dispatch_precedence():
    reader = SimpleNamespace(
        read_at=lambda o, s: b"a", pread=lambda o, s: b"b", read_range=lambda o, s: b"c", read=lambda *a: b"d"
    )
    assert ByteSource(reader).read(0, 1) == b"a"
    del reader.read_at
    assert ByteSource(reader).read(0, 1) == b"b"
    del reader.pread
    assert ByteSource(reader).read(0, 1) == b"c"
    stream = io.BytesIO(b"abcdef")
    stream.seek(2)
    assert ByteSource(stream).read(0, 3) == b"abc"
    assert stream.tell() == 2
    assert not stream.closed


@pytest.mark.parametrize("as_view", [False, True])
def test_seek_back_cannot_overwrite_borrowed_bytes(as_view):
    """Seek can repopulate the buffer returned by read."""
    header = b"QFI\xfb\0\0\0\3"

    stream = io.BytesIO(header)
    buffer = bytearray()

    def read(size):
        buffer[:] = stream.read(size)
        return memoryview(buffer) if as_view else buffer

    def seek(offset, whence):
        buffer[:] = b"\0" * len(buffer)
        return stream.seek(offset, whence)

    stream.seek(3)
    source = ByteSource(SimpleNamespace(read=read, seek=seek, tell=stream.tell))
    assert detect(source).format == "qcow2"
    assert source.read(0, len(header)) == header
    assert stream.tell() == 3
    assert not stream.closed


def test_conversion_error_restores_cursor_without_caching():
    stream = io.BytesIO(b"abcdef")

    def bad_read(size):
        stream.read(size)
        return "\u20ac"

    stream.seek(4)
    reader = SimpleNamespace(read=bad_read, seek=stream.seek, tell=stream.tell)
    source = ByteSource(reader)
    with pytest.raises(UnicodeEncodeError):
        source.read(0, 2)
    assert stream.tell() == 4
    reader.read = stream.read
    assert source.read(0, 2) == b"ab"
    assert stream.tell() == 4


def test_random_access_avoids_disabled_stream_interface():
    class Reader:
        @property
        def read(self):
            raise io.UnsupportedOperation("sequential reader disabled")

        @staticmethod
        def read_at(offset, size):
            return b"KDMV"[offset : offset + size]

    assert detect(Reader()).format == "vmdk"


def test_seek_resolves_position_method_once():
    stream = io.BytesIO(b"abc")

    class Reader:
        read = stream.read
        seek = stream.seek
        lookups = 0

        @property
        def tell(self):
            self.lookups += 1
            return stream.tell

    reader = Reader()
    assert ByteSource(reader).read(0, 2) == b"ab"
    assert reader.lookups == 1


def test_read_failure_restores_cursor():
    class Broken(io.BytesIO):
        def read(self, size=-1):
            raise OSError("broken")

    reader = Broken(b"abcdef")
    reader.seek(3)
    with pytest.raises(OSError, match="broken"):
        ByteSource(reader).read(0, 2)
    assert reader.tell() == 3
    assert not reader.closed


def test_cache_prefix_growth_and_failure():
    reader = CountingReader(b"abcdef")
    source = ByteSource(reader)
    assert source.read(0, 3) == b"abc"
    assert source.read(1, 2) == b"bc"
    reader.fail_next = True
    with pytest.raises(OSError):
        source.read(0, 6)
    assert source.read(0, 3) == b"abc"
    assert reader.requests == [(0, 3), (0, 6)]
    assert source.read(0, 6) == b"abcdef"
    assert source.read(2, 3) == b"cde"
    assert len(reader.requests) == 3


def test_cached_complete_source():
    reader = CountingReader(b"abc")
    source = ByteSource(reader)
    assert source.read(0, 8) == b"abc"
    assert source.get_size() == 3
    assert source.read(0, 1024) == b"abc"
    assert source.read(2, 512) == b"c"
    assert source.read(1, 65536) == b"bc"
    assert source.read(65536, 1) == b""
    assert reader.requests == [(0, 8)]


@pytest.mark.parametrize("offset, size", [(0, 65537), (16, 1)])
@pytest.mark.parametrize("probe_first", [True, False])
def test_zero_length_hint_needs_a_prefix_read(offset, size, probe_first):
    """A zero size hint alone must not turn unrelated reads into evidence of an empty prefix."""
    data = b"QFI\xfb\0\0\0\3"
    source = ByteSource(SimpleNamespace(size=0, read=lambda o, s: data[o : o + s]))
    if probe_first:
        assert source.get_size() == 0
    assert source.read(offset, size) == data[offset : offset + size]
    assert source.get_size() == 0
    assert detect(source).format == "qcow2"


def test_exact_ranges_remain_cached_as_the_prefix_grows():
    """A range can move from beyond the prefix to its boundary, then overlap it."""
    stream = io.BytesIO(b"abcdef")
    stream.seek(5)
    reader = SimpleNamespace(read=Mock(wraps=stream.read), seek=stream.seek, tell=stream.tell)
    source = ByteSource(reader)
    assert source.read(2, 3) == b"cde"
    for size in (2, 4):
        assert source.read(0, size) == b"abcdef"[:size]
        assert source.read_cached(2, 3) == source.read(2, 3) == b"cde"
        assert stream.tell() == 5
    assert reader.read.call_count == 3


def test_empty_read_does_not_replace_a_longer_prefix():
    reader = SimpleNamespace(read_at=Mock(side_effect=[b"abc", b""]))
    source = ByteSource(reader)
    assert source.read(0, 3) == b"abc"
    assert source.read(0, 9) == b""
    assert source.read_cached(0, 3) == source.read(0, 3) == b"abc"
    assert source.read_cached(0, 9) == source.read(0, 9) == b""
    assert reader.read_at.call_count == 2


def test_known_empty_source_needs_one_prefix_read():
    reader = CountingReader(b"")
    source = ByteSource(reader)
    assert source.get_size() == 0
    assert source.read_cached(0, 7) is None
    assert source.read(0, 7) == b""
    assert source.read_cached(4, 1) == source.read(4, 1) == b""
    assert reader.requests == [(0, 7)]


def test_short_exact_and_large_read_cache():
    reader = CountingReader(b"abc")
    source = ByteSource(reader)
    assert source.read(0, 6) == b"abc"
    assert source.read(1, 4) == b"bc"
    assert reader.requests == [(0, 6), (1, 4)]
    reader = CountingReader(b"a" * 70000)
    source = ByteSource(reader)
    assert source.read(10, 3) == source.read(10, 3) == b"aaa"
    assert reader.requests == [(10, 3)]
    source.read(0, 65537)
    source.read(0, 65537)
    assert len(reader.requests) == 3


def test_invalid_readers_and_sizes():
    for reader in (None, object()):
        with pytest.raises(InvalidSourceError):
            ByteSource(reader)
    source = ByteSource(ValueReader(b"abcdef"))
    for offset, size in ((-1, 1), (-1, 0), (0, -1)):
        with pytest.raises(ValueError):
            source.read(offset, size)
    assert source.read(0, 0) == b""
    assert source.read(0, 2) == b"ab"
    assert "ByteSource" in repr(source)
    with pytest.raises(InvalidSourceError):
        ByteSource(SimpleNamespace(read=lambda n: b"x")).read(0, 1)


@pytest.mark.parametrize("attribute", ["size", "length"])
@pytest.mark.parametrize("callable_value", [True, False])
def test_size_attributes(attribute, callable_value):
    value = lambda: 2**40
    reader = SimpleNamespace(read=lambda o, s: b"", **{attribute: value if callable_value else 2**40})
    assert ByteSource(reader).get_size() == 2**40


def test_size_fallbacks_and_unknown_cache():
    class Sized(ValueReader):
        def __len__(self):
            return 42

    assert ByteSource(Sized(b"")).get_size() == 42
    reader = io.BytesIO(b"abcdef")
    reader.seek(2)
    assert ByteSource(reader).get_size() == 6
    assert reader.tell() == 2
    calls = []
    reader = SimpleNamespace(read=lambda o, s: b"", size=lambda: calls.append(1))
    source = ByteSource(reader)
    assert source.get_size() is source.get_size() is None
    assert calls == [1]
    assert source.get_disk_size() is None
    reader = SimpleNamespace(read=lambda o, s: b"", size=None, length=7)
    assert ByteSource(reader).get_size() == 7


@pytest.mark.parametrize("first", [None, "get_size", "get_disk_size"])
def test_transient_file_status_failure_does_not_hide_a_vhd_footer(tmp_path, first):
    """Recover both size fields even if the first descriptor lookup fails."""
    data = bytes(4096) + (b"conectix" + bytes(8) + b"\xff" * 8).ljust(512, b"\0")
    path = tmp_path / "disk.vhd"
    path.write_bytes(data)
    with path.open("rb") as stream:
        fileno = Mock(side_effect=[OSError("temporary failure"), stream.fileno()])
        source = ByteSource(SimpleNamespace(read_at=lambda o, s: data[o : o + s], fileno=fileno))
        if first:
            getattr(source, first)()
        info = detect(source)
        stat = path.stat()
        allocation = stat.st_blocks * 512 if hasattr(stat, "st_blocks") else len(data)
        assert (info.format, info.file_size, info.disk_size) == ("vpc", len(data), allocation)
        assert fileno.call_count == 2


def test_disk_allocation_and_logical_size(monkeypatch):
    calls = []
    reader = SimpleNamespace(read=lambda o, s: b"", fileno=lambda: calls.append(12) or 12)
    monkeypatch.setattr("vdiskprobe.source.os.fstat", lambda fd: SimpleNamespace(st_blocks=8, st_size=9000))
    source = ByteSource(reader)
    assert source.get_size() == 9000
    assert source.get_disk_size() == 4096
    assert calls == [12]
    monkeypatch.setattr("vdiskprobe.source.os.fstat", lambda fd: SimpleNamespace(st_size=9000))
    assert ByteSource(reader).get_disk_size() == 9000


@pytest.mark.parametrize("allocation_first", [False, True])
def test_pending_writes_visible_before_first_read(tmp_path, allocation_first):
    """An early metadata lookup must not make the prefix cache appear complete."""
    with (tmp_path / "disk").open("w+b") as stream:
        stream.write(b"QFI\xfb\x00\x00\x00\x03")
        source = ByteSource(stream)
        if allocation_first:
            source.get_disk_size()
        assert source.get_size() == 8
        assert source.read(16, 1) == b""
        info = detect(source)
        assert (info.format, info.file_size) == ("qcow2", 8)
        stat = os.fstat(stream.fileno())
        assert info.disk_size == (stat.st_blocks * 512 if hasattr(stat, "st_blocks") else 8)
        assert stream.tell() == 8


@pytest.mark.parametrize("allocation_first", [False, True])
def test_refused_read_does_not_hide_pending_writes(tmp_path, allocation_first):
    """An unsuccessful read cannot establish that the file has been flushed."""
    with (tmp_path / "disk").open("w+b") as stream:
        stream.write(b"QFI\xfb\x00\x00\x00\x03")
        reader = SimpleNamespace(
            mode=stream.mode,
            fileno=stream.fileno,
            read=Mock(side_effect=RangeNotSupportedError("range refused")),
            flush=Mock(wraps=stream.flush),
        )
        source = ByteSource(reader)
        with pytest.raises(RangeNotSupportedError):
            source.read(0, 33)
        if allocation_first:
            source.get_disk_size()
        assert source.get_size() == 8
        reader.flush.assert_called_once_with()
        reader.seek, reader.tell, reader.read = stream.seek, stream.tell, stream.read
        assert detect(source).format == "qcow2"


def test_failed_flush_does_not_cache_stale_sizes(tmp_path):
    with (tmp_path / "disk").open("w+b") as stream:
        stream.write(b"data")

        def fail():
            raise OSError("flush failed")

        reader = SimpleNamespace(mode=stream.mode, fileno=stream.fileno, read=stream.read, flush=fail)
        source = ByteSource(reader)
        with pytest.raises(OSError, match="flush failed"):
            source.get_disk_size()
        reader.flush = stream.flush
        assert source.get_size() == 4


def test_file_metadata_without_flush_method(tmp_path):
    path = tmp_path / "disk"
    path.write_bytes(b"data")
    with path.open("r+b") as stream:
        reader = SimpleNamespace(mode=stream.mode, fileno=stream.fileno, read=stream.read)
        assert ByteSource(reader).get_size() == 4
