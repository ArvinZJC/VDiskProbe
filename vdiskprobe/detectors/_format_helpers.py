# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Parsing helpers for built-in image format detectors."""

import codecs
from collections.abc import Callable
import re
import struct
import sys
import uuid

from vdiskprobe.errors import RangeNotSupportedError
from vdiskprobe.source import ByteSource

_VmdkDecoder = Callable[[bytes, str, bool], tuple[str, int]]

CLOOP_HEADER_OFFSET = 128
CLOOP_MAX_BLOCK_SIZE = 64 * 1024 * 1024
DMG_SECTOR_COUNT_OFFSET = 492
SECTOR_SIZE = 512
HEADER_PROBE_SIZE = 2 * SECTOR_SIZE
VHDX_FILE_PARAMETERS_GUID = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").bytes_le
VHDX_METADATA_REGION_GUID = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E").bytes_le
VHDX_REGION_TABLE_OFFSETS = (196608, 262144)
VHDX_VIRTUAL_DISK_SIZE_GUID = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8").bytes_le
VHDX_MAX_TABLE_ENTRIES = 2047
VHDX_METADATA_TABLE_ENTRY_SIZE = 32
VMDK_DESCRIPTOR_MAGIC: bytes = b"# Disk DescriptorFile"
VMDK_DESCRIPTOR_READ_SIZE = 64 * 1024
# Capacity and grain size follow the first 12 bytes in both sparse header layouts.
_VMDK_SPARSE_FIELDS = struct.Struct("<12xQQ")
_VMDK_LEGACY_FIELDS = struct.Struct("<12xII")
VMDK_SPARSE_HEADER_SIZE = _VMDK_SPARSE_FIELDS.size
_VMDK_PREAMBLES = (b"#", b"version", b"CID", b"parentCID", b"createType", b"encoding")
_VMDK_WHITESPACE = " \t\r\n\v\f"
_VMDK_TEXT_PREAMBLES = tuple(field.decode("ascii") for field in _VMDK_PREAMBLES)
_VMDK_UTF8_MARK = b"\xef\xbb\xbf"
_VMDK_LE_MARK = b"\xff\xfe"
_VMDK_BE_MARK = b"\xfe\xff"
_VMDK_UTF8_PREFIX = _VMDK_UTF8_MARK[:2]
_VMDK_UTF16_MARKS = (_VMDK_LE_MARK, _VMDK_BE_MARK)
# The literal repeat skips a run of spaces faster than testing each byte for whitespace.
_VMDK_PADDING = re.compile(rb"\s *\s*")
VMDK_PREFIXES = frozenset(
    start[:n] for start in _VMDK_PREAMBLES + _VMDK_UTF16_MARKS + (_VMDK_UTF8_MARK,) for n in range(1, len(start) + 1)
)
QCOW_MAGIC: bytes = b"QFI\xfb"
QED_MAGIC: bytes = b"QED\x00"
# Cluster size at byte 4 and image size at byte 48.
QED_SIZE_FIELDS = struct.Struct("<4xI40xQ")
VHDX_MAGIC: bytes = b"vhdxfile"
VDI_VERSION = struct.Struct("<HH")
_VDI_SIZE_FIELDS = struct.Struct("<QI")
VDI_SIGNATURE = 3201962111
VMDK_MAGICS = (b"KDMV", b"COWD", b"VMDK")
_VPC_UINT32 = struct.Struct(">I")
_VPC_UINT64 = struct.Struct(">Q")
VPC_COOKIES = (b"conectix", b"connectix")
VPC_DYNAMIC_COOKIE: bytes = b"cxsparse"
PARALLELS_MAGICS = (b"WithoutFreeSpace", b"WithouFreSpacExt")
BOCHS_MAGIC: bytes = b"Bochs Virtual HD Image"
BOCHS_SPARSE_MAGIC = 38177486
LUKS_MAGIC: bytes = b"LUKS\xba\xbe"
DMG_MAGIC: bytes = b"koly"
CLOOP_MAGIC: bytes = b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop file=$0 && mount -r -t iso9660 /dev/cloop $1\n"
# Never cross LF. Match incomplete extent lines too, so a missing count or type invalidates the total.
VMDK_EXTENT_RE = re.compile(
    rb"^[ \t\v\f\r]*(?:RW|RDONLY|NOACCESS)"
    rb"(?:[ \t\v\f\r]+[+]?([0-9]+)"
    rb"(?:[ \t\v\f\r]+[A-Z]|(?:FLAT|SPARSE|ZERO|VMFS|VMFSSPARSE|SESPARSE)(?!\S))"
    rb"|(?=\s|$))",
    re.IGNORECASE | re.MULTILINE,
)


def read_u32be(data: bytes) -> int:
    """Read a big-endian unsigned 32-bit integer."""
    return struct.unpack(">I", data)[0]


def read_u16be(data: bytes) -> int:
    """Read a big-endian unsigned 16-bit integer."""
    return struct.unpack(">H", data)[0]


def read_u64be(data: bytes) -> int:
    """Read a big-endian unsigned 64-bit integer."""
    return struct.unpack(">Q", data)[0]


def read_u8(data: bytes) -> int:
    """Read an unsigned 8-bit integer."""
    return struct.unpack("B", data)[0]


def read_u32le(data: bytes) -> int:
    """Read a little-endian unsigned 32-bit integer."""
    return struct.unpack("<I", data)[0]


def read_u64le(data: bytes) -> int:
    """Read a little-endian unsigned 64-bit integer."""
    return struct.unpack("<Q", data)[0]


def read_u16le(data: bytes) -> int:
    """Read a little-endian unsigned 16-bit integer."""
    return struct.unpack("<H", data)[0]


def nonzero(value: int | None) -> int | None:
    """Return an integer value only when it carries useful metadata."""
    if value:
        return value
    return None


def sector_bytes(sectors: int | None) -> int | None:
    """Convert a sector count to bytes."""
    if sectors is None:
        return None
    return sectors * SECTOR_SIZE


def is_power_of_two(value: int) -> bool:
    """Return whether a positive integer is a power of two."""
    return value > 0 and (not value & value - 1)


def is_valid_qed_cluster_size(value: int) -> bool:
    """Return whether a QED cluster size is in the valid format range."""
    return 4096 <= value <= 64 * 1024 * 1024 and is_power_of_two(value)


def _skip_vmdk_padding(data: bytes, start: int) -> int:
    """Skip ASCII whitespace without copying the remaining descriptor."""
    padding = _VMDK_PADDING.match(data, start)
    return padding.end() if padding else start


def vmdk_descriptor_preamble(data: bytes, first: bytes) -> tuple[int | None, _VmdkDecoder | None]:
    """Check the first field or comment and select a decoder for the full read.

    Parameters
    ----------
    data : bytes
        Initial probe or a longer prefix used to resolve a short read.
    first : bytes
        The first two bytes of the probe, or fewer if the probe is shorter.

    Returns
    -------
    tuple
        A safe offset into the descriptor and the UTF-16 decoder, if needed.
        The offset is -1 for a mismatch and None for an incomplete preamble.
    """
    if first == b"#!" and data[2:3] == b"/":
        return -1, None
    # The built-in codecs handle both byte orders without loading an encoding module.
    if first in _VMDK_UTF16_MARKS:
        decoder = codecs.utf_16_decode
    elif 0 in first:
        decoder = codecs.utf_16_be_decode if first[0] == 0 else codecs.utf_16_le_decode
    else:
        decoder = None
    if decoder is not None:
        # A binary header can begin with an ASCII character followed by NULs.
        if data[2:4] == b"\0\0":
            return -1, None
        # A split code unit cannot establish a field name or an interpreter path.
        if len(data) != VMDK_SPARSE_HEADER_SIZE:
            data = data[:VMDK_SPARSE_HEADER_SIZE]
            if len(data) & 1:
                data = data[:-1]
        # Compare complete fields as text. Only ASCII whitespace separates tokens.
        text = decoder(data, "replace", True)[0].lstrip(_VMDK_WHITESPACE)
        if text[:2] == "#!":
            command = text[2:].lstrip(_VMDK_WHITESPACE)
            if not command:
                return None, decoder
            return (-1 if command[0] == "/" else 0), decoder
        if text.startswith(_VMDK_TEXT_PREAMBLES):
            return (None if text == "#" else 0), decoder
        # A partial field may still match after a longer read.
        if not text or text.encode("ascii", "replace") in VMDK_PREFIXES:
            return None, decoder
        return -1, None

    start = 0
    if first == _VMDK_UTF8_PREFIX and data.startswith(_VMDK_UTF8_MARK):
        start = 3
    if len(data) <= VMDK_SPARSE_HEADER_SIZE:
        prefix = data[start:].lstrip()
    else:
        # Keep an offset into the full header to avoid copying the remaining bytes.
        if data[start : start + 1].isspace():
            start = _skip_vmdk_padding(data, start)
        prefix = data[start : start + VMDK_SPARSE_HEADER_SIZE]
    if prefix[:2] == b"#!":
        if len(data) > VMDK_SPARSE_HEADER_SIZE:
            pos = _skip_vmdk_padding(data, start + 2)
            command = data[pos : pos + 1]
        else:
            command = prefix[2:].lstrip()
        if not command:
            return None, None
        return (-1 if command[:1] == b"/" else start), None
    # A leading "#" could still introduce an interpreter path.
    if not prefix or prefix == b"#":
        return None, None
    if prefix.startswith(_VMDK_PREAMBLES):
        return start, None
    return (None if prefix in VMDK_PREFIXES else -1), None


def vmdk_descriptor_text(data: bytes, decoder: _VmdkDecoder | None) -> bytes:
    """Stop at the first NUL character. Adjacent zero bytes can straddle UTF-16 code units."""
    end = data.find(b"\0")
    if end < 0:
        return data
    if decoder is None:
        return data[:end]
    text = decoder(data, "replace", True)[0]
    if "\0" in text:
        text = text[: text.index("\0")]
    return text.encode("ascii", "replace")


def vmdk_descriptor_virtual_size(data: bytes, start: int = 0) -> int | None:
    """Sum VMDK extents from the given line boundary without copying the descriptor."""
    total_sectors = 0
    digit_limit = sys.get_int_max_str_digits() or sys.int_info.default_max_str_digits
    # The 64 KiB window bounds the list. An unmatched count is an empty capture.
    for digits in VMDK_EXTENT_RE.findall(data, start):
        if not digits or len(digits) > digit_limit:
            return None
        total_sectors += int(digits)
    result = total_sectors * SECTOR_SIZE if total_sectors else None
    # A 64-bit size fits even the lowest supported decimal conversion limit.
    if result is not None and result.bit_length() > 64:
        try:
            if len(str(result)) > digit_limit:
                return None
        except ValueError:
            return None
    return result


def vmdk_sparse_sizes(header: bytes) -> tuple[int | None, int | None]:
    """Extract VMDK sparse extent capacity and grain size when present."""
    if header.startswith(b"KDMV") and len(header) >= VMDK_SPARSE_HEADER_SIZE:
        sectors, grain = _VMDK_SPARSE_FIELDS.unpack_from(header)
    elif header[:4] in (b"COWD", b"VMDK") and len(header) >= _VMDK_LEGACY_FIELDS.size:
        sectors, grain = _VMDK_LEGACY_FIELDS.unpack_from(header)
    else:
        return None, None
    return sector_bytes(nonzero(sectors)), sector_bytes(nonzero(grain))


def vdi_size_offset(major: int, minor: int) -> int | None:
    """Locate the VDI size fields for a recognised header layout."""
    if (major, minor) == (0, 2):
        return 352
    if major == 1:
        return 368
    return None


def vdi_header_sizes(header: bytes, major: int, minor: int) -> tuple[int | None, int | None]:
    """Read size fields only from recognised VDI header layouts."""
    offset = vdi_size_offset(major, minor)
    if offset is None or len(header) < offset + 12:
        return None, None
    virtual_size, cluster_size = _VDI_SIZE_FIELDS.unpack_from(header, offset)
    return virtual_size, nonzero(cluster_size)


def vpc_footer_virtual_size(footer: bytes) -> int | None:
    """Read guest capacity using the creator and geometry recorded in the VHD footer."""
    if len(footer) < 56:
        return None
    if len(footer) >= 60 and footer[28:32] in (b"vpc ", b"qemu"):
        cylinders, heads, sectors = struct.unpack_from(">HBB", footer, 56)
        # Maximum CHS geometry signals that the current size field takes precedence.
        if cylinders and heads and sectors and (cylinders, heads, sectors) != (65535, 16, 255):
            return sector_bytes(cylinders * heads * sectors)
    return _VPC_UINT64.unpack_from(footer, 48)[0]


def vpc_footer_disk_type(footer: bytes) -> int | None:
    """Extract the VHD disk type code when available."""
    if len(footer) < 64:
        return None
    return nonzero(_VPC_UINT32.unpack_from(footer, 60)[0])


def vpc_subformat_from_type(disk_type: int | None) -> str | None:
    """Map a VHD footer disk type to a readable subformat name."""
    if disk_type == 2:
        return "fixed"
    if disk_type == 3:
        return "dynamic"
    if disk_type == 4:
        return "differencing"
    return None


def vpc_dynamic_cluster_size(dynamic_header: bytes) -> int | None:
    """Extract the VHD dynamic block size when a dynamic header is present."""
    if len(dynamic_header) < 36 or dynamic_header[:8] != VPC_DYNAMIC_COOKIE:
        return None
    return nonzero(_VPC_UINT32.unpack_from(dynamic_header, 32)[0])


def _complete_footer(source: ByteSource, offset: int, footer: bytes, *, refused: bool) -> bytes:
    """Use a late HTTP length to fill in missing footer fields from a bounded prefix."""
    size = source.get_size()
    if (
        size is None
        or not HEADER_PROBE_SIZE < size <= ByteSource.CACHEABLE_READ_LIMIT
        or source.read_cached(0, HEADER_PROBE_SIZE) is None
    ):
        return footer

    final = offset + SECTOR_SIZE == size
    if final and footer.startswith(VPC_COOKIES):
        if len(footer) >= 64:  # The disk type is the last field we use.
            return footer
    elif footer.startswith(DMG_MAGIC):
        if len(footer) >= DMG_SECTOR_COUNT_OFFSET + 8:
            return footer
    elif not DMG_MAGIC.startswith(footer) and not (final and any(cookie.startswith(footer) for cookie in VPC_COOKIES)):
        # Even one byte can rule out a signature. A refusal still needs a positive match.
        if not refused:
            return footer
        if final:
            previous = source.read_probe(offset - SECTOR_SIZE, SECTOR_SIZE, cached_only=True)
            if previous.startswith(DMG_MAGIC) and len(previous) >= DMG_SECTOR_COUNT_OFFSET + 8:
                return footer
    prefix = source.read_probe(0, size)
    if len(prefix) > offset + len(footer):
        return prefix[offset : offset + SECTOR_SIZE]
    return footer


def read_footer(source: ByteSource, offset: int, signature: bytes | tuple[bytes, ...]) -> bytes:
    """Recover a short or refused footer without treating a refused range as a negative match."""
    try:
        if not offset:
            return source.read_probe(0, SECTOR_SIZE)
        # Most reads supply the whole sector. Only a short read can benefit from a longer prefix.
        if type(source) is ByteSource:
            footer = source.read(offset, SECTOR_SIZE)
            if len(footer) == SECTOR_SIZE:
                return footer
            cached = source.read_probe(offset, SECTOR_SIZE, cached_only=True)
            if len(cached) > len(footer):
                footer = cached
        else:
            footer = source.read_probe(offset, SECTOR_SIZE)
    except RangeNotSupportedError:
        footer = source.read_probe(offset, SECTOR_SIZE, cached_only=True)
        if source.http_size_was_unknown:
            footer = _complete_footer(source, offset, footer, refused=True)
            if len(footer) == SECTOR_SIZE:
                return footer
        if footer.startswith(signature):
            return footer
        raise
    if len(footer) < SECTOR_SIZE and source.http_size_was_unknown:
        return _complete_footer(source, offset, footer, refused=False)
    return footer


def read_optional_metadata(source: ByteSource, offset: int, size: int) -> bytes:
    """Skip metadata probes outside the source or the platform's seek range."""
    if offset > sys.maxsize - size:
        return b""
    source_size = source.get_size()
    if source_size is not None and offset >= source_size:
        return b""
    try:
        return source.read_probe(offset, size)
    except RangeNotSupportedError:
        return source.read_probe(offset, size, cached_only=True)


def vpc_dynamic_header(source: ByteSource, footer: bytes) -> bytes:
    """Follow the VHD footer's dynamic-header pointer when available."""
    offset = _VPC_UINT64.unpack_from(footer, 16)[0] if len(footer) >= 24 else 0
    if offset == 0xFFFFFFFFFFFFFFFF:
        return b""
    return read_optional_metadata(source, offset or 512, 36)


def vhdx_metadata_region(source: ByteSource) -> tuple[int, int] | None:
    """Return the VHDX metadata region entry from either region table copy."""
    for table_offset in VHDX_REGION_TABLE_OFFSETS:
        header = read_optional_metadata(source, table_offset, 16)
        if len(header) < 16 or header[:4] != b"regi":
            continue
        entry_count = read_u32le(header[8:12])
        if entry_count > VHDX_MAX_TABLE_ENTRIES:
            continue
        entries = read_optional_metadata(source, table_offset + 16, entry_count * 32)
        for index in range(entry_count):
            entry = entries[index * 32 : (index + 1) * 32]
            if len(entry) < 32 or entry[:16] != VHDX_METADATA_REGION_GUID:
                continue
            offset = read_u64le(entry[16:24])
            length = read_u32le(entry[24:28])
            if offset and length >= 32:
                return offset, length
    return None


def vhdx_metadata_sizes(source: ByteSource) -> tuple[int | None, int | None]:
    """Extract VHDX virtual disk and payload block sizes from metadata."""
    metadata_region = vhdx_metadata_region(source)
    if metadata_region is None:
        return None, None
    metadata_offset, metadata_length = metadata_region
    header = read_optional_metadata(source, metadata_offset, 32)
    if len(header) < 32 or header[:8] != b"metadata":
        return None, None
    entry_count = read_u16le(header[10:12])
    table_end = 32 + entry_count * VHDX_METADATA_TABLE_ENTRY_SIZE
    if entry_count > VHDX_MAX_TABLE_ENTRIES or table_end > metadata_length:
        return None, None
    virtual_size = None
    cluster_size = None
    # A repeated item must not trigger another remote read, even after a short response.
    seen = set()
    entries = read_optional_metadata(source, metadata_offset + 32, table_end - 32)
    for index in range(entry_count):
        entry = entries[index * VHDX_METADATA_TABLE_ENTRY_SIZE : (index + 1) * VHDX_METADATA_TABLE_ENTRY_SIZE]
        if len(entry) < VHDX_METADATA_TABLE_ENTRY_SIZE:
            continue
        item_id = entry[:16]
        item_offset = read_u32le(entry[16:20])
        item_length = read_u32le(entry[20:24])
        if item_id in seen or item_offset < table_end or item_offset + item_length > metadata_length:
            continue
        if item_id == VHDX_FILE_PARAMETERS_GUID and item_length >= 4:
            seen.add(item_id)
            item = read_optional_metadata(source, metadata_offset + item_offset, 4)
            if len(item) >= 4:
                cluster_size = nonzero(read_u32le(item))
        elif item_id == VHDX_VIRTUAL_DISK_SIZE_GUID and item_length >= 8:
            seen.add(item_id)
            item = read_optional_metadata(source, metadata_offset + item_offset, 8)
            if len(item) >= 8:
                virtual_size = read_u64le(item)
    return virtual_size, cluster_size


def bochs_header_sizes(header: bytes) -> tuple[int | None, int | None]:
    """Extract Bochs growing-image size metadata."""
    if len(header) < 84:
        return None, None
    version = read_u32le(header[64:68])
    cluster_size = nonzero(read_u32le(header[80:84]))
    virtual_size = None
    if version == 65536 and len(header) >= 92:
        virtual_size = nonzero(read_u64le(header[84:92]))
    elif version == 131072 and len(header) >= 96:
        virtual_size = nonzero(read_u64le(header[88:96]))
    return virtual_size, cluster_size


def cloop_sizes(source: ByteSource) -> tuple[int | None, int | None]:
    """Extract cloop block count and block size when the header is complete."""
    header = read_optional_metadata(source, CLOOP_HEADER_OFFSET, 8)
    if len(header) < 8:
        return None, None
    cluster_size = read_u32be(header[:4])
    block_count = read_u32be(header[4:8])
    if cluster_size == 0 or cluster_size % SECTOR_SIZE or cluster_size > CLOOP_MAX_BLOCK_SIZE:
        return None, None
    return int(block_count) * cluster_size, cluster_size


def cluster_size_from_bits(cluster_bits: int) -> int | None:
    """Return the qcow cluster size in bytes for the given exponent."""
    if cluster_bits < 0 or cluster_bits > 63:
        return None
    return int(1) << cluster_bits
