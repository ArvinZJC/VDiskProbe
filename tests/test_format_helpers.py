# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Boundary and regression checks for built-in parsing."""

import io
import struct

import pytest

from tests._helpers import CountingReader, ValueReader, decimal_limit
from vdiskprobe.detectors import build_default_registry

# Test the private parsers directly, including inputs filtered out by the detectors.
# noinspection PyProtectedMember
from vdiskprobe.detectors import _format_helpers as helpers
from vdiskprobe.source import ByteSource


def inspect(payload):
    return build_default_registry().detect(ByteSource(io.BytesIO(payload)))


def test_short_qcow_header_preserves_recognition():
    info = inspect(b"QFI\xfb" + struct.pack(">I", 3))
    assert info.format == "qcow2"
    assert info.details == {"version": 3}
    assert info.virtual_size is info.cluster_size is None
    assert inspect(b"QFI\xfb" + struct.pack(">I", 4)).format == "raw"
    assert inspect(b"QFI").format == "raw"


def test_confidence_aliases_order_and_request_counts():
    registry = build_default_registry()
    assert [m["format"] for m in registry.describe_formats()] == [
        "qcow",
        "qcow2",
        "qed",
        "vmdk",
        "vdi",
        "vpc",
        "vhdx",
        "luks",
        "bochs",
        "parallels",
        "cloop",
        "dmg",
        "raw",
    ]
    descriptor = inspect(b"# Disk DescriptorFile\nRW 2 FLAT x\nRDONLY 3 FLAT y\nNOACCESS 4 ZERO\n")
    assert (descriptor.format, descriptor.confidence, descriptor.virtual_size) == ("vmdk", 0.95, 4608)
    assert inspect(b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop other").confidence == 0.95
    assert inspect(b"conectix").aliases == ("vhd",)
    source = CountingReader(b"QFI\xfb" + struct.pack(">I", 3) + b"\0" * 64)
    assert registry.detect(ByteSource(source)).format == "qcow2"
    assert source.requests == [(0, 33)]
    source = CountingReader(b"x" * (1024 * 1024))
    info = registry.detect(ByteSource(source))
    assert (info.format, info.confidence, info.virtual_size) == ("raw", 0.1, 1048576)
    assert len(source.requests) <= 5
    assert registry.detect(ByteSource(ValueReader(b""))).virtual_size is None


@pytest.mark.parametrize(
    "value, valid", [(0, False), (4095, False), (4096, True), (8193, False), (67108864, True), (134217728, False)]
)
def test_qed_cluster_bounds(value, valid):
    assert helpers.is_valid_qed_cluster_size(value) is valid


@pytest.mark.parametrize("bits, expected", [(-1, None), (0, 1), (63, 2**63), (64, None)])
def test_cluster_bit_bounds(bits, expected):
    assert helpers.cluster_size_from_bits(bits) == expected


@pytest.mark.parametrize(
    "name, payload, expected",
    [
        ("read_u8", b"\xff", 255),
        ("read_u16be", b"\x01\x02", 258),
        ("read_u16le", b"\x01\x02", 513),
        ("read_u32be", b"\0\0\x01\0", 256),
        ("read_u32le", b"\0\x01\0\0", 256),
        ("read_u64be", b"\0" * 6 + b"\x01\0", 256),
        ("read_u64le", b"\0\x01" + b"\0" * 6, 256),
    ],
)
def test_endian_helpers(name, payload, expected):
    assert getattr(helpers, name)(payload) == expected


def test_missing_fields_and_unrecognised_disk_types():
    assert helpers.nonzero(0) is None
    assert helpers.sector_bytes(None) is None
    assert helpers.vmdk_sparse_sizes(b"KDMV") == (None, None)
    assert helpers.vmdk_descriptor_virtual_size(b"# Disk DescriptorFile") is None
    assert helpers.vpc_subformat_from_type(3) == "dynamic"
    assert helpers.vpc_subformat_from_type(4) == "differencing"
    assert helpers.vpc_subformat_from_type(99) is None


def test_secondary_dmg_trailer_and_short_metadata():
    payload = bytearray(2048)
    payload[1024:1028] = b"koly"
    struct.pack_into(">Q", payload, 1024 + 0x1EC, 12)
    info = inspect(payload)
    assert (info.format, info.virtual_size, info.details["trailer_offset"]) == ("dmg", 6144, 1024)
    assert helpers.vpc_footer_virtual_size(b"") is None
    assert helpers.vpc_footer_disk_type(b"") is None
    assert helpers.vpc_dynamic_cluster_size(b"") is None
    assert helpers.bochs_header_sizes(b"") == (None, None)
    assert helpers.cloop_sizes(ByteSource(io.BytesIO(b""))) == (None, None)


def test_parallels_extended_sizes_and_sparse_bochs():
    payload = bytearray(64)
    payload[:16] = b"WithouFreSpacExt"
    struct.pack_into("<I", payload, 28, 8)
    struct.pack_into("<Q", payload, 36, 2**32 + 3)
    info = inspect(payload)
    assert info.details == {"extended": True}
    assert info.virtual_size == (2**32 + 3) * 512
    assert info.cluster_size == 4096
    assert not info.read_only
    info = inspect(struct.pack("<I", 0x02468ACE))
    assert (info.format, info.details, info.read_only) == ("bochs", {"subformat": "sparse"}, True)


def test_vhdx_metadata_reads_only_required_known_fields():
    """Untrusted item lengths must not turn header inspection into a huge read."""
    import uuid

    metadata = 0x50000
    payload = bytearray(metadata + 256)
    payload[:8] = b"vhdxfile"
    payload[0x30000:0x30004] = b"regi"
    struct.pack_into("<I", payload, 0x30008, 1)
    payload[0x30010:0x30020] = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E").bytes_le
    struct.pack_into("<Q", payload, 0x30020, metadata)
    struct.pack_into("<I", payload, 0x30028, 0xFFFFFFFF)
    payload[metadata : metadata + 8] = b"metadata"
    struct.pack_into("<H", payload, metadata + 10, 3)
    payload[metadata + 32 : metadata + 48] = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").bytes_le
    struct.pack_into("<II", payload, metadata + 48, 128, 0xFFFFFF00)
    payload[metadata + 64 : metadata + 80] = b"unknown-field-id"
    struct.pack_into("<II", payload, metadata + 80, 132, 0xFFFFFF00)
    payload[metadata + 96 : metadata + 112] = payload[metadata + 32 : metadata + 48]
    struct.pack_into("<II", payload, metadata + 112, 136, 4)
    struct.pack_into("<I", payload, metadata + 128, 65536)
    reader = CountingReader(payload)
    result = build_default_registry().detect(ByteSource(reader))
    assert result.format == "vhdx"
    assert result.cluster_size == 65536
    assert max(size for _, size in reader.requests) <= 65536
    assert not any(offset >= metadata + 132 for offset, _ in reader.requests)


@decimal_limit(4300)
def test_oversized_descriptor_metadata_remains_unknown():
    payload = b"# Disk DescriptorFile\nRW 2 FLAT valid\nRW " + b"9" * 5000 + b" FLAT huge\n"
    info = inspect(payload)
    assert (info.format, info.confidence) == ("vmdk", 0.95)
    assert info.virtual_size is None
    # Multiplication can cross the interpreter's decimal serialisation limit.
    payload = b"# Disk DescriptorFile\nRW " + b"9" * 4300 + b" FLAT huge\n"
    assert inspect(payload).virtual_size is None


@pytest.mark.parametrize(
    "prefix,expected",
    [
        (b"\0" * (63 * 512), "raw"),
        (b"vhdxfile", "vhdx"),
        (b"data ", "raw"),
        (b"# comment\0\0", "raw"),
        (b"#!/bin/sh\n", "raw"),
    ],
    ids=["guest-sector", "vhdx", "text", "binary-padding", "script"],
)
def test_embedded_descriptor_does_not_hide_outer_format(prefix, expected):
    assert inspect(prefix + b"# Disk DescriptorFile\nRW 12 FLAT disk\n").format == expected


@pytest.mark.parametrize("prefix", [b"# comment\n" * 20, b"#! comment\n", b" " * 80, b"\xef\xbb\xbf", b""])
def test_descriptor_preambles(prefix):
    text = prefix + b'version=1\nCID=12345678\ncreateType="monolithicFlat"\nRW 2 FLAT disk\n'
    info = inspect(text)
    assert (info.format, info.virtual_size) == ("vmdk", 1024)


DESCRIPTOR_FIELDS = (
    "CID=12345678",
    "parentCID=ffffffff",
    'createType="monolithicFlat"',
    'encoding="UTF-8"',
    "version=1",
)


@pytest.mark.parametrize("first", DESCRIPTOR_FIELDS)
def test_split_descriptor_preamble(first):
    """A short probe may end partway through the first field after blank lines."""
    lines = [first] + [field for field in DESCRIPTOR_FIELDS if field != first]
    body = "\n".join(lines) + '\nRW 16384 FLAT "disk.vmdk" 0\n'
    for visible in range(1, first.index("=")):
        info = inspect(("\n" * (28 - visible) + body).encode("ascii"))
        assert (info.format, info.virtual_size) == ("vmdk", 8388608), (first, visible)


@pytest.mark.parametrize("encoding", ["utf-16-be", "utf-16-le"])
def test_nul_interleaved_descriptor(encoding):
    info = inspect("# Disk DescriptorFile\nRW 2 FLAT disk\n".encode(encoding))
    assert (info.format, info.virtual_size) == ("vmdk", 1024)


@pytest.mark.parametrize("encoding", ["utf-16-be", "utf-16-le"])
@pytest.mark.parametrize("prefix", ["", "\ufeff", "# 一\n", " " * 20])
def test_utf16_descriptor_uses_aligned_terminator(encoding, prefix):
    text = prefix + '# Disk DescriptorFile\nRW 8192 FLAT "一.vmdk" 0\nRW 2048 FLAT "two.vmdk" 0\n'
    info = inspect((text + '\0\nRW 4 FLAT "ignored.vmdk" 0\n').encode(encoding))
    assert (info.format, info.virtual_size) == ("vmdk", 5 * 1024 * 1024)


@pytest.mark.parametrize(
    "prefix,expected,count",
    [
        (b"\0", "raw", 4),
        (b"#", "raw", 4),
        (b"\0#", "raw", 4),
        (b"\xff\xfe", "raw", 4),
        (b"\xfe\xff", "raw", 4),
        (b" ", "raw", 4),
        (b"KDMV", "vmdk", 1),
        (b"conectix", "vpc", 2),
    ],
)
def test_binary_probe_budget(prefix, expected, count):
    reader = CountingReader(prefix.ljust(131072, b"\0"))
    assert build_default_registry().detect(ByteSource(reader)).format == expected
    assert len(reader.requests) <= count
    assert sum(size for _, size in reader.requests) <= 2100


@pytest.mark.parametrize(
    "header,length",
    [
        (b"QED\0", 56),
        (b"WithoutFreeSpace", 44),
        (b"conectix", 56),
        (b"\0" * 64 + struct.pack("<II", 0xBEDA107F, 0x10001), 380),
    ],
    ids=["qed", "parallels", "vpc", "vdi"],
)
def test_zero_capacity_and_incomplete_fields(header, length):
    data = header.ljust(length, b"\0")
    assert inspect(data[:-1]).virtual_size is None
    assert inspect(data).virtual_size == 0
