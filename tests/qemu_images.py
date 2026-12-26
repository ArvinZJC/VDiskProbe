# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Optional comparisons with qemu-img using complete local disk images."""

import json
import struct
import subprocess
import sys
import zlib
from collections.abc import Iterator
from pathlib import Path

import pytest

from vdiskprobe import detect_path

CASES = [
    ("raw", "", "8M"),
    ("qcow", "", "8M"),
    ("qcow2", "compat=0.10,cluster_size=4096", "8M"),
    ("qcow2", "compat=1.1,cluster_size=131072", "8M"),
    ("qed", "", "8M"),
    ("vdi", "", "8M"),
    ("vhdx", "block_size=2097152", "8M"),
    ("vpc", "", "8M"),
    ("vpc", "force_size=on", "8M"),
    ("vpc", "subformat=fixed", "8M"),
    ("parallels", "", "8M"),
    ("vmdk", "", "8M"),
    ("vmdk", "subformat=streamOptimized", "8M"),
    ("vmdk", "subformat=monolithicFlat", "8M"),
    ("vmdk", "subformat=twoGbMaxExtentSparse", "2050M"),
    ("luks", "key-secret=fixture,iter-time=10", "8M"),
] + [(fmt, "", "0") for fmt in ("qed", "vdi", "vhdx", "vpc", "parallels")]


def create_image(path: Path, fmt: str, options: str, size: str) -> None:
    """Create an image with its companion extents in the same temporary directory."""
    command = ["qemu-img", "create", "-q", "-f", fmt]
    if fmt == "luks":
        command.extend(["--object", "secret,id=fixture,data=test-only"])
    if options:
        command.extend(["-o", options])
    subprocess.check_call(command + [path, size])


def legacy_images() -> Iterator[tuple[str, bytes]]:
    """Build a growing Bochs image with an empty catalogue and a one-block cloop image."""
    header = struct.pack(
        "<32s16s16sIIIII4xQ", b"Bochs Virtual HD Image", b"Redolog", b"Growing", 0x20000, 512, 128, 16, 65536, 8388608
    )
    yield "bochs", header.ljust(512, b"\0") + b"\xff" * 512

    script = b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop file=$0 && mount -r -t iso9660 /dev/cloop $1\n"
    block = zlib.compress(b"sample".ljust(4096, b"\0"))
    offsets = struct.pack(">IIQQ", 4096, 1, 152, 152 + len(block))
    yield "cloop", script.ljust(128, b"\0") + offsets + block


def check_image(path: Path, fmt: str, options: str = "") -> None:
    """Compare automatic detection, except for footer-only fixed VHDs."""
    command = ["qemu-img", "info", "--output=json"]
    if options == "subformat=fixed":
        command.extend(["-f", "vpc"])
    expected = json.loads(subprocess.check_output(command + [path]))
    info = detect_path(path)
    assert expected["format"] == info.format == fmt
    assert expected["virtual-size"] == info.virtual_size
    assert path.stat().st_size == info.file_size
    if options in ("subformat=monolithicFlat", "subformat=twoGbMaxExtentSparse"):
        assert info.details["descriptor"]
        assert info.cluster_size is None
    else:
        if "cluster-size" in expected:
            assert expected["cluster-size"] == info.cluster_size
        if "actual-size" in expected and hasattr(path.stat(), "st_blocks"):
            assert expected["actual-size"] == info.disk_size


@pytest.mark.parametrize("fmt,options,size", CASES)
def test_created_image(tmp_path: Path, fmt: str, options: str, size: str) -> None:
    path = tmp_path / f"disk.{fmt}"
    create_image(path, fmt, options, size)
    check_image(path, fmt, options)


@pytest.mark.parametrize("fmt,data", list(legacy_images()), ids=["bochs", "cloop"])
def test_legacy_image(tmp_path: Path, fmt: str, data: bytes) -> None:
    path = tmp_path / f"disk.{fmt}"
    path.write_bytes(data)
    check_image(path, fmt)


def test_partial_last_sector(tmp_path: Path) -> None:
    raw = tmp_path / "partial.raw"
    raw.write_bytes(b"data" * 129)
    check_image(raw, "raw")


@pytest.mark.parametrize("creator", [b"qemu", b"vpc ", b"win "])
def test_vhd_geometry(tmp_path: Path, creator: bytes) -> None:
    path = tmp_path / "geometry.vhd"
    create_image(path, "vpc", "", "8M")
    data = bytearray(path.read_bytes())
    footer = data[:512]
    footer[28:32] = creator
    # Keep the generated geometry but give the current size a different value.
    struct.pack_into(">Q", footer, 48, 8 * 1024 * 1024)
    struct.pack_into(">I", footer, 64, 0)
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
    data[:512] = data[-512:] = footer
    path.write_bytes(data)
    check_image(path, "vpc")


def test_vmdk_extent_separators(tmp_path: Path) -> None:
    """Compare both extents after varying the separators in a generated descriptor."""
    path = tmp_path / "split.vmdk"
    options = "subformat=twoGbMaxExtentSparse"
    create_image(path, "vmdk", options, "2050M")
    data = path.read_bytes()
    assert data.count(b" SPARSE ") == 2
    data = data.replace(b"RW ", b"\vRW\f", 1).replace(b" SPARSE ", b"\rSPARSE ", 1)
    path.write_bytes(data.replace(b" SPARSE ", b"SPARSE ", 1))
    check_image(path, "vmdk", options)


def test_descriptor_in_guest_data(tmp_path: Path) -> None:
    """Detect the outer disk even when a guest sector contains a VMDK descriptor."""
    descriptor = tmp_path / "inner.vmdk"
    raw = tmp_path / "disk.raw"
    fixed = tmp_path / "fixed.vhd"
    create_image(descriptor, "vmdk", "subformat=monolithicFlat", "8M")
    create_image(raw, "raw", "", "8M")
    with raw.open("r+b") as stream:
        stream.seek(63 * 512)
        stream.write(descriptor.read_bytes())
    check_image(raw, "raw")
    subprocess.check_call(["qemu-img", "convert", "-f", "raw", "-O", "vpc", "-o", "subformat=fixed", raw, fixed])
    check_image(fixed, "vpc", "subformat=fixed")


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS hdiutil")
def test_compressed_dmg(tmp_path: Path) -> None:
    raw = tmp_path / "disk.raw"
    path = tmp_path / "disk.dmg"
    create_image(raw, "raw", "", "8M")
    subprocess.check_call(
        [
            "hdiutil",
            "convert",
            "-quiet",
            "-srcimagekey",
            "diskimage-class=CRawDiskImage",
            "-format",
            "UDZO",
            "-o",
            path,
            raw,
        ]
    )
    check_image(path, "dmg")
