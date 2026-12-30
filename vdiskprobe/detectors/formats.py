# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Built-in image format detectors."""

from struct import pack

from vdiskprobe.detectors._format_helpers import (
    BOCHS_MAGIC,
    BOCHS_SPARSE_MAGIC,
    CLOOP_HEADER_OFFSET,
    CLOOP_MAGIC,
    DMG_MAGIC,
    DMG_SECTOR_COUNT_OFFSET,
    HEADER_PROBE_SIZE,
    LUKS_MAGIC,
    PARALLELS_MAGICS,
    QCOW_MAGIC,
    QED_MAGIC,
    QED_SIZE_FIELDS,
    SECTOR_SIZE,
    VDI_SIGNATURE,
    VDI_VERSION,
    VHDX_MAGIC,
    VMDK_DESCRIPTOR_MAGIC,
    VMDK_DESCRIPTOR_READ_SIZE,
    VMDK_MAGICS,
    VMDK_PREFIXES,
    VMDK_SPARSE_HEADER_SIZE,
    VPC_COOKIES,
    VPC_DYNAMIC_COOKIE,
    bochs_header_sizes as _bochs_header_sizes,
    cloop_sizes as _cloop_sizes,
    cluster_size_from_bits as _cluster_size_from_bits,
    is_valid_qed_cluster_size as _is_valid_qed_cluster_size,
    nonzero as _nonzero,
    read_footer as _read_footer,
    read_u16be as _read_u16be,
    read_u32be as _read_u32be,
    read_u32le as _read_u32le,
    read_u64be as _read_u64be,
    read_u64le as _read_u64le,
    read_u8 as _read_u8,
    sector_bytes as _sector_bytes,
    vdi_header_sizes as _vdi_header_sizes,
    vdi_size_offset as _vdi_size_offset,
    vhdx_metadata_sizes as _vhdx_metadata_sizes,
    vmdk_descriptor_preamble as _vmdk_descriptor_preamble,
    vmdk_descriptor_text as _vmdk_descriptor_text,
    vmdk_descriptor_virtual_size as _vmdk_descriptor_virtual_size,
    vmdk_sparse_sizes as _vmdk_sparse_sizes,
    vpc_dynamic_cluster_size as _vpc_dynamic_cluster_size,
    vpc_dynamic_header as _vpc_dynamic_header,
    vpc_footer_disk_type as _vpc_footer_disk_type,
    vpc_footer_virtual_size as _vpc_footer_virtual_size,
    vpc_subformat_from_type as _vpc_subformat_from_type,
)
from vdiskprobe.detectors.base import FormatDetector
from vdiskprobe.source import ByteSource
from vdiskprobe.errors import RangeNotSupportedError
from vdiskprobe.info import ImageInfo

# Compare fixed signatures in their on-disk byte order without unpacking each probe.
_QCOW_V1_SIGNATURE = QCOW_MAGIC + pack(">I", 1)
_SPARSE_BOCHS_SIGNATURE = pack("<I", BOCHS_SPARSE_MAGIC)
_CLOOP_PREFIX = b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop "
_VDI_SIGNATURE = pack("<I", VDI_SIGNATURE)


class QcowV1Detector(FormatDetector):
    """Detector for the legacy qcow v1 format."""

    format_name = "qcow"
    description = "Legacy QEMU copy-on-write image (qcow v1)"
    priority = 10

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect qcow v1 images."""
        header = source.read(0, 33)
        if len(header) < 8:
            # Only request the magic and version separately if qcow is still possible.
            if not QCOW_MAGIC.startswith(header[:4]):
                return None
            header = source.read_signature(8)
            if len(header) < 8:
                return None
        if header[:8] != _QCOW_V1_SIGNATURE:
            return None
        virtual_size = None
        cluster_size = None
        if len(header) >= 33:
            virtual_size = _read_u64be(header[24:32])
            cluster_size = _cluster_size_from_bits(_read_u8(header[32:33]))
        return self.build_info(source, details={"version": 1}, virtual_size=virtual_size, cluster_size=cluster_size)


class Qcow2Detector(FormatDetector):
    """Detector for qcow2 images."""

    format_name = "qcow2"
    description = "QEMU copy-on-write image (qcow2)"
    priority = 11

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect qcow2 images."""
        header = source.read_probe(0, 32)
        if len(header) < 8 or header[:4] != QCOW_MAGIC:
            return None
        version = _read_u32be(header[4:8])
        if version not in (2, 3):
            return None
        virtual_size = None
        cluster_size = None
        if len(header) >= 32:
            virtual_size = _read_u64be(header[24:32])
            cluster_size = _cluster_size_from_bits(_read_u32be(header[20:24]))
        return self.build_info(
            source, details={"version": version}, virtual_size=virtual_size, cluster_size=cluster_size
        )


class QedDetector(FormatDetector):
    """Detector for QED images."""

    format_name = "qed"
    description = "QEMU enhanced disk image"
    priority = 20

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect QED images."""
        if source.read_signature(4) != QED_MAGIC:
            return None
        header = source.read(0, QED_SIZE_FIELDS.size)
        if len(header) < QED_SIZE_FIELDS.size:
            return self.build_info(source)
        cluster_size, virtual_size = QED_SIZE_FIELDS.unpack(header)
        if not _is_valid_qed_cluster_size(cluster_size):
            cluster_size = None
        return self.build_info(source, virtual_size=virtual_size, cluster_size=cluster_size)


class VmdkDetector(FormatDetector):
    """Detector for VMware VMDK images."""

    format_name = "vmdk"
    description = "VMware virtual disk image"
    priority = 30

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect VMDK images."""
        # Reuse the qcow prefix when it contains the complete sparse header.
        prefix = source.read_probe(0, VMDK_SPARSE_HEADER_SIZE)
        if prefix[:4] in VMDK_MAGICS:
            return self._sparse_info(source, prefix)
        # Accept the usual heading and exclude unrelated headers before parsing the preamble.
        first = prefix[:2]
        if first == b"# ":
            start = 0
            decoder = None
        elif first in (b"\0\0", b"\0", b""):
            return None
        elif first not in VMDK_PREFIXES and first[0] not in b"# \t\r\n\v\f" and 0 not in first:
            return None
        elif len(first) == 1:
            # A single candidate byte cannot establish a field, a mark or a comment.
            start = decoder = None
        else:
            start, decoder = _vmdk_descriptor_preamble(prefix, first)
            if start == -1:
                return None
        header = source.read_probe(0, VMDK_DESCRIPTOR_READ_SIZE)
        # A full UTF-16 probe has already examined every code unit in the preamble window.
        if start is None and (decoder is None or len(prefix) < VMDK_SPARSE_HEADER_SIZE) and len(header) > len(prefix):
            # A single "C" can introduce either a CID field or a COWD sparse header.
            if header[:4] in VMDK_MAGICS:
                return self._sparse_info(source, header)
            start, decoder = _vmdk_descriptor_preamble(header, header[:2])
            if start == -1:
                return None
        text = _vmdk_descriptor_text(header, decoder)
        # Long runs of UTF-16 whitespace may hide the first field or the interpreter path.
        if start is None:
            start, _ = _vmdk_descriptor_preamble(text, text[:2])
            if start == -1:
                return None
        if VMDK_DESCRIPTOR_MAGIC in text or (b"createType=" in text and b"CID=" in text):
            source_size = source.get_size()
            try:
                complete = (
                    source_size == len(header)
                    if source_size is not None
                    else len(header) < VMDK_DESCRIPTOR_READ_SIZE and len(source.read(len(header), 1)) == 0
                )
            except RangeNotSupportedError:
                # A server ignoring Range can still confirm the full descriptor length.
                complete = source.get_size() == len(header)
            virtual_size = None
            if complete:
                # The first field or comment cannot be an extent. Start at the next line.
                offset = text.find(b"\n", start or 0)
                if offset >= 0:
                    virtual_size = _vmdk_descriptor_virtual_size(text, offset + 1)
            return self.build_info(
                source,
                0.95,
                {"descriptor": True},
                file_size=source_size,
                virtual_size=virtual_size,
            )
        return None

    def _sparse_info(self, source: ByteSource, header: bytes) -> ImageInfo:
        """Read sparse capacity and grain size from the available header."""
        virtual_size, cluster_size = _vmdk_sparse_sizes(header)
        return self.build_info(source, virtual_size=virtual_size, cluster_size=cluster_size)


def _needs_wider_header(header: bytes) -> bool:
    """Check whether a short HTTP prefix can still hide fixed header fields."""
    if _VDI_SIGNATURE.startswith(header[64:68]):
        if len(header) < 72:
            return True
        minor, major = VDI_VERSION.unpack_from(header, 68)
        offset = _vdi_size_offset(major, minor)
        return offset is not None and len(header) < offset + 12
    # Only extend a non-VDI header if it can supply fields for a later detector.
    return (
        (len(header) < 108 and header.startswith(LUKS_MAGIC))
        or (len(header) < 96 and header.startswith(BOCHS_MAGIC))
        or (len(header) < CLOOP_HEADER_OFFSET + 8 and header.startswith(_CLOOP_PREFIX))
    )


def _complete_http_header(source: ByteSource, header: bytes) -> bytes:
    """Use the longer response if either request reveals the image length."""
    if len(header) < 72:
        signature = source.read_signature(72)
        if len(signature) > len(header):
            header = signature
    size = source.get_size()
    if size is not None and HEADER_PROBE_SIZE < size <= ByteSource.CACHEABLE_READ_LIMIT and _needs_wider_header(header):
        return source.read_probe(0, size)
    return header


class VdiDetector(FormatDetector):
    """Detector for VirtualBox VDI images."""

    format_name = "vdi"
    description = "VirtualBox disk image"
    priority = 40

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect VDI images."""
        # Two sectors cover the usual VHD dynamic header. Keep small footers in
        # the same bounded prefix for readers that cannot seek beyond offset zero.
        size = source.get_size()
        probe_size = HEADER_PROBE_SIZE
        if size is not None and HEADER_PROBE_SIZE < size <= ByteSource.CACHEABLE_READ_LIMIT:
            # A previous two-sector probe may already cover all the fields we use.
            if not source.http_size_was_unknown or source.read_cached(0, HEADER_PROBE_SIZE) is None:
                probe_size = size
        header = source.read_probe(0, probe_size)
        length = len(header)
        # The fixed header fields checked here all fit in the first sector.
        if length < SECTOR_SIZE:
            if length < 72 and size is not None and size < 72:
                return None
            if source.http_size_was_unknown and probe_size == HEADER_PROBE_SIZE:
                header = _complete_http_header(source, header)
            elif length < 72:
                # The size check above still holds for ordinary readers. Keep signature overrides intact.
                header = source.read(0, 72) if type(source) is ByteSource else source.read_signature(72)
            if len(header) < 72:
                return None
        if header[64:68] != _VDI_SIGNATURE:
            return None
        minor, major = VDI_VERSION.unpack_from(header, 68)
        virtual_size, cluster_size = _vdi_header_sizes(header, major, minor)
        return self.build_info(
            source,
            details={"major_version": major, "minor_version": minor},
            virtual_size=virtual_size,
            cluster_size=cluster_size,
        )


def _http_vpc_footer(source: ByteSource, offset: int) -> tuple[bytes, str]:
    """Prefer the leading VHD footer if the final sector probe revealed it."""
    # The initial sector request is cached. Repeating the probe uses any longer
    # prefix obtained during recovery and respects the adapter's read overrides.
    try:
        trailing = _read_footer(source, offset, VPC_COOKIES)
    except RangeNotSupportedError:
        leading = source.read_probe(0, SECTOR_SIZE)
        if not leading.startswith(VPC_COOKIES):
            raise
        return leading, "footer"
    leading = source.read_probe(0, SECTOR_SIZE)
    return (leading, "footer") if leading.startswith(VPC_COOKIES) else (trailing, "fixed")


class VpcDetector(FormatDetector):
    """Detector for VPC and VHD images."""

    format_name = "vpc"
    aliases = ("vhd",)
    description = "Microsoft Virtual PC / VHD image"
    priority = 50

    def detect(self, source: ByteSource, *, cached_footer: bool = False) -> ImageInfo | None:
        """Detect VPC/VHD images. With ``cached_footer=True``, check the final sector from the cache."""
        footer = source.read_probe(0, 512)
        if len(footer) < 9 and footer != VPC_COOKIES[0]:
            # The first probe can reveal the length before we try the longer cookie.
            short_cookie, long_cookie = VPC_COOKIES
            if len(footer) < 8:
                size = source.get_size()
                if size is not None and size < 8:
                    return None
                if short_cookie.startswith(footer):
                    footer = source.read_signature(8)
            if long_cookie.startswith(footer):
                footer = source.read_signature(9)
        if footer.startswith(VPC_COOKIES):
            fallback = "footer"
        else:
            size = source.get_size()
            if not isinstance(size, int):
                return None
            # The first probe also covers a one-sector image unless the adapter overrides it.
            if size <= 512 and (size < 512 or type(source) is ByteSource):
                return None
            fallback = "fixed"
            if cached_footer:
                footer = source.read_probe(size - 512, 512, cached_only=True)
            elif source.http_size_was_unknown and len(footer) < 9:
                footer, fallback = _http_vpc_footer(source, size - 512)
            else:
                footer = _read_footer(source, size - 512, VPC_COOKIES)
            if not footer.startswith(VPC_COOKIES):
                return None
        disk_type = _vpc_footer_disk_type(footer)
        dynamic_header = _vpc_dynamic_header(source, footer)
        has_dynamic_header = dynamic_header[:8] == VPC_DYNAMIC_COOKIE
        cluster_size = _vpc_dynamic_cluster_size(dynamic_header)
        subformat = _vpc_subformat_from_type(disk_type) or ("dynamic" if has_dynamic_header else fallback)
        return self.build_info(
            source,
            details={"subformat": subformat},
            virtual_size=_vpc_footer_virtual_size(footer),
            cluster_size=cluster_size,
        )


class VhdxDetector(FormatDetector):
    """Detector for VHDX images."""

    format_name = "vhdx"
    description = "Microsoft VHDX image"
    priority = 60

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect VHDX images."""
        if source.read_signature(8) == VHDX_MAGIC:
            virtual_size, cluster_size = _vhdx_metadata_sizes(source)
            return self.build_info(source, virtual_size=virtual_size, cluster_size=cluster_size)
        return None


class LuksDetector(FormatDetector):
    """Detector for LUKS images."""

    format_name = "luks"
    description = "LUKS encrypted block image"
    priority = 70

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect LUKS images."""
        header = source.read_probe(0, 108)
        if header[:6] == LUKS_MAGIC:
            virtual_size = None
            details = {}
            if len(header) >= 108:
                version = _read_u16be(header[6:8])
                details["version"] = version
                if version == 1:
                    payload_offset = _read_u32be(header[104:108])
                    source_size = source.get_size()
                    if isinstance(source_size, int):
                        payload_start = _sector_bytes(payload_offset)
                        if isinstance(payload_start, int) and source_size >= payload_start:
                            virtual_size = source_size - payload_start
            return self.build_info(source, details=details, virtual_size=virtual_size)
        return None


class BochsDetector(FormatDetector):
    """Detector for Bochs images."""

    format_name = "bochs"
    description = "Bochs disk image"
    read_only = True
    priority = 80

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect Bochs images."""
        header = source.read_probe(0, 512)
        if header.startswith(BOCHS_MAGIC):
            virtual_size, cluster_size = _bochs_header_sizes(header)
            return self.build_info(source, virtual_size=virtual_size, cluster_size=cluster_size)
        if header[:4] == _SPARSE_BOCHS_SIGNATURE:
            return self.build_info(source, details={"subformat": "sparse"})
        return None


class ParallelsDetector(FormatDetector):
    """Detector for Parallels images."""

    format_name = "parallels"
    description = "Parallels expandable disk image"
    priority = 90

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect Parallels images."""
        header = source.read_probe(0, 64)
        if header[:16] in PARALLELS_MAGICS:
            extended = header[:16] == b"WithouFreSpacExt"
            details = {"extended": extended}
            virtual_size = None
            cluster_size = None
            if len(header) >= 44:
                tracks = _read_u32le(header[28:32])
                sectors = _read_u64le(header[36:44])
                if not extended:
                    sectors &= 4294967295
                virtual_size = _sector_bytes(sectors)
                cluster_size = _sector_bytes(_nonzero(tracks))
            return self.build_info(source, details=details, virtual_size=virtual_size, cluster_size=cluster_size)
        return None


class CloopDetector(FormatDetector):
    """Detector for compressed loop images."""

    format_name = "cloop"
    description = "Compressed Loop image"
    read_only = True
    priority = 100

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect cloop images."""
        header = source.read_probe(0, len(CLOOP_MAGIC))
        if header == CLOOP_MAGIC:
            virtual_size, cluster_size = _cloop_sizes(source)
            return self.build_info(source, virtual_size=virtual_size, cluster_size=cluster_size)
        if header.startswith(_CLOOP_PREFIX):
            virtual_size, cluster_size = _cloop_sizes(source)
            return self.build_info(source, confidence=0.95, virtual_size=virtual_size, cluster_size=cluster_size)
        return None


class DmgDetector(FormatDetector):
    """Detector for DMG images."""

    format_name = "dmg"
    description = "Apple disk image (UDIF)"
    read_only = True
    priority = 110

    def detect(self, source: ByteSource, *, cached_footer: bool = False) -> ImageInfo | None:
        """Detect DMG images. With ``cached_footer=True``, check both trailer positions from the cache."""
        size = source.get_size()
        if not isinstance(size, int) or size < 512:
            return None
        for offset in (size - 512, size - 1024):
            if offset < 0:
                continue
            try:
                trailer = (
                    source.read_probe(offset, 512, cached_only=True)
                    if cached_footer
                    else _read_footer(source, offset, DMG_MAGIC)
                )
            except RangeNotSupportedError:
                # The preceding sector may already be available, even if the final one is not.
                if offset != size - 512 or size < 1024:
                    raise
                trailer_offset = size - 1024
                trailer = source.read_probe(trailer_offset, 512, cached_only=True)
                if trailer[:4] != DMG_MAGIC:
                    raise
            else:
                if trailer[:4] != DMG_MAGIC:
                    continue
                trailer_offset = offset
            virtual_size = None
            if len(trailer) >= DMG_SECTOR_COUNT_OFFSET + 8:
                virtual_size = _sector_bytes(
                    _nonzero(_read_u64be(trailer[DMG_SECTOR_COUNT_OFFSET : DMG_SECTOR_COUNT_OFFSET + 8]))
                )
            return self.build_info(source, details={"trailer_offset": trailer_offset}, virtual_size=virtual_size)
        return None


class RawDetector(FormatDetector):
    """Fallback detector for raw images."""

    format_name = "raw"
    description = "Raw disk image (fallback when no known signature matches)"
    priority = 1000

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Return a low-confidence raw fallback."""
        size = source.get_size()
        if size is not None and size % SECTOR_SIZE:
            # QEMU exposes a partial final sector as a full sector to the guest.
            size = (size + SECTOR_SIZE - 1) // SECTOR_SIZE * SECTOR_SIZE
            # Rounding can add a digit beyond Python's decimal conversion limit.
            try:
                str(size)
            except ValueError:
                size = None
        return self.build_info(source, confidence=0.1, virtual_size=size)


BUILTIN_DETECTORS = [
    QcowV1Detector(),
    Qcow2Detector(),
    QedDetector(),
    VmdkDetector(),
    VdiDetector(),
    VpcDetector(),
    VhdxDetector(),
    LuksDetector(),
    BochsDetector(),
    ParallelsDetector(),
    CloopDetector(),
    DmgDetector(),
    RawDetector(),
]


# Compare class identities without invoking a custom metaclass's equality or hash methods.
_RECHECK_TYPES = frozenset(id(type(item)) for item in BUILTIN_DETECTORS if not isinstance(item, RawDetector))


def recheck_builtin(
    detector: FormatDetector,
    source: ByteSource,
    missing: tuple[int, int] | None,
    prefix: bytes | None,
    magic: bytes | None,
) -> ImageInfo | None:
    """Reconsider a built-in detector without repeating a previously refused request."""
    # The qcow v1 signature includes the version. The other checks here need only the magic bytes.
    # Only exact built-in classes can be repeated. Custom detectors may have side effects.
    cls = type(detector)
    if cls is QcowV1Detector:
        if prefix is not None and prefix != _QCOW_V1_SIGNATURE:
            return None
    elif cls is Qcow2Detector:
        if magic is not None and magic != QCOW_MAGIC:
            return None
    elif cls is QedDetector:
        if magic is not None and magic != QED_MAGIC:
            return None
    elif id(cls) not in _RECHECK_TYPES:
        return None
    if missing and source.read_cached(*missing) is None:
        # The prefix can now cover a signature even when the whole sector is unavailable.
        if type(detector) is DmgDetector or (type(detector) is VpcDetector and missing[0]):
            return detector.detect(source, cached_footer=True)
        return None
    return detector.detect(source)
