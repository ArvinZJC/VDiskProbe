# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Detection tests for VDiskProbe."""

import io
import struct
import unittest
import uuid
from vdiskprobe import ByteSource, detect
from vdiskprobe.detectors import DetectorRegistry, FormatDetector, build_default_registry
from vdiskprobe.detectors.formats import DmgDetector, QcowV1Detector, VdiDetector, VmdkDetector
from vdiskprobe.errors import RangeNotSupportedError
from tests._helpers import to_bytes


def put_bytes(payload, offset, data):
    """Write bytes into a synthetic image payload."""
    payload[offset : offset + len(data)] = data


class RandomAccessReader:
    """Simple random-access reader used by the tests."""

    def __init__(self, data, name=None):
        """Initialise the test reader.

        Parameters
        ----------
        data : bytes or bytearray
            Byte payload exposed by the reader.
        name : object, optional
            Friendly source name.
        """
        self._data = data
        self.name = name or "random-access"

    def read(self, offset, size):
        """Read bytes from the synthetic payload."""
        return self._data[offset : offset + size]

    def size(self):
        """Return the total synthetic payload size."""
        return len(self._data)


class ShortReadReader:
    """Return just one byte when a request exceeds a configurable threshold."""

    def __init__(self, data: bytes, limit: int, known_size: bool = True) -> None:
        self.data = data
        self.limit = limit
        self.size = len(data) if known_size else None

    def read(self, offset: int, size: int) -> bytes:
        count = 1 if size > self.limit else size
        return self.data[offset : offset + count]


class LateHeaderReader:
    """Return a full prefix at the chosen width and configurable short prefixes otherwise."""

    def __init__(self, data: bytes, width: int | None) -> None:
        self.data = data
        self.size: int | None = len(data)
        self.width = width
        self.short_reads: dict[int, int] = {}
        self.refused: int | None = None
        self.requests: list[tuple[int, int]] = []

    def read(self, offset: int, size: int) -> bytes:
        self.requests.append((offset, size))
        if offset or size == self.refused:
            raise RangeNotSupportedError("range refused")
        if self.width is None or size == self.width:
            return self.data[:size]
        return self.data[: self.short_reads.get(size, 1)]


class DetectionTests(unittest.TestCase):
    """Test cases for format detection."""

    def setUp(self):
        """Create a fresh detector registry for each test."""
        self.registry = build_default_registry()

    def test_seekable_file_objects_keep_position(self):
        """Ensure seekable file objects retain their original cursor."""
        handle = io.BytesIO(b"abcdefgh")
        handle.seek(3)
        source = ByteSource(handle, name="memory")
        self.assertEqual(b"abcd", source.read(0, 4))
        self.assertEqual(3, handle.tell())

    def test_detection_respects_read_overrides(self):
        """A cached input may differ from the bytes exposed by an adapter."""

        class TranslatingSource(ByteSource):
            def read(self, offset, size):
                return super().read(offset, size).replace(b"TEST", b"QFI\xfb")

        source = TranslatingSource(io.BytesIO(b"TEST" + struct.pack(">I", 3) + b"\0" * 24))
        self.assertEqual("qcow2", detect(source).format)
        self.assertEqual(b"QFI\xfb", source.read_signature(4))
        self.assertEqual("qcow2", detect(source).format)

    def test_vdi_respects_signature_overrides(self):
        """The 72-byte retry can return a signature supplied by an adapter."""

        class DecodedSignature(ByteSource):
            def read_signature(self, size: int) -> bytes:
                if size == 72:
                    return bytes(64) + struct.pack("<IHH", 0xBEDA107F, 1, 1)
                return super().read_signature(size)

        source = DecodedSignature(ShortReadReader(bytes(1024), 33, known_size=False))
        self.assertEqual("vdi", detect(source).format)

    def test_detection_respects_footer_probe_overrides(self):
        """Even a fully cached image must go through the adapter's footer probe."""

        class TranslatedFooter(ByteSource):
            def read_probe(self, offset, size, cached_only=False):
                data = super().read_probe(offset, size, cached_only)
                return data.replace(b"MASK", b"koly") if offset else data

        payload = bytes(1536) + b"MASK".ljust(512, b"\0")
        source = TranslatedFooter(io.BytesIO(payload))
        self.assertEqual("dmg", detect(source).format)
        self.assertEqual("dmg", detect(source).format)

    def test_signature_read_uses_the_available_length(self):
        """A signature probe does not need a separate length request."""
        source = ByteSource(ShortReadReader(b"QED\0", 4))
        self.assertEqual(b"", source.read_signature(0))
        with self.assertRaises(ValueError):
            source.read_signature(-1)
        self.assertEqual(b"Q", source.read_signature(8))
        self.assertEqual(4, source.get_size())
        self.assertEqual(b"", source.read_signature(8))
        self.assertEqual(b"QED\0", source.read_signature(4))

    def test_probe_cache_is_bounded(self):
        """Only cacheable probes can use a longer prefix, including cache-only probes."""
        reader = ShortReadReader(b"abcdefgh", 6)
        source = ByteSource(reader)
        self.assertEqual(b"abcdef", source.read(0, 6))
        self.assertEqual(b"bcdef", source.read_probe(1, 65536, cached_only=True))
        self.assertIsNone(source.read_cached(1, 65536))
        self.assertEqual(b"", source.read_probe(1, 65537, cached_only=True))
        self.assertEqual(b"b", source.read_probe(1, 65537))
        self.assertEqual(b"bcdef", source.read_probe(1, 65536))
        self.assertEqual(b"b", source.read_cached(1, 65536))
        for offset, size in ((-1, 1), (0, -1)):
            for cached_only in (False, True):
                with self.assertRaises(ValueError):
                    source.read_probe(offset, size, cached_only=cached_only)

    def test_partial_dynamic_header_preserves_subformat(self):
        """The cookie identifies a dynamic image even when the block size is missing."""
        prefix = b"conectix".ljust(512, b"\0") + b"cxsparse"
        reader = ShortReadReader(prefix.ljust(2048, b"\0"), len(prefix))
        source = ByteSource(reader)
        self.assertEqual(prefix, source.read(0, len(prefix)))
        reader.limit = 1
        self.assertEqual(b"c", source.read(512, 36))
        info = detect(source)
        self.assertEqual("vpc", info.format)
        self.assertEqual("dynamic", info.details["subformat"])
        self.assertIsNone(info.cluster_size)

    def test_vhd_cookie_takes_precedence_over_a_zero_size_hint(self):
        """A size hint cannot invalidate an eight-byte signature already read."""
        reader = ShortReadReader(b"conectix", 512)
        reader.size = 0
        self.assertEqual("vpc", detect(reader).format)

    def test_vhd_cookie_must_fit_the_known_length(self):
        """Skip a nine-byte cookie probe when even the complete image is shorter."""

        class LimitedReader(ShortReadReader):
            def read(self, offset: int, size: int) -> bytes:
                if size == 9:
                    raise IOError("unexpected nine-byte probe")
                return super().read(offset, size)

        for length in (2, 7, 8):
            for limit in (1, 512):
                self.assertEqual("raw", detect(LimitedReader(b"connectix"[:length], limit)).format)
        for signature in (b"conectix", b"connectix"):
            self.assertEqual("vpc", detect(ShortReadReader(signature, len(signature))).format)

    def test_shorter_reads_preserve_signatures_in_the_prefix(self):
        """A wider probe may return less than a successful earlier read."""
        for signature, expected in (
            (b"QFI\xfb\0\0\0\1", "qcow"),
            (b"QFI\xfb\0\0\0\3", "qcow2"),
            (b"KDMV", "vmdk"),
            (b"\0" * 64 + struct.pack("<IHH", 0xBEDA107F, 1, 1), "vdi"),
            (b"conectix", "vpc"),
            (b"LUKS\xba\xbe", "luks"),
            (b"Bochs Virtual HD Image", "bochs"),
            (b"WithoutFreeSpace", "parallels"),
            (b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop ", "cloop"),
        ):
            reader = ShortReadReader(signature.ljust(2048, b"\0"), len(signature))
            source = ByteSource(reader)
            self.assertEqual(signature, source.read(0, len(signature)))
            self.assertEqual(expected, detect(source).format)
            self.assertEqual(signature[:1], source.read(0, 1024))
            self.assertEqual(expected, detect(source).format)

    def test_short_footer_read_uses_bytes_at_the_correct_offset(self):
        """A cached footer signature need not cover the entire sector."""
        for signature, expected in ((b"conectix", "vpc"), (b"koly", "dmg")):
            prefix = b"\0" * 17 + signature
            reader = ShortReadReader(prefix.ljust(17 + 512, b"\0"), len(prefix))
            source = ByteSource(reader)
            self.assertEqual(prefix, source.read(0, len(prefix)))
            self.assertEqual(signature[:1], source.read(17, 512))
            self.assertEqual(expected, detect(source).format)
            self.assertEqual(signature[:1], source.read_cached(17, 512))

    def test_late_signature_wins_on_first_inspection(self) -> None:
        """Short reads can hide a higher-priority header until a wider probe."""
        for signature, expected in (
            (b"QFI\xfb\0\0\0\1", "qcow"),
            (b"QFI\xfb\0\0\0\3", "qcow2"),
            (b"QED\0", "qed"),
            (b"KDMV", "vmdk"),
        ):
            # Both signatures are present when the VDI probe fills the cache.
            payload = signature.ljust(64, b"\0") + struct.pack("<IHH", 0xBEDA107F, 1, 1)
            reader = LateHeaderReader(payload.ljust(4096, b"\0"), 4096)
            source = ByteSource(reader)
            first = detect(source)
            self.assertEqual(expected, first.format)
            requests = list(reader.requests)
            self.assertEqual(first.to_dict(), detect(source).to_dict())
            self.assertEqual(requests, reader.requests)

    def test_recheck_completes_current_vdi_probe(self) -> None:
        """The VMDK recheck can supply a VDI signature or its missing size fields."""
        header = b"\0#\0 ".ljust(64, b"\0") + struct.pack("<IHH", 0xBEDA107F, 1, 1)
        header = header.ljust(368, b"\0") + struct.pack("<QI", 8388608, 1048576)
        for count, refused in ((2, None), (2, 72), (72, None)):
            reader = LateHeaderReader(header.ljust(1024, b"\0"), 65536)
            reader.short_reads[1024] = count
            reader.refused = refused
            source = ByteSource(reader)
            info = detect(source)
            self.assertEqual(("vdi", 8388608, 1048576), (info.format, info.virtual_size, info.cluster_size))
            requests = list(reader.requests)
            self.assertEqual(1, requests.count((0, 65536)))
            self.assertEqual(int(count < 72), requests.count((0, 72)))
            self.assertEqual(info.to_dict(), detect(source).to_dict())
            self.assertEqual(requests, reader.requests)

    def test_recheck_respects_registry_order(self) -> None:
        """A match found on a recheck can also reveal a higher-priority signature."""
        visits = []

        class Probe(FormatDetector):
            def detect(self, source: ByteSource) -> None:
                visits.append(source.read(0, 128))
                return None

        vdi = VdiDetector()
        vdi.priority = 25
        registry = DetectorRegistry([vdi, VmdkDetector(), Probe()])
        heading = "# Disk DescriptorFile\n".encode("utf-16-be")
        payload = heading.ljust(64, b"\0") + struct.pack("<IHH", 0xBEDA107F, 1, 1)
        reader = LateHeaderReader(payload.ljust(1024, b"\0"), 65536)
        reader.short_reads[128] = 2
        adapter = ByteSource(reader)
        self.assertEqual("vdi", registry.detect(adapter).format)
        self.assertEqual([payload[:2]], visits)
        self.assertEqual("vdi", registry.detect(adapter).format)
        self.assertEqual([payload[:2]], visits)

        unknown = LateHeaderReader(b"\0#\0 ".ljust(256, b"\0"), 65536)
        unknown.short_reads[128] = 2
        with self.assertRaises(RuntimeError):
            registry.detect(ByteSource(unknown))
        self.assertEqual([payload[:2], unknown.data[:2]], visits)

    def test_recheck_uses_four_byte_qed_signature(self) -> None:
        """A short eight-byte read must not hide a later four-byte signature."""
        header = b"QED\0" + struct.pack("<I40xQ", 4096, 8388608)
        reader = LateHeaderReader(header.ljust(1024, b"\0"), 56)
        reader.short_reads[28] = 4
        info = detect(reader)
        self.assertEqual(("qed", 8388608, 4096), (info.format, info.virtual_size, info.cluster_size))
        self.assertEqual((0, 56), reader.requests[-1])

    def test_recheck_keeps_completed_descriptor_match(self) -> None:
        """Rechecking earlier detectors must not retry a refused descriptor end probe."""
        payload = "# Disk DescriptorFile\nRW 31 ZERO\n".encode("utf-16-be")
        reader = LateHeaderReader(payload, 65536)
        reader.short_reads[1024] = 2
        reader.size = None
        info = detect(reader)
        self.assertEqual("vmdk", info.format)
        self.assertIsNone(info.virtual_size)
        self.assertEqual(1, reader.requests.count((len(payload), 1)))

    def test_late_signature_before_fallback(self) -> None:
        """A later prefix can resolve a previous miss or a refused footer."""
        for signature, expected, count in (
            (b"\0" * 64 + struct.pack("<IHH", 0xBEDA107F, 1, 1), "vdi", 512),
            (b"conectix".ljust(16, b"\0") + b"\xff" * 8, "vpc", 108),
            (b"vhdxfile", "vhdx", 108),
            (b"LUKS\xba\xbe", "luks", 64),
            (b"Bochs Virtual HD Image", "bochs", 64),
            (b"WithoutFreeSpace", "parallels", 83),
        ):
            reader = LateHeaderReader(signature.ljust(4096, b"\0"), count)
            source = ByteSource(reader)
            self.assertEqual(expected, detect(source).format)
            self.assertEqual(expected, detect(source).format)

    def test_late_signature_inside_refused_vhd_footer(self) -> None:
        """A later prefix can cover the cookie without filling the final sector."""
        for cookie in (b"conectix", b"connectix"):
            footer = (cookie.ljust(16, b"\0") + b"\xff" * 8).ljust(48, b"\0") + struct.pack(">Q", 8192)
            reader = LateHeaderReader(b"." * 48 + footer.ljust(512, b"\0"), 108)
            source = ByteSource(reader)
            info = detect(source)
            self.assertEqual(("vpc", "fixed", 8192), (info.format, info.details["subformat"], info.virtual_size))
            self.assertEqual(1, reader.requests.count((48, 512)))
            self.assertEqual(info.to_dict(), detect(source).to_dict())

    def test_late_signature_inside_refused_dmg_trailer(self) -> None:
        """The final or preceding sector can become recognisable after a range refusal."""

        class Probe(FormatDetector):
            priority = 120

            def detect(self, source: ByteSource) -> None:
                source.read(0, 128)

        registry = DetectorRegistry([DmgDetector(), Probe()])
        for distance in (512, 1024):
            reader = LateHeaderReader(b"." * 96 + b"koly".ljust(distance, b"\0"), 128)
            info = detect(reader, registry=registry)
            self.assertEqual(("dmg", 96), (info.format, info.details["trailer_offset"]))
            self.assertEqual([(len(reader.data) - 512, 512), (0, 128)], reader.requests)

    def test_late_signature_with_custom_detectors(self) -> None:
        """Only earlier built-ins can be reconsidered, even without a raw fallback."""
        visits = []

        class Probe(FormatDetector):
            priority = 20

            def detect(self, source: ByteSource) -> None:
                visits.append(source.read(0, 128))
                return None

        class FirstProbe(QcowV1Detector):
            priority = 5

            def detect(self, source: ByteSource) -> None:
                visits.append(b"before")
                return None

        registry = DetectorRegistry([FirstProbe(), QcowV1Detector(), Probe()])
        payload = (b"QFI\xfb\0\0\0\1" + b"\0" * 16 + struct.pack(">QB", 8192, 12)).ljust(128, b"\0")
        info = registry.detect(ByteSource(LateHeaderReader(payload, 128)))
        self.assertEqual(("qcow", 8192, 4096), (info.format, info.virtual_size, info.cluster_size))
        self.assertEqual([b"before", payload], visits)

        unknown = b"x" * 128
        with self.assertRaises(RuntimeError):
            registry.detect(ByteSource(LateHeaderReader(unknown, 128)))
        self.assertEqual([b"before", payload, b"before", unknown], visits)

    def test_late_signature_keeps_unrelated_refusals_deferred(self) -> None:
        """A recheck must not repeat a refused read or hide a later match."""
        for signature, width, refused, expected in (
            (b"KDMV", 28, 32, "vmdk"),
            (b"LUKS\xba\xbe", 108, 512, "luks"),
        ):
            reader = LateHeaderReader(signature.ljust(4096, b"\0"), width)
            reader.refused = refused
            self.assertEqual(expected, detect(reader).format)
            self.assertEqual(1, reader.requests.count((0, refused)))

    def test_late_signature_after_a_refused_first_read(self) -> None:
        """A full response can satisfy the first probe even after a refusal."""

        reader = LateHeaderReader(b"QFI\xfb\0\0\0\1".ljust(4096, b"\0"), None)
        reader.refused = 33
        self.assertEqual("qcow", detect(reader).format)
        self.assertEqual(1, reader.requests.count((0, 33)))

    def test_late_signature_defers_new_range_error(self) -> None:
        """A refused range during recovery still prevents a raw result."""
        reader = LateHeaderReader(b"QED\0".ljust(128, b"\0"), 28)
        reader.refused = 56
        with self.assertRaises(RangeNotSupportedError):
            detect(reader)
        self.assertEqual(1, reader.requests.count((0, 56)))

    def test_late_signature_needs_metadata_after_refusal(self) -> None:
        """A recovered signature can still require a separate size probe."""
        reader = LateHeaderReader(b"QED\0".ljust(128, b"\0"), 28)
        reader.refused = 4
        self.assertEqual("qed", detect(reader).format)
        self.assertEqual(1, reader.requests.count((0, 4)))
        self.assertEqual(1, reader.requests.count((0, 56)))

    def test_late_signature_prevents_unrelated_reads(self) -> None:
        """A completed header probe can rule out further detector calls."""

        class NoTailReader(LateHeaderReader):
            def read(self, offset: int, size: int) -> bytes:
                if offset:
                    raise IOError("unexpected tail read")
                return super().read(offset, size)

        payload = b"QFI\xfb\0\0\0\3".ljust(131072, b"\0")
        for width in (28, 72, 1024):
            reader = NoTailReader(payload, width)
            self.assertEqual("qcow2", detect(reader).format)
            self.assertEqual((0, width), reader.requests[-1])

    def test_late_signature_preserves_read_overrides(self) -> None:
        """Cached bytes can differ from the header exposed by a source subclass."""

        class Translated(ByteSource):
            def read(self, offset: int, size: int) -> bytes:
                return super().read(offset, size).replace(b"MASK", b"KDMV")

        payload = b"MASK".ljust(4096, b"\0")
        self.assertEqual("vmdk", detect(Translated(LateHeaderReader(payload, 4096))).format)

    def test_qcow_v1_detection(self):
        """Detect qcow v1 images."""
        info = detect(io.BytesIO(b"QFI\xfb" + struct.pack(">I", 1)), registry=self.registry, name="qcow")
        self.assertEqual("qcow", info.format)
        self.assertEqual(1, info.details["version"])

    def test_qcow_v1_size_metadata(self):
        """Extract qcow v1 size metadata when the header is complete."""
        payload = bytearray(b"\x00" * 64)
        payload[0:4] = b"QFI\xfb"
        payload[4:8] = struct.pack(">I", 1)
        payload[24:32] = struct.pack(">Q", 1024 * 1024 * 1024)
        payload[32] = 12
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="qcow")
        self.assertEqual(1024 * 1024 * 1024, info.virtual_size)
        self.assertEqual(4096, info.cluster_size)
        self.assertEqual(len(payload), info.file_size)
        self.assertIsNone(info.disk_size)

    def test_qcow2_detection(self):
        """Detect qcow2 images."""
        info = detect(io.BytesIO(b"QFI\xfb" + struct.pack(">I", 3)), registry=self.registry, name="qcow2")
        self.assertEqual("qcow2", info.format)
        self.assertEqual(3, info.details["version"])

    def test_qcow2_size_metadata(self):
        """Extract qcow2 virtual size and cluster size."""
        virtual_size = 10 * 1024 * 1024 * 1024
        payload = bytearray(b"\x00" * 512)
        payload[0:4] = b"QFI\xfb"
        payload[4:8] = struct.pack(">I", 3)
        payload[20:24] = struct.pack(">I", 16)
        payload[24:32] = struct.pack(">Q", virtual_size)
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="qcow2")
        payload_dict = info.to_dict()
        self.assertEqual("qcow2", info.format)
        self.assertEqual(virtual_size, info.virtual_size)
        self.assertEqual(65536, info.cluster_size)
        self.assertEqual(len(payload), info.file_size)
        self.assertIsNone(info.disk_size)
        self.assertEqual(len(payload), payload_dict["file_size"])
        self.assertEqual(virtual_size, payload_dict["virtual_size"])
        self.assertEqual(65536, payload_dict["cluster_size"])

    def test_qed_size_metadata(self):
        """Extract QED virtual size and cluster size."""
        virtual_size = 8 * 1024 * 1024 * 1024
        payload = bytearray(b"\x00" * 64)
        put_bytes(payload, 0, b"QED\x00")
        put_bytes(payload, 4, struct.pack("<I", 65536))
        put_bytes(payload, 48, struct.pack("<Q", virtual_size))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.qed")
        self.assertEqual("qed", info.format)
        self.assertEqual(virtual_size, info.virtual_size)
        self.assertEqual(65536, info.cluster_size)
        self.assertEqual(len(payload), info.file_size)
        self.assertIsNone(info.disk_size)

    def test_vmdk_sparse_signature_in_descriptor_probe(self) -> None:
        """A single leading C can introduce either a CID field or a COWD header."""
        header = b"COWD" + struct.pack("<IIII", 1, 0, 4096, 128)
        reader = LateHeaderReader(header.ljust(4096, b"\0"), 65536)
        source = ByteSource(reader)
        info = detect(source)
        self.assertEqual("vmdk", info.format)
        self.assertEqual(4096 * 512, info.virtual_size)
        self.assertEqual(128 * 512, info.cluster_size)
        self.assertEqual(1.0, info.confidence)
        requests = list(reader.requests)
        self.assertEqual(1, requests.count((0, 65536)))
        self.assertEqual(info.to_dict(), detect(source).to_dict())
        self.assertEqual(requests, reader.requests)

    def test_vmdk_descriptor_probe_resolves_short_preambles(self) -> None:
        """Embedded descriptor text must not hide a script or an unrelated header."""
        for prefix, expected in (
            (b"#!/bin/sh\n", "raw"),
            (b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop ", "cloop"),
            (b"Container\n", "raw"),
            (b"#! comment\n", "vmdk"),
            (b"CID=fffffffe\n", "vmdk"),
        ):
            payload = prefix + b"# Disk DescriptorFile\nRW 2 ZERO\n"
            reader = LateHeaderReader(payload.ljust(4096, b"\0"), 65536)
            source = ByteSource(reader)
            info = detect(source)
            self.assertEqual(expected, info.format, prefix)
            self.assertEqual(info.to_dict(), detect(source).to_dict())
            self.assertEqual(1, reader.requests.count((0, 65536)))

    def test_vmdk_split_interpreter_path(self) -> None:
        """Whitespace can put the script's interpreter beyond the initial probe."""
        descriptor = b"# Disk DescriptorFile\nRW 12 ZERO\n"
        for spaces in (25, 26, 27, 64):
            prefix = b"#!" + b" " * spaces
            script = prefix + b"/bin/sh\n" + descriptor
            self.assertEqual("raw", detect(io.BytesIO(script)).format)
            comment = prefix + b"comment\n" + descriptor
            info = detect(io.BytesIO(comment))
            self.assertEqual(("vmdk", 6144), (info.format, info.virtual_size))

    def test_vmdk_byte_order_marks(self) -> None:
        """A byte order mark must not hide a script or an unrelated first line."""
        descriptor = "# Disk DescriptorFile\nRW 12 ZERO\n"
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for prefix, expected in (
                ("version=1\n", "vmdk"),
                ("  parentCID=ffffffff\n", "vmdk"),
                ("\u00a0version=1\n", "raw"),
                # U+0176 has the same low byte as "v" in UTF-16.
                ("\u0176ersion=1\n", "raw"),
                ("Container\n", "raw"),
                ("#!/bin/sh\n", "raw"),
                ("#!" + " " * 48 + "/bin/sh\n", "raw"),
                ("#! comment\n", "vmdk"),
                ("", "vmdk"),
            ):
                payload = ("\ufeff" + prefix + descriptor).encode(encoding)
                for visible in (1, 2, 28):
                    reader = LateHeaderReader(payload, 65536)
                    reader.short_reads[28] = visible
                    source = ByteSource(reader)
                    info = detect(source)
                    self.assertEqual(expected, info.format, (encoding, prefix, visible))
                    self.assertEqual(6144 if expected == "vmdk" else 512, info.virtual_size)
                    self.assertEqual(info.to_dict(), detect(source).to_dict())

    def test_vmdk_descriptor_without_line_feed(self) -> None:
        """A lone carriage return does not start an extent line."""
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            payload = "\ufeff# Disk DescriptorFile\rRW 8 ZERO".encode(encoding)
            info = detect(io.BytesIO(payload))
            self.assertEqual(("vmdk", None), (info.format, info.virtual_size))

    def test_vmdk_padded_descriptor_extents(self) -> None:
        """Count the first extent after blank lines, even when it follows a bare #! comment."""
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for padding in (" " * 31000, " \t\r\n" * 7750):
                for first, expected in (("RW 3 ZERO", 5120), ("RW 3", None)):
                    text = "\ufeff" + padding + "#!\r\n  " + first + "\n# Disk DescriptorFile\nRDONLY 7 ZERO\n"
                    payload = text.encode(encoding)
                    for width in (None, 65536):
                        reader = LateHeaderReader(payload, width)
                        source = ByteSource(reader)
                        info = detect(source)
                        self.assertEqual(("vmdk", expected), (info.format, info.virtual_size))
                        requests = list(reader.requests)
                        self.assertEqual(1, requests.count((0, 65536)))
                        self.assertEqual(info.to_dict(), detect(source).to_dict())
                        self.assertEqual(requests, reader.requests)

    def test_vmdk_mixed_padding(self) -> None:
        """A non-whitespace byte inside a long run of padding must still affect detection."""
        descriptor = " " * 4096 + "\n# Disk DescriptorFile\nRW 3 ZERO\n"
        for width in (1024, 2047, 2048, 2049):
            padding = (" \t\r\n\v\f" * 342)[:width]
            for lead, token, expected in (("", "x", "raw"), ("#!", "/", "raw"), ("#!", "note", "vmdk")):
                text = lead + padding + token + descriptor
                for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                    payload = ("\ufeff" + text).encode(encoding)
                    info = detect(io.BytesIO(payload))
                    self.assertEqual(expected, info.format, (width, token, encoding))

    def test_vmdk_utf16_comment(self) -> None:
        """Check complete UTF-16 characters before treating a comment as a script."""
        for encoding in ("utf-16-le", "utf-16-be"):
            # U+012F has the same low byte as a slash. The probe can end between its bytes.
            for initial, expected in (("\u012f", "vmdk"), ("/", "raw")):
                text = "#! " + initial + "bin/sh\n# Disk DescriptorFile\nRW 8 ZERO\n"
                payload = text.encode(encoding)
                for visible in (7, 8):
                    reader = LateHeaderReader(payload, 65536)
                    reader.short_reads[28] = visible
                    info = detect(reader)
                    self.assertEqual(expected, info.format, (encoding, initial, visible))
                    self.assertEqual(4096 if expected == "vmdk" else 512, info.virtual_size)

    def test_vmdk_sparse_size_metadata(self):
        """Extract VMDK sparse capacity and grain size."""
        payload = bytearray(b"\x00" * 512)
        put_bytes(payload, 0, b"KDMV")
        put_bytes(payload, 4, struct.pack("<I", 1))
        put_bytes(payload, 12, struct.pack("<Q", 4096))
        put_bytes(payload, 20, struct.pack("<Q", 128))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.vmdk")
        self.assertEqual("vmdk", info.format)
        self.assertEqual(4096 * 512, info.virtual_size)
        self.assertEqual(128 * 512, info.cluster_size)

    def test_signature_based_formats(self):
        """Detect several signature-based formats."""
        cases = [
            ("qed", b"QED\x00rest"),
            ("vmdk", b"KDMVrest"),
            ("vhdx", b"vhdxfilerest"),
            ("luks", b"LUKS\xba\xberest"),
            ("bochs", b"Bochs Virtual HD Image" + b"\x00" * 32),
            ("parallels", b"WithoutFreeSpace"),
            ("cloop", b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop file=$0 && mount -r -t iso9660 /dev/cloop $1\n"),
        ]
        for expected, payload in cases:
            info = detect(io.BytesIO(payload), registry=self.registry, name=expected)
            self.assertEqual(expected, info.format)

    def test_vmdk_descriptor_detection(self):
        """Detect descriptor-only VMDK files."""
        payload = b'# Disk DescriptorFile\nversion=1\nCID=fffffffe\ncreateType="monolithicFlat"\n'
        payload += b'RW 2048 FLAT "descriptor-flat.vmdk" 0\n'
        info = detect(io.BytesIO(payload), registry=self.registry, name="descriptor.vmdk")
        self.assertEqual("vmdk", info.format)
        self.assertTrue(info.details["descriptor"])
        self.assertEqual(2048 * 512, info.virtual_size)

    def test_narrower_probe_can_supply_the_signature(self):
        """A reader may return a complete signature only for smaller requests."""
        for signature, limit, expected in (
            (b"QFI\xfb\0\0\0\1", 32, "qcow"),
            (b"QFI\xfb\0\0\0\3", 28, "qcow2"),
            (b"\0" * 64 + struct.pack("<IHH", 0xBEDA107F, 1, 1), 95, "vdi"),
            (b"conectix", 8, "vpc"),
            (b"connectix", 9, "vpc"),
        ):
            for known_size in (True, False):
                reader = ShortReadReader(signature.ljust(2048, b"\0"), limit, known_size)
                source = ByteSource(reader)
                self.assertEqual(expected, detect(source).format)
                self.assertEqual(expected, detect(source).format)

    def test_vdi_detection(self):
        """Detect VDI images."""
        payload = bytearray(b"\x00" * 512)
        payload[0:8] = b"test.vdi"
        payload[64:68] = struct.pack("<I", 3201962111)
        payload[68:70] = struct.pack("<H", 1)
        payload[70:72] = struct.pack("<H", 1)
        payload[368:376] = struct.pack("<Q", 4 * 1024 * 1024 * 1024)
        payload[376:380] = struct.pack("<I", 1024 * 1024)
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.vdi")
        self.assertEqual("vdi", info.format)
        self.assertEqual(1, info.details["major_version"])
        self.assertEqual(4 * 1024 * 1024 * 1024, info.virtual_size)
        self.assertEqual(1024 * 1024, info.cluster_size)

    def test_vpc_footer_detection_with_random_access_reader(self):
        """Detect footer-based VPC images with a custom reader."""
        payload = bytearray(b"\x00" * 1024)
        put_bytes(payload, 512, b"conectix")
        put_bytes(payload, 512 + 48, struct.pack(">Q", 32 * 1024 * 1024))
        put_bytes(payload, 512 + 60, struct.pack(">I", 2))
        reader = RandomAccessReader(payload, name="disk.vhd")
        info = detect(reader, registry=self.registry)
        self.assertEqual("vpc", info.format)
        self.assertEqual("fixed", info.details["subformat"])
        self.assertEqual(32 * 1024 * 1024, info.virtual_size)
        self.assertEqual(len(payload), info.file_size)
        self.assertIsNone(info.disk_size)

    def test_vpc_dynamic_size_metadata(self):
        """Extract dynamic VHD current size and block size."""
        payload = bytearray(b"\x00" * 1024)
        put_bytes(payload, 0, b"conectix")
        put_bytes(payload, 48, struct.pack(">Q", 64 * 1024 * 1024))
        put_bytes(payload, 60, struct.pack(">I", 3))
        put_bytes(payload, 512, b"cxsparse")
        put_bytes(payload, 512 + 32, struct.pack(">I", 2 * 1024 * 1024))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="dynamic.vhd")
        self.assertEqual("vpc", info.format)
        self.assertEqual("dynamic", info.details["subformat"])
        self.assertEqual(64 * 1024 * 1024, info.virtual_size)
        self.assertEqual(2 * 1024 * 1024, info.cluster_size)

    def test_vhdx_size_metadata(self):
        """Extract VHDX metadata-region virtual size and block size."""
        metadata_region_guid = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E").bytes_le
        file_parameters_guid = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").bytes_le
        virtual_size_guid = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8").bytes_le
        payload = bytearray(b"\x00" * 458752)
        metadata_offset = 327680
        metadata_length = 131072
        block_size_offset = 65536
        virtual_size_offset = 65544
        put_bytes(payload, 0, b"vhdxfile")
        put_bytes(payload, 196608, b"regi")
        put_bytes(payload, 196616, struct.pack("<I", 1))
        put_bytes(payload, 196624, metadata_region_guid)
        put_bytes(payload, 196640, struct.pack("<Q", metadata_offset))
        put_bytes(payload, 196648, struct.pack("<I", metadata_length))
        put_bytes(payload, metadata_offset, b"metadata")
        put_bytes(payload, metadata_offset + 10, struct.pack("<H", 2))
        put_bytes(payload, metadata_offset + 32, file_parameters_guid)
        put_bytes(payload, metadata_offset + 48, struct.pack("<I", block_size_offset))
        put_bytes(payload, metadata_offset + 52, struct.pack("<I", 8))
        put_bytes(payload, metadata_offset + 64, virtual_size_guid)
        put_bytes(payload, metadata_offset + 80, struct.pack("<I", virtual_size_offset))
        put_bytes(payload, metadata_offset + 84, struct.pack("<I", 8))
        put_bytes(payload, metadata_offset + block_size_offset, struct.pack("<I", 2 * 1024 * 1024))
        put_bytes(payload, metadata_offset + virtual_size_offset, struct.pack("<Q", 128 * 1024 * 1024))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.vhdx")
        self.assertEqual("vhdx", info.format)
        self.assertEqual(128 * 1024 * 1024, info.virtual_size)
        self.assertEqual(2 * 1024 * 1024, info.cluster_size)

    def test_luks1_size_metadata(self):
        """Extract LUKS1 encrypted payload size."""
        payload = bytearray(b"\x00" * 4096)
        put_bytes(payload, 0, b"LUKS\xba\xbe")
        put_bytes(payload, 6, struct.pack(">H", 1))
        put_bytes(payload, 104, struct.pack(">I", 2))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.luks")
        self.assertEqual("luks", info.format)
        self.assertEqual(1, info.details["version"])
        self.assertEqual(4096 - 2 * 512, info.virtual_size)

    def test_bochs_size_metadata(self):
        """Extract Bochs growing-image disk and extent sizes."""
        payload = bytearray(b"\x00" * 512)
        put_bytes(payload, 0, b"Bochs Virtual HD Image")
        put_bytes(payload, 64, struct.pack("<I", 131072))
        put_bytes(payload, 68, struct.pack("<I", 512))
        put_bytes(payload, 80, struct.pack("<I", 65536))
        put_bytes(payload, 88, struct.pack("<Q", 20 * 1024 * 1024))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.bochs")
        self.assertEqual("bochs", info.format)
        self.assertEqual(20 * 1024 * 1024, info.virtual_size)
        self.assertEqual(65536, info.cluster_size)

    def test_parallels_size_metadata(self):
        """Extract Parallels sector count and track size."""
        payload = bytearray(b"\x00" * 64)
        put_bytes(payload, 0, b"WithoutFreeSpace")
        put_bytes(payload, 28, struct.pack("<I", 128))
        put_bytes(payload, 36, struct.pack("<Q", 8192))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.hds")
        self.assertEqual("parallels", info.format)
        self.assertEqual(8192 * 512, info.virtual_size)
        self.assertEqual(128 * 512, info.cluster_size)

    def test_cloop_size_metadata(self):
        """Extract cloop block count and block size."""
        payload = bytearray(b"\x00" * 144)
        put_bytes(payload, 0, b"#!/bin/sh\n#V2.0 Format\nmodprobe cloop file=$0 && mount -r -t iso9660 /dev/cloop $1\n")
        put_bytes(payload, 128, struct.pack(">I", 65536))
        put_bytes(payload, 132, struct.pack(">I", 10))
        info = detect(io.BytesIO(to_bytes(payload)), registry=self.registry, name="disk.cloop")
        self.assertEqual("cloop", info.format)
        self.assertEqual(10 * 65536, info.virtual_size)
        self.assertEqual(65536, info.cluster_size)

    def test_dmg_trailer_detection(self):
        """Detect DMG images through their trailer signature."""
        payload = bytearray(b"\x00" * 2048)
        put_bytes(payload, 2048 - 512, b"koly")
        put_bytes(payload, 2048 - 512 + 492, struct.pack(">Q", 4096))
        reader = RandomAccessReader(payload, name="disk.dmg")
        info = detect(reader, registry=self.registry)
        self.assertEqual("dmg", info.format)
        self.assertEqual(4096 * 512, info.virtual_size)

    def test_raw_sector_rounding(self):
        """Keep the exact byte length separate from guest-visible sectors."""
        for length, capacity in ((0, 0), (1, 512), (511, 512), (512, 512), (513, 1024)):
            info = detect(io.BytesIO(b"x" * length))
            self.assertEqual(("raw", length, capacity), (info.format, info.file_size, info.virtual_size))

    def test_vhd_creator_size_rules(self):
        """Only Virtual PC and older QEMU creators use non-saturated geometry."""
        for creator, expected in ((b"vpc ", 8390656), (b"qemu", 8390656), (b"qem2", 8388608), (b"win ", 8388608)):
            footer = bytearray(512)
            footer[:8] = b"conectix"
            footer[28:32] = creator
            struct.pack_into(">QHBB", footer, 48, 8388608, 241, 4, 17)
            self.assertEqual(expected, detect(io.BytesIO(to_bytes(footer))).virtual_size)
            for geometry in (b"\xff\xff\x10\xff", b"\0" * 4):
                footer[56:60] = geometry
                self.assertEqual(8388608, detect(io.BytesIO(to_bytes(footer))).virtual_size)

    def test_parallels_driver_supports_writes(self):
        """Match the QEMU driver capability in detection and format listings."""
        self.assertFalse(detect(io.BytesIO(b"WithoutFreeSpace")).read_only)
        formats = {item["format"]: item["read_only"] for item in self.registry.describe_formats()}
        self.assertFalse(formats["parallels"])
        self.assertTrue(formats["bochs"])

    def test_descriptor_preamble_boundary(self):
        """A version line can straddle the initial probe after a blank line."""
        descriptor = b'version=1\nCID=12345678\ncreateType="monolithicFlat"\nRW 2 FLAT disk\n'
        for spaces in range(20, 34):
            info = detect(io.BytesIO(b" " * spaces + b"\n" + descriptor))
            self.assertEqual(("vmdk", 1024), (info.format, info.virtual_size))

    def test_descriptor_terminator(self):
        """Ignore unrelated extent lines after the end of the text."""
        for terminator in (b"\0", b"\0\0"):
            text = b"# Disk DescriptorFile\nRW 2 FLAT disk\n" + terminator + b"\nRW 12 FLAT other\n"
            self.assertEqual(1024, detect(io.BytesIO(text)).virtual_size)

    def test_raw_fallback(self):
        """Fall back to raw when no detector matches."""
        info = detect(io.BytesIO(b"plain-data"), registry=self.registry, name="raw.img")
        self.assertEqual("raw", info.format)
        self.assertLess(info.confidence, 0.5)

    def test_registry_describes_formats(self):
        """Expose registry metadata for built-in formats."""
        formats = [item["format"] for item in self.registry.describe_formats()]
        self.assertIn("qcow2", formats)
        self.assertIn("raw", formats)


if __name__ == "__main__":
    unittest.main()
