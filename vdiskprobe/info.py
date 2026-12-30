# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Detection result models."""

from collections.abc import Iterable, Mapping
from operator import index
import os
from struct import calcsize
from typing import Any, SupportsIndex

# FileIO converts integer-like names to a signed C int before trying a path.
_MAX_FILE_DESCRIPTOR = (1 << (8 * calcsize("i") - 1)) - 1


class ImageInfo:
    """Mutable detection result with JSON-friendly serialisation.

    Parameters
    ----------
    format_name : str
        Canonical image format name.
    description : str
        Human-readable format description.
    confidence : float or None, optional
        Confidence score between ``0`` and ``1``. Passing ``None`` selects ``1.0``.
    read_only : bool, optional
        Whether the format is treated as read-only by QEMU.
    detector : str, optional
        Detector class name that produced the result.
    source_name : str, bytes, os.PathLike or SupportsIndex, optional
        Source label, original filename or file descriptor.
    details : mapping, optional
        Additional structured metadata.
    aliases : iterable of str, optional
        Alternative format names.
    file_size : int, optional
        Logical source length in bytes when known.
    disk_size : int, optional
        Host disk allocation in bytes when known.
    virtual_size : int, optional
        Guest-visible image size in bytes when known.
    cluster_size : int, optional
        Image cluster size in bytes when known.
    """

    def __init__(
        self,
        format_name: str,
        description: str,
        confidence: float | None = 1.0,
        read_only: bool = False,
        detector: str | None = None,
        source_name: str | bytes | os.PathLike[str] | os.PathLike[bytes] | SupportsIndex | None = None,
        details: Mapping[str, Any] | None = None,
        aliases: Iterable[str] | None = None,
        file_size: Any = None,
        disk_size: Any = None,
        virtual_size: Any = None,
        cluster_size: Any = None,
    ) -> None:
        """Initialise an image information record.

        Parameters
        ----------
        format_name : str
            Canonical image format name.
        description : str
            Human-readable format description.
        confidence : float or None, optional
            Confidence score between ``0`` and ``1``. Passing ``None`` selects ``1.0``.
        read_only : bool, optional
            Whether the format is treated as read-only.
        detector : str, optional
            Detector class name.
        source_name : str, bytes, os.PathLike or SupportsIndex, optional
            Source label, original filename or file descriptor.
        details : mapping, optional
            Additional structured metadata.
        aliases : iterable of str, optional
            Alternative format names.
        file_size : object, optional
            Logical source length in bytes.
        disk_size : object, optional
            Host disk allocation in bytes.
        virtual_size : object, optional
            Guest-visible image size in bytes.
        cluster_size : object, optional
            Image cluster size in bytes.
        """
        self.format = format_name
        self.description = description
        if confidence is None:
            confidence = 1.0
        self.confidence = float(confidence)
        self.read_only = bool(read_only)
        self.detector = detector or "unknown"
        self.source_name = source_name
        self.details = {} if details is None else details
        self.aliases = () if aliases is None else tuple(aliases)
        self.file_size = None if file_size is None else _size_int(file_size)
        self.disk_size = None if disk_size is None else _size_int(disk_size)
        self.virtual_size = None if virtual_size is None else _size_int(virtual_size)
        self.cluster_size = None if cluster_size is None else _size_int(cluster_size)

    def to_dict(self) -> dict[str, object]:
        """Convert the result into a JSON-friendly dictionary.

        Byte and path-like filenames are converted to text with ``os.fsdecode``.
        Integer-like file descriptors are returned as integers.

        Returns
        -------
        dict
            Serialisable representation of the image information.
        """
        name = self.source_name
        name_type = type(name)
        if name_type is bytes:
            name = os.fsdecode(name)
        elif name is not None and name_type is not str and name_type is not int:
            name = serialise_stream_name(name)
        return {
            "aliases": [*self.aliases],
            "confidence": self.confidence,
            "cluster_size": self.cluster_size,
            "description": self.description,
            "details": dict(self.details),
            "detector": self.detector,
            "disk_size": self.disk_size,
            "file_size": self.file_size,
            "format": self.format,
            "read_only": self.read_only,
            "source_name": name,
            "virtual_size": self.virtual_size,
        }

    def __repr__(self) -> str:
        """Return a debugging representation.

        Returns
        -------
        str
            Debugging representation.
        """
        return "ImageInfo(format={0!r}, detector={1!r})".format(self.format, self.detector)


def serialise_stream_name(name: Any) -> Any:
    """Convert a reader's descriptor or filename for human and JSON reports.

    Parameters
    ----------
    name : object
        Original stream name.

    Returns
    -------
    object
        An integer descriptor, a text filename or the original label.
    """
    name_type = type(name)
    is_path = issubclass(name_type, (str, bytes)) or hasattr(name_type, "__fspath__")
    if hasattr(name_type, "__index__"):
        try:
            descriptor = index(name)
        except Exception:
            if is_path:
                return os.fsdecode(name)
            raise
        if not is_path or 0 <= descriptor <= _MAX_FILE_DESCRIPTOR:
            return descriptor
    return os.fsdecode(name) if is_path else name


def _size_int(value: Any) -> int:
    """Convert a supplied size to an integer.

    Parameters
    ----------
    value : object
        Candidate integer value.

    Returns
    -------
    int
        The converted size.
    """
    # Avoid a decimal round trip for ordinary sizes. Larger values still
    # need to pass the interpreter's decimal conversion limit.
    if type(value) is int and value.bit_length() <= 64:
        return value
    return int(str(value))
