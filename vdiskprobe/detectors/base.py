# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Base classes for format detectors."""

from logging import DEBUG
from collections.abc import Iterable, Mapping
from typing import Any, TypedDict
from vdiskprobe.errors import RangeNotSupportedError
from vdiskprobe.info import ImageInfo
from vdiskprobe.log import get_logger
from vdiskprobe.source import ByteSource


class DetectorMetadata(TypedDict):
    """Static metadata exposed when listing registered formats."""

    aliases: list[str]
    description: str
    format: str | None
    read_only: bool


LOG = get_logger("detectors")
_RECHECK_BUILTIN = None


class FormatDetector:
    """Base class for a format detector."""

    format_name = None
    aliases: tuple[str, ...] = ()
    description = ""
    read_only = False
    priority = 100

    def detect(self, source: ByteSource) -> ImageInfo | None:
        """Detect a format from a byte source.

        Parameters
        ----------
        source : ByteSource
            Byte source to inspect.

        Returns
        -------
        object
            ``ImageInfo`` instance or ``None`` when the detector does not
            match.
        """
        raise NotImplementedError

    def build_info(
        self,
        source: ByteSource,
        confidence: float = 1.0,
        details: Mapping[str, Any] | None = None,
        format_name: str | None = None,
        file_size: Any = None,
        disk_size: Any = None,
        virtual_size: Any = None,
        cluster_size: Any = None,
    ) -> ImageInfo:
        """Build a normalised detection result.

        Parameters
        ----------
        source : ByteSource
            Byte source being inspected.
        confidence : float, optional
            Confidence score for the match.
        details : mapping, optional
            Additional structured metadata.
        format_name : str, optional
            Explicit format name override.
        file_size : object, optional
            Logical source length in bytes.
        disk_size : object, optional
            Host disk allocation in bytes.
        virtual_size : object, optional
            Guest-visible image size in bytes.
        cluster_size : object, optional
            Image cluster size in bytes.

        Returns
        -------
        ImageInfo
            Detection result.
        """
        if file_size is None:
            file_size = source.get_size()
        if disk_size is None:
            disk_size = source.get_disk_size()
        # Keep constructor order here to avoid binding keywords on every match.
        return ImageInfo(
            format_name or self.format_name,
            self.description,
            confidence,
            self.read_only,
            self.__class__.__name__,
            source.name,
            details,
            self.aliases,
            file_size,
            disk_size,
            virtual_size,
            cluster_size,
        )

    def metadata(self) -> DetectorMetadata:
        """Return static detector metadata.

        Returns
        -------
        dict
            Format description payload.
        """
        return {
            "aliases": list(self.aliases),
            "description": self.description,
            "format": self.format_name,
            "read_only": self.read_only,
        }


class DetectorRegistry:
    """Ordered collection of format detectors."""

    def __init__(self, detectors: Iterable[FormatDetector] | None = None) -> None:
        """Initialise the registry.

        Parameters
        ----------
        detectors : iterable, optional
            Initial detector sequence.
        """
        self._detectors = []
        if detectors is not None:
            for detector in detectors:
                self.register(detector)

    def register(self, detector: FormatDetector) -> FormatDetector:
        """Register a detector and keep the registry sorted by priority.

        Parameters
        ----------
        detector : FormatDetector
            Detector instance to add.

        Returns
        -------
        FormatDetector
            Registered detector.
        """
        self._detectors.append(detector)
        self._detectors.sort(key=lambda item: item.priority)
        return detector

    def detect(self, source: ByteSource) -> ImageInfo:
        """Detect the format of a source with the registered detectors.

        Parameters
        ----------
        source : ByteSource
            Byte source to inspect.

        Returns
        -------
        ImageInfo
            First matching detection result.

        Raises
        ------
        RangeNotSupportedError
            If a detector needs a refused byte range and no later detector
            matches before the raw fallback or the end of the registry.
        RuntimeError
            If no detector matches and there is no deferred range error.
        """
        debug = LOG.isEnabledFor(DEBUG)
        revision = source.probe_revision
        refused = {}
        range_error = None
        try:
            for detector in self._detectors:
                if range_error is not None and detector.format_name == "raw":
                    raise range_error
                if debug:
                    LOG.debug("trying detector=%s source=%s", detector.__class__.__name__, source.name)
                try:
                    info = detector.detect(source)
                except RangeNotSupportedError as exc:
                    range_error = exc
                    refused[id(detector)] = source.last_refused_range
                    info = None
                if source.probe_revision != revision:
                    detector, info, range_error = _recheck_after_probe(
                        self._detectors, source, detector, info, refused, range_error
                    )
                    revision = source.probe_revision
                if info is not None:
                    if debug:
                        LOG.debug(
                            "detector=%s matched format=%s source=%s",
                            detector.__class__.__name__,
                            info.format,
                            source.name,
                        )
                    return info
            if range_error is not None:
                raise range_error
        finally:
            # The deferred exception's traceback points back to this frame and its byte source.
            del range_error
        raise RuntimeError("registry does not include a fallback raw detector")

    def describe_formats(self) -> list[DetectorMetadata]:
        """Describe the registered formats.

        Returns
        -------
        list
            Metadata for each named detector in detection order.
        """
        return [detector.metadata() for detector in self._detectors if detector.format_name]


def _recheck_after_probe(
    detectors: list[FormatDetector],
    source: ByteSource,
    detector: FormatDetector,
    info: ImageInfo | None,
    refused: dict[int, tuple[int, int] | None],
    range_error: RangeNotSupportedError | None,
) -> tuple[FormatDetector, ImageInfo | None, RangeNotSupportedError | None]:
    """Revisit earlier built-ins when more of the image becomes available."""
    # Format detectors import this module. Resolve the helper once on first use.
    global _RECHECK_BUILTIN
    if _RECHECK_BUILTIN is None:
        from vdiskprobe.detectors.formats import recheck_builtin

        _RECHECK_BUILTIN = recheck_builtin

    try:
        # A recheck can reveal more bytes or the image length.
        # Restart in priority order and skip the detector that just ran.
        last_probe = detector
        while True:
            # A subclass can transform cached bytes in read().
            if type(source) is ByteSource:
                # Read only cached bytes, even when the version is incomplete.
                prefix = source.read_probe(0, 8, True)
                magic = prefix[:4]
            else:
                prefix = magic = None
            revision = source.probe_revision
            # Stop at the current detector, or sooner if an earlier detector matches.
            candidates = iter(detectors)
            while True:
                candidate = next(candidates)
                if candidate is not last_probe:
                    missing = refused.get(id(candidate)) if refused else None
                    try:
                        earlier = _RECHECK_BUILTIN(candidate, source, missing, prefix, magic)
                    except RangeNotSupportedError as exc:
                        range_error = exc
                        refused[id(candidate)] = source.last_refused_range
                    else:
                        if earlier is not None:
                            detector, info = candidate, earlier
                    if source.probe_revision != revision:
                        last_probe = candidate
                        break
                if candidate is detector:
                    return detector, info, range_error
    finally:
        del range_error
