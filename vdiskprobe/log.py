# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Logging helpers for VDiskProbe."""

import logging
from typing import TextIO

LOGGER_NAME = "vdiskprobe"
NullHandler = logging.NullHandler


def _get_root_logger() -> logging.Logger:
    """Return the package root logger.

    Returns
    -------
    logging.Logger
        Root ``vdiskprobe`` logger with a null handler attached.
    """
    logger = logging.getLogger(LOGGER_NAME)
    for handler in logger.handlers:
        if isinstance(handler, NullHandler):
            return logger
    logger.addHandler(NullHandler())
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a VDiskProbe logger.

    Parameters
    ----------
    name : str, optional
        Child logger suffix.

    Returns
    -------
    logging.Logger
        The package logger or the child named by the suffix.
    """
    if not name:
        return _get_root_logger()
    return logging.getLogger("{0}.{1}".format(LOGGER_NAME, name))


def configure_logging(
    level: int | None = logging.INFO, stream: TextIO | None = None, propagate: bool = False
) -> logging.Logger:
    """Configure the VDiskProbe package logger.

    Parameters
    ----------
    level : int or None, optional
        Package logging level. ``None`` selects ``logging.INFO``.
    stream : TextIO, optional
        An explicit stream replaces the existing destination. ``None`` keeps
        the current stream or selects stderr for a new handler. Ignored
        when ``propagate`` is true.
    propagate : bool, optional
        If true, remove null handlers and the package stream handler and
        propagate records to ancestor loggers. Otherwise, attach or reuse
        the package stream handler and disable propagation.

    Returns
    -------
    logging.Logger
        The configured package logger.
    """
    if level is None:
        level = logging.INFO
    logger = _get_root_logger()
    if propagate:
        logger.propagate = True
        for handler in list(logger.handlers):
            if isinstance(handler, NullHandler) or getattr(handler, "_vdiskprobe_handler", False):
                logger.removeHandler(handler)
    else:
        logger.propagate = False
        active_handler = None
        for handler in logger.handlers:
            if isinstance(handler, logging.StreamHandler) and getattr(handler, "_vdiskprobe_handler", False):
                active_handler = handler
                break
        if active_handler is None:
            active_handler = logging.StreamHandler() if stream is None else logging.StreamHandler(stream)
            setattr(active_handler, "_vdiskprobe_handler", True)
            active_handler.setFormatter(logging.Formatter("%(asctime)s %(name)s [%(levelname)s] %(message)s"))
            logger.addHandler(active_handler)
        elif stream is not None:
            # Avoid setStream's flush of a caller-owned stream that may already be closed.
            active_handler.acquire()
            try:
                active_handler.stream = stream
            finally:
                active_handler.release()
    logger.setLevel(level)
    return logger


_get_root_logger()
