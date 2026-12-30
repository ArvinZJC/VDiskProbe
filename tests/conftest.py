# Copyright (c) 2026 IsArvin.
# This file is part of VDiskProbe. Please refer to the LICENCE file for licence information.

"""Shared fixtures for tests that reconfigure package logging."""

import logging
from collections.abc import Iterator

import pytest


@pytest.fixture
def package_logger() -> Iterator[logging.Logger]:
    """Isolate handlers and restore cached level decisions even if a test fails."""
    logger = logging.getLogger("vdiskprobe")
    handlers, level, propagate = logger.handlers, logger.level, logger.propagate
    logger.handlers = []
    try:
        yield logger
    finally:
        logger.handlers = handlers
        logger.propagate = propagate
        logger.setLevel(level)
