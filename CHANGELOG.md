# Changelog

Notable changes to VDiskProbe are grouped by release and type, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [PEP 440](https://peps.python.org/pep-0440/).

## Unreleased

[Compare 1.0.2 with the development branch](https://github.com/ArvinZJC/VDiskProbe/compare/v1.0.2...dev)

### Added

- Add `ByteSource.read_cached` for cache lookups, `ByteSource.read_probe` for reusing a partial cached prefix and `ByteSource.read_signature` for checking a fixed number of leading bytes.
- Expose the image length through `HttpRangeReader.known_size` without making a request. It returns `None` until the length is known.
- Accept custom HTTP responses that provide `status` and `headers` as an alternative to `getcode()` and `info()`.

### Changed

- Reduce reads for binary images by scanning the full VMDK descriptor window only when the header resembles descriptor text.
- Speed up detection of UTF-16 VMDK descriptors and descriptors with long runs of leading whitespace.
- Reuse compiled field layouts to reduce the cost of parsing VDI and VHD metadata.
- Reduce the overhead of reading uncached ranges at different offsets.
- Keep only the longest prefix as the cache grows. Record the lengths of shorter reads at offset zero to avoid storing duplicate bytes.
- Share file status between length and allocation checks. Allow one retry for I/O errors while obtaining a file descriptor or reading the file status. Skip the retry if the stream does not support `fileno()`.
- Reduce detector overhead when debug logging is disabled and avoid unnecessary decimal conversions of integer sizes.
- Reuse the origin host for successive HTTP range requests to the same URL.

### Fixed

- Round the `virtual_size` of raw images up to a whole 512-byte sector and keep `file_size` exact. If rounding exceeds Python's decimal conversion limit, leave only the virtual size unknown.
- Use the recorded disk geometry for VHDs created by Virtual PC or legacy QEMU. Fall back to the current size field if the geometry is incomplete, contains a zero or has reached its maximum.
- Preserve a recorded virtual size of zero for QED, VDI, VHD, VHDX and Parallels images. Missing sizes remain unknown.
- Ignore VHDX metadata tables that exceed their region and size fields that overlap the table. Read each size field at most once.
- Recognise a sparse VMDK image when a short initial read returns only the first byte of its `COWD` signature.
- Distinguish standalone VMDK descriptors from embedded text, including in files with a byte order mark. Recognise split field names and tell leading `#!` comments from scripts even when the first probe splits a UTF-16 character or ends before the interpreter path.
- Stop counting VMDK extents at the descriptor terminator, including in UTF-16 text with zero bytes in comments or filenames.
- Count VMDK extents with a leading `+`, unusual ASCII whitespace or no space before a recognised type such as `ZERO`. Leave capacity unknown if a count or type is missing, including when a comment or filename follows the count.
- Set `read_only` to `False` for Parallels images to reflect QEMU write support.
- Flush pending writes before the first file status lookup on an update-mode file if no read has succeeded. A stale length of zero could cause a recognised image to be reported as `raw`.
- Skip the flush when `fileno` is not callable. Continue inspecting a stream if looking up or calling `fileno` raises `AttributeError` or `io.UnsupportedOperation`. This lets the probe read through wrappers that delegate `fileno()` to a stream without that method.
- Check the start of the image even when a reader reports a zero length and a previous read only probed a different offset.
- Avoid moving a stream when `tell()` cannot supply a valid starting position. Discard negative end positions during size discovery.
- Preserve non-empty byte strings that evaluate to false in HTTP responses and cached probes. Use the byte count to avoid reporting a capacity for a partial VMDK descriptor.
- Copy borrowed data before restoring the cursor so that a seek cannot overwrite the header and cause a false `raw` result.
- Accept a random-access reader whose `read` attribute raises `io.UnsupportedOperation`. Skip non-callable reader attributes when selecting a read method or probing the length.
- Use the mapped length for `mmap.mmap` objects and subclasses that inherit `size()` so the probe can inspect anonymous maps and find footers in partial mappings.
- Ignore negative size hints so a valid length from another source can still be used.
- Propagate `TypeError` and `AttributeError` raised inside a Python read method, even if the method becomes unavailable during the call. Raise `InvalidSourceError` when a seekable stream loses its `read` method or an offset reader has an incompatible signature.
- Accept detector iterables without testing their truth value. Honour an explicitly supplied registry, HTTP opener or retry callback even when it evaluates to false.
- Preserve `ImageInfo` details and aliases in both text and JSON output even when their containers evaluate to false.
- Honour non-empty source labels even when they evaluate to false. Show the original filename or file descriptor, including `0`, in human-readable reports.
- Convert byte and path-like filenames to text and integer-like file descriptors to integers in `ImageInfo.to_dict()` so results from binary streams can be serialised as JSON.
- Prevent `detect_path()` from opening and closing an unrelated file descriptor when a filename also implements `__index__`.
- Accept unhashable string subclasses as paths and URLs. Use the original URL for HTTP requests even when the string has a custom `__str__` method.
- Use backslash escapes in human-readable reports and diagnostics when the output stream cannot encode a character.
- Return exit status `1` and print a diagnostic when the filesystem encoding cannot represent a path supplied to the CLI.
- Avoid extra carriage returns in CLI output when the stream converts line endings to CRLF.
- Identify a missing host or invalid port in an HTTP or HTTPS URL before connecting. Report malformed redirect targets as `RemoteSourceError` so the CLI prints a diagnostic. Skip retries when the transport rejects an invalid URL.
- Close redirect responses without downloading their bodies and keep `HEAD` requests as `HEAD` across redirects.
- Use the complete cached prefix for reads of up to 64 KiB, including the read that confirms the image length.
- Use additional header bytes and the image length as soon as they become available, even when a server ignores a custom detector's HTTP range request. Recheck built-in detectors after a refused request if the length confirms that the entire image is cached. Previously, the first inspection could miss a header, footer or trailer signature and return a lower-priority match or report a range error. It could also omit size fields for VDI, VHD, LUKS, Parallels and DMG images.
- Preserve signatures and size fields when a later read returns fewer bytes than an earlier probe. This also prevents a short HTTP response from hiding a VMDK descriptor or its capacity when a separate request establishes the length.
- Check for qcow, VDI and VHD signatures with smaller requests when a short header leaves the format undecided. Skip fixed-length signature requests that cannot fit in the known image length, including those for QED and VHDX.
- Recover the capacity of a complete VMDK descriptor if the server ignores the request for the next byte but confirms the descriptor length.
- Recognise VHD and DMG images from cached footer or trailer signatures when the server refuses a range, even if only part of the sector is cached. Prefer the leading VHD footer if probing the final sector reveals it. For DMG images, also check the penultimate sector for a trailer.
- Ignore malformed `Content-Length` values, including signed numbers, digits separated by underscores and invalid whitespace. Avoid mistaking a truncated `200` response for the entire image when the length is malformed. Retry short reads when the body falls short of a valid declared length.
- Report failed `HEAD` requests consistently whether a custom opener returns an error response or raises an HTTP error. Status codes `403`, `405` and `501` still leave the length unknown.
- Reject non-identity HTTP content encodings and conflicting response headers. Preserve headers and borrowed image data even if a custom response clears them on close.
- Propagate exceptions from `sleep_func` without retrying, including when `ByteSource.get_size()` makes the first HTTP request.
- Reject contradictory byte intervals in HTTP `200` responses before caching the length or mistaking data from another offset for the image header.
- Reject empty or unsatisfied `206` responses, bodies that disagree with `Content-Length` and data beyond the requested range or known image length, even without `Content-Range`. Report HTTP lengths that exceed Python's decimal conversion limit as source errors.
- Raise `RemoteSourceError` for conflicting image lengths or a `416` response that contradicts an earlier or later interval. Check the entire advertised interval even after a short read or when the total is missing.
- Close HTTP error responses before waiting to retry. Apply the transport retry policy if closing an error response fails.
- If reading a response raises a separate HTTP error, close the error body first so that a failure to close the original response cannot leave it open.
- Release references to readers and cached data promptly after handling refused or unsatisfied ranges.

## 1.0.2 - 2026-11-13

[Compare 1.0.1 with 1.0.2](https://github.com/ArvinZJC/VDiskProbe/compare/v1.0.1...v1.0.2)

### Fixed

- Retry transport failures while reading allowed HTTP error responses, and report exhausted retries as `RemoteSourceError`.
- Include test helpers in the source archive so its test suite can be collected and run after extraction.
- Honour an explicit replacement stream when reconfiguring logging, including after the previous stream has closed. Reuse the package handler and preserve its destination when no stream is supplied.

## 1.0.1 - 2026-11-09

[Compare 1.0.0 with 1.0.1](https://github.com/ArvinZJC/VDiskProbe/compare/v1.0.0...v1.0.1)

### Changed

- Defer built-in format loading and heavy HTTP imports until needed on Python 3.15, while retaining eager imports on Python 3.11–3.14 and the existing public API.

## 1.0.0 - 2026-10-16

[View 1.0.0 on PyPI](https://pypi.org/project/vdiskprobe/1.0.0/)

### Added

- Introduce a dependency-free Python library and CLI for CPython 3.11–3.15, distributed as a wheel and source archive.
- Detect 13 virtual disk image formats from local paths, binary streams, custom random-access readers, and HTTP/HTTPS URLs: qcow, qcow2, qed, vmdk, vdi, vpc (vhd), vhdx, luks, bochs, parallels, cloop, dmg, and raw as a low-confidence fallback.
- Report available logical, allocated, virtual, and cluster sizes, format-specific metadata, and detection confidence through the Python API and text or JSON CLI output. Leave unavailable or incomplete metadata unknown.
- Provide an extensible detector registry and cached, bounded byte reads. Preserve caller-owned streams and seek positions, including when readers return short data.
- Support bounded HTTP range requests, transient-failure retries, and verified HTTPS connections. Continue header recognition when ranges are refused, reject contradictory range metadata, and report source failures without guessing a raw format or downloading an entire image.
- Handle truncated headers, oversized decimal metadata, and incomplete VMDK descriptors without reporting partial capacities. Support legacy VDI layouts and VHD dynamic-header offsets while retaining format recognition when optional metadata is unavailable.
- Expose both `vdiskprobe` and `python -m vdiskprobe`, with format listing, version reporting, logging controls, and defined exit statuses. Read the runtime version from installed package metadata.
- Provide opt-in logging configuration without configuring application logging, and avoid duplicate package messages when propagation is enabled.
