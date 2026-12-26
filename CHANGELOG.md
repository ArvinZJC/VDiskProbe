# Changelog

## Unreleased

### Added

- Expose the image length learned from HTTP responses through `HttpRangeReader.known_size`. It returns `None` if the length is unknown and never sends a request.
- Accept responses from custom HTTP openers that expose `status` and `headers` instead of `getcode()` and `info()`.

### Changed

- Reduce reads for binary images by scanning the full VMDK descriptor window only when the header resembles descriptor text.
- Avoid further HTTP requests once the cache covers the known image length.
- Obtain file length and disk allocation from a single file status lookup.
- Reduce detector overhead when debug logging is disabled.

### Fixed

- Round the `virtual_size` of raw images up to the next 512-byte boundary when the final sector is incomplete. Keep `file_size` exact.
- Use the recorded disk geometry for VHDs created by Virtual PC or legacy QEMU. Fall back to the current size field if the geometry is incomplete, contains a zero or has reached its maximum.
- Preserve a recorded virtual size of zero for QED, VDI, VHD, VHDX and Parallels images. Missing sizes remain unknown.
- Ignore VHDX metadata tables that exceed their region and size fields that overlap the table. Read each size field at most once.
- Avoid mistaking an embedded VMDK descriptor for the outer image format. Recognise standalone descriptors when the version line spans two reads.
- Stop counting VMDK extents at the descriptor terminator. In UTF-16 descriptors, distinguish the terminator from zero bytes in comments and filenames.
- Count VMDK extents with a leading `+` on the sector count, unusual ASCII whitespace within a line or no space before a recognised extent type. Leave the virtual size unknown if an extent lacks a usable sector count or type.
- Set `read_only` to `False` for Parallels images to reflect QEMU write support.
- For files opened in update mode, flush pending writes when checking size or allocation before the first read. A stale length of zero could cause a recognised image to be reported as `raw`.
- Accept detector iterables without testing their truth value. Honour an explicitly supplied detector registry, HTTP opener or retry callback even when it evaluates to false.
- Reject invalid HTTP and HTTPS ports before connecting.
- Use the image length learned from a later HTTP response to locate footers when the initial size probe was inconclusive.
- Retry short HTTP reads when the response body falls short of its declared `Content-Length`.
- Reject conflicting image lengths, unsatisfied ranges in HTTP `206` responses and data beyond the allowed range or image length. An oversized partial response without `Content-Range` could otherwise cause a false footer match.
- Raise `RemoteSourceError` if an HTTP `416` response without a total length contradicts an earlier or later response. This prevents false `raw` results.
- Close HTTP error responses before waiting to retry. Release references to readers and cached data promptly after handling refused or unsatisfied ranges.

## 1.0.2 - 2026-11-13

### Fixed

- Retry transport failures while reading allowed HTTP error responses, and report exhausted retries as `RemoteSourceError`.
- Include test helpers in the source archive so its test suite can be collected and run after extraction.
- Honour an explicit replacement stream when reconfiguring logging, including after the previous stream has closed. Reuse the package handler and preserve its destination when no stream is supplied.

## 1.0.1 - 2026-11-09

### Changed

- Defer built-in format loading and heavy HTTP imports until needed on Python 3.15, while retaining eager imports on Python 3.11–3.14 and the existing public API.

## 1.0.0 - 2026-10-16

### Added

- Introduce a dependency-free Python library and CLI for CPython 3.11–3.15, distributed as a wheel and source archive.
- Detect 13 virtual disk image formats from local paths, binary streams, custom random-access readers, and HTTP/HTTPS URLs: qcow, qcow2, qed, vmdk, vdi, vpc (vhd), vhdx, luks, bochs, parallels, cloop, dmg, and raw as a low-confidence fallback.
- Report available logical, allocated, virtual, and cluster sizes, format-specific metadata, and detection confidence through the Python API and text or JSON CLI output. Leave unavailable or incomplete metadata unknown.
- Provide an extensible detector registry and cached, bounded byte reads. Preserve caller-owned streams and seek positions, including when readers return short data.
- Support bounded HTTP range requests, transient-failure retries, and verified HTTPS connections. Continue header recognition when ranges are refused, reject contradictory range metadata, and report source failures without guessing a raw format or downloading an entire image.
- Handle truncated headers, oversized decimal metadata, and incomplete VMDK descriptors without reporting partial capacities. Support legacy VDI layouts and VHD dynamic-header offsets while retaining format recognition when optional metadata is unavailable.
- Expose both `vdiskprobe` and `python -m vdiskprobe`, with format listing, version reporting, logging controls, and defined exit statuses. Read the runtime version from installed package metadata.
- Provide opt-in logging configuration without configuring application logging, and avoid duplicate package messages when propagation is enabled.
