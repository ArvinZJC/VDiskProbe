# VDiskProbe

![GitHub Release](https://img.shields.io/github/v/release/ArvinZJC/VDiskProbe) [![PyPI version](https://img.shields.io/pypi/v/vdiskprobe)](https://pypi.org/project/vdiskprobe/) [![Python versions](https://img.shields.io/pypi/pyversions/vdiskprobe)](https://pypi.org/project/vdiskprobe/) ![GitHub commit activity](https://img.shields.io/github/commit-activity/m/ArvinZJC/VDiskProbe) [![GitHub License](https://img.shields.io/github/license/ArvinZJC/VDiskProbe?label=licence)](https://github.com/ArvinZJC/VDiskProbe/blob/main/LICENCE)

VDiskProbe is a dependency-free Python library and CLI for detecting virtual disk image formats and reading available size metadata. It accepts local paths, binary file objects, custom random-access readers, and HTTP/HTTPS URLs.

VDiskProbe supports Python 3.11–3.15. Detection reads headers and metadata without mounting, converting, decrypting or validating the entire image. See the [changelog](https://github.com/ArvinZJC/VDiskProbe/blob/main/CHANGELOG.md) for release notes.

## Architecture

The distribution, import package, and command are all named `vdiskprobe`. The package re-exports its public API from `vdiskprobe/__init__.py`. Detection follows this flow:

```text
reader/path -> ByteSource -> DetectorRegistry -> ImageInfo
```

`ByteSource` adapts readers, `DetectorRegistry` selects a detector, and `ImageInfo` holds its result. Detector classes live in `vdiskprobe/detectors/formats.py` and binary parsing helpers in `vdiskprobe/detectors/_format_helpers.py`.

With Python's default import policy, Python 3.15 loads built-in detector implementations and selected HTTP dependencies on first use. Python 3.11–3.14 load them eagerly. The public API is the same on all supported versions, and VDiskProbe leaves global import settings to the application. See [Import compatibility](#import-compatibility) for implementation and testing guidance.

## Installation

Install from PyPI using a supported Python interpreter:

```bash
python -m pip install vdiskprobe
```

To install from a source checkout instead:

```bash
python -m pip install .
```

A built wheel or source archive can also be installed with `python -m pip install <artefact-path>`.

## Formats and metadata

Detection proceeds through `qcow`, `qcow2`, `qed`, `vmdk`, `vdi`, `vpc` (alias `vhd`), `vhdx`, `luks`, `bochs`, `parallels`, `cloop`, `dmg` and `raw`.

A `raw` result means no recognised signature matched. Its confidence is `0.1`. Standalone VMDK descriptors and matches based only on the cloop script prefix have confidence `0.95`. Other built-in matches, including the full cloop signature, have confidence `1.0`.

A short header can match even if the image is incomplete or corrupt. The `read_only` flag indicates how QEMU treats the format. VDiskProbe itself only reads images.

Results include the format, description, confidence, detector, aliases, source name, format-specific details and four optional sizes in bytes.

| Field          | Meaning                                    |
| -------------- | ------------------------------------------ |
| `file_size`    | Logical source length.                     |
| `disk_size`    | Space allocated on the host filesystem.    |
| `virtual_size` | Disk capacity visible to the guest.        |
| `cluster_size` | Allocation unit or block size of the image. |

Unknown sizes are `None` in Python and `null` in JSON. If a file status lookup succeeds but the filesystem does not report block counts, `disk_size` falls back to the logical file size. An HTTP content length does not indicate how much disk space the image occupies on the server.

`ImageInfo.source_name` retains the reader's original name unless you supply a non-empty `name` when wrapping the reader. Paths passed to `detect_path`, URLs and explicit labels use the string value even if the object can also supply a file descriptor. `vdiskprobe.cli.print_human()` shows file descriptors, including `0`, and uses `<unknown>` for a missing or empty name.

`to_dict()` returns integer-like file descriptors as integers. Both `to_dict()` and `print_human()` use `os.fsdecode()` to convert byte strings and path-like filenames to text. As with `io.FileIO`, a valid file descriptor takes precedence over a filename when a stream name provides both. On POSIX, `os.fsencode()` recovers the original filename bytes. Some JSON consumers reject the unpaired surrogates used for undecodable bytes.

For raw images, `file_size` is the exact byte length and `virtual_size` rounds up to a whole 512-byte sector. Both are unknown if the source length is unavailable. If rounding would exceed Python's decimal conversion limit, only the virtual size is unknown.

For VHD images with the Virtual PC or legacy QEMU creator code, the cylinder, head and sector counts determine guest capacity. The probe uses the current size recorded in the footer if any count is missing or zero, or if the geometry is at its maximum (65,535 cylinders, 16 heads and 255 sectors). Locating a trailing VHD footer or DMG trailer requires a known source length. Missing optional VHD or VHDX metadata can leave sizes unknown without preventing recognition.

### VMDK descriptors

The probe inspects up to 64 KiB at the start of a standalone descriptor. It sums the declared sectors without opening companion files, so it cannot report their cluster sizes or combined disk allocation. It recognises the access modes `RW`, `RDONLY` and `NOACCESS` regardless of case and includes `ZERO` extents in the total. Capacity can differ from QEMU's estimate when QEMU skips an extent.

The probe can recognise UTF-16 descriptors and UTF-8 descriptors with a byte order mark even when `qemu-img info` reports `raw`. The probe skips a leading byte order mark and whitespace before checking the first field or comment. It treats a leading `#!` as the start of a script if the next non-whitespace character is `/`. Other `#!` comments are allowed.

LF and CRLF separate extent lines. Other ASCII whitespace, including a lone carriage return, can separate fields within a line. Parsing stops at the first NUL character, taking UTF-16 code units into account.

When a short read leaves the source length unknown, the probe requests the next byte to check for more data. An HTTP server that ignores this range can still confirm the end of the descriptor by reporting a length equal to the number of bytes already read. At the 64 KiB limit, the probe needs the source length to establish whether it has the entire descriptor.

The virtual size stays unknown if the descriptor is incomplete, a recognised extent lacks a usable sector count or type, or the total sector count is zero. The sector counts and the resulting byte count must also fit Python's decimal conversion limit. If the limit is disabled, VDiskProbe uses the interpreter's default for these checks.

## Command line

```bash
vdiskprobe disk.qcow2
vdiskprobe disk.qcow2 --json
python -m vdiskprobe disk.qcow2 --json
vdiskprobe --list-formats
vdiskprobe --version
```

The path can also be an HTTP or HTTPS URL. Use `-v` for informational logs and `-vv` for debug logs. `-q` selects errors only and overrides verbosity. `--list-formats` takes precedence over inspection and `--json`.

Results go to stdout and diagnostics to stderr. If stdout or stderr rejects a character, the CLI uses backslash escapes for unencodable characters in human-readable reports and diagnostics. Exit statuses are `0` for success, `1` for source errors (including paths the filesystem encoding cannot represent) and `2` for invalid arguments.

## Python API

```python
from pathlib import Path
from vdiskprobe import detect, detect_path

info = detect_path(Path("disk.qcow2"))
print(info.format, info.virtual_size)
print(info.to_dict())

with open("disk.qcow2", "rb") as stream:
    info = detect(stream, name="disk.qcow2")
```

`detect` and `inspect_source` accept a reader or an existing `ByteSource`, plus an optional `registry` and `name`. An existing `ByteSource` keeps its own name and ignores the `name` argument. `detect_path` accepts a text path, `PathLike[str]`, or HTTP/HTTPS URL. `detect_url` accepts only HTTP/HTTPS URLs. Use `io.BytesIO(payload)` for in-memory bytes.

Caller-owned readers stay open. The library closes the files and HTTP responses it opens. For seekable readers, the adapter saves the cursor and copies any borrowed data before restoring the cursor. This keeps the result valid even if seeking reuses the read buffer. If `tell()` returns `None` or a negative starting position, the adapter avoids seeking. It can still use other length hints, but a read that requires a seek raises `InvalidSourceError`. If restoring a valid position fails during size discovery, the position can change even when the size was obtained. Keep the source stable during inspection and avoid sharing a reader between threads.

If the adapter needs file status before the first successful read, it flushes pending writes on files opened in update mode (for example, `w+b`). Flush errors propagate to the caller.

### Custom readers

Provide one of `read_at(offset, size)`, `pread(offset, size)`, `read_range(offset, size)`, `seek` and `tell` with `read(size)`, or `read(offset, size)`. The adapter checks these interfaces in order on each cache miss and skips non-callable attributes. If no read method remains available, it raises `InvalidSourceError`. Here `pread` takes the offset first, unlike `os.pread`.

```python
from vdiskprobe import detect

class RangeReader:
    def __init__(self, payload):
        self.payload = payload

    def read(self, offset, size):
        return self.payload[offset:offset + size]

    def size(self):
        return len(self.payload)

info = detect(RangeReader(b"QFI\xfb\x00\x00\x00\x03"))
assert info.format == "qcow2"
```

For `mmap.mmap` objects, including subclasses that inherit the original `size()` method, the adapter uses `len(reader)` to measure the mapped bytes. The original method reports the backing file's length and can fail if there is no associated file.

For other readers and maps with a custom size hint, the adapter checks `size` and `length` in that order. Each can be an attribute or a method taking no arguments. Use an integer byte count or `None` for an unknown length. If both hints are missing, `None` or negative, the adapter tries `len(reader)`, the file descriptor and finally a seek to the end. A malformed hint such as `"unknown"` can raise `ValueError` before the next check.

Length and allocation share the same file status lookup. The adapter skips it if `fileno` is missing or non-callable. An `AttributeError` during lookup counts as a missing attribute, so the other check may look it up again. An `AttributeError` from the call itself or `io.UnsupportedOperation` from either step makes the descriptor unavailable for both checks. Other I/O errors while obtaining the descriptor or reading the file status share one retry.

Length hints must describe the bytes the reader returns. For example, a decompression stream can expose the compressed file's length through its file descriptor. To inspect the decompressed image, use a reader that supplies its uncompressed length through `size`. Otherwise, the probe can look for a footer at the wrong offset.

`ByteSource.read(offset, size)` rejects negative offsets and sizes and returns at most `size` bytes. For reads of up to 64 KiB, the adapter caches only the bytes returned and can reuse a prefix or an exact range. Larger reads bypass the cache. The limit applies per read, so distinct ranges can accumulate while the adapter is in use.

The adapter keeps the longest prefix and records the lengths of short reads at offset zero. Once the prefix covers the known source length, cacheable reads use that prefix even if they extend past the end. If the HTTP reader learns the length from a shorter response, the complete prefix takes precedence on that same read.

Use `ByteSource.read_cached(offset, size)` to check the same cache without requesting data. It returns `None` on a miss, including for reads over 64 KiB. An empty byte string is a valid result for a zero-length read or a cached read at or beyond the end of the image.

For requests of up to 64 KiB, `ByteSource.read_probe(offset, size)` can recover from a short read by using a longer slice of the cached prefix at `offset`, up to `size` bytes. With `cached_only=True`, the probe never requests data. It can return part of the prefix even when `read_cached(offset, size)` returns `None`. A cache-only probe returns an empty byte string if no bytes are available for that range or if `size` exceeds 64 KiB.

A reader can return fewer bytes for a larger request. If a short header leaves a signature undecided, the qcow, VDI and VHD detectors can request a smaller range at offset zero.

The registry can recheck earlier built-in detectors in priority order when the cached prefix grows or an HTTP response reveals the image length. For example, a server that ignores a custom detector's range request can still report the length needed to locate a VHD footer or DMG trailer. If a reader refuses a larger request, a length check can confirm that the cache already holds the entire image. The registry can then use the cached bytes without repeating the request.

Each recheck can supply new information that helps identify a higher-priority format or fill in missing sizes during the same inspection. The registry does not repeat custom detectors.

Use `ByteSource.read_signature(size)` for a signature that requires a fixed number of leading bytes. It skips the request if the known image length is too small and never requests the length itself. A match requires all `size` bytes.

Prefer binary readers. The adapter converts `bytearray` and `memoryview` objects to `bytes` and treats `None` as an empty read. It also accepts `tobytes()` and `tostring()` providers. Text is encoded as Latin-1 and unencodable characters raise `UnicodeEncodeError`. Other objects fall back to Latin-1 encoding of `str(value)`. You are responsible for backend authentication, application-level retries and SDK integration.

### HTTP and HTTPS

```python
from vdiskprobe import detect_url

info = detect_url("https://example.com/disk.qcow2")
print(info.format, info.virtual_size)
```

If a URL lacks a host or specifies an invalid port, `HttpRangeReader` and `detect_url` raise `InvalidSourceError` before making a request. Percent-encode URL paths where necessary. If the transport rejects the request URL or cannot encode it, the reader raises `RemoteSourceError` without retrying. The full URL can appear in results, diagnostics and debug logs. Treat output for presigned URLs as sensitive.

To customise the timeout or retries, construct `HttpRangeReader` from `vdiskprobe.http_source` and pass it to `detect(reader)`. A custom opener must return responses with `read(size)` and `close()`, plus either `status` and `headers` or `getcode()` and `info()`.

Expose response headers through `items()` so the reader can check repeated fields regardless of case. With only `get()`, the reader checks two spellings of each field name, such as `Content-Length` and `content-length`.

The reader requests byte ranges with `Accept-Encoding: identity`. Before closing a response, it copies any `bytearray` or `memoryview` returned by `read(size)`.

By default, each request allows up to three retries for transient failures, including I/O errors while reading or closing a response. Exponential backoff starts at 0.25 seconds. The HTTP reader retries a short response only if it received fewer bytes than both the requested count and the declared `Content-Length`. If the callback supplied as `sleep_func` raises an exception, the reader stops retrying and propagates the exception to the caller.

A `Content-Length` value must consist of ASCII digits, apart from surrounding spaces and horizontal tabs. The reader ignores malformed values. Some transports can still stop reading at a malformed length such as `+4`. In that case, a short `200` response alone cannot establish the end of the image.

If the length is still unknown when needed, the reader requests one byte with `GET` and may fall back to `HEAD`. A `403`, `405` or `501` response to `HEAD` leaves the length unknown. Other HTTP errors from `HEAD` raise `RemoteSourceError` after any applicable retries. A later range response can supply the length for footer detection. `HttpRangeReader.known_size` returns the length learned so far or `None` without making a request.

The reader raises `RemoteSourceError` for conflicting lengths, contradictory ranges or image data with a content encoding other than `identity`. A decimal length that exceeds Python's integer conversion limit also raises `RemoteSourceError`. A replacement image of the same length can go undetected.

- Some servers include `Content-Range` in a `200` response. On `GET`, a recognised byte interval must start at zero, cover the bytes received and fit within the image. The total, if present, must agree with any valid `Content-Length`. On `HEAD`, the reader checks the interval only if `Content-Length` is valid and never infers the length from `Content-Range` alone.
- A `206` response must supply data within the requested range and the known image length. The number of bytes received must match any declared `Content-Length`, even without `Content-Range`. A supplied byte interval must start at the requested offset, fit the same bounds and agree with any `Content-Length`. An unsatisfied interval (`bytes */N`) is invalid here.
- A `416` response without a total sets an upper bound on the image length at the requested offset. No earlier or later response may show that this byte exists. The check includes the full advertised interval even after a short read.

The header probe can read a whole image of up to 64 KiB. If the server first reports the length during or after the 1 KiB header request, the probe can request a longer prefix within that limit. This can complete a short header or recover a VHD footer or DMG trailer when the server returns only part of a sector or refuses the range.

If the server ignores a range request, the probe can still use a header at offset zero or a cached VHD footer or DMG trailer. A cached prefix that covers the signature at the expected offset is enough to identify the format. If both VHD footer copies are available, the probe uses the one at the start of the image. If the server refuses the final sector, the DMG detector also checks the cache for a trailer in the penultimate sector. Unavailable optional metadata stays unknown.

If a detector raises `RangeNotSupportedError`, the registry continues looking for a match. If it reaches `raw` or the end of the registry without a match, it raises the deferred error even if a later read supplied the missing bytes. A new inspection of the same `ByteSource` can reuse the bytes if the adapter cached them.

`RangeNotSupportedError` is a subclass of `RemoteSourceError` in `vdiskprobe.errors`. Other transport failures propagate after any applicable retries.

The default HTTPS opener verifies certificates and hostnames. It adds the first existing CA file and the first existing CA directory to the default SSL context, choosing them independently.

- For files, it checks `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, OpenSSL's default file and common system paths in order.
- For directories, it checks `SSL_CERT_DIR`, OpenSSL's default directory and common system paths in order.

The default opener uses the standard library's proxy settings and redirect rules. It closes redirect responses without reading their bodies and preserves the request method, including `HEAD` for size checks. The reader raises `RemoteSourceError` if it cannot parse a redirect target or if the resolved HTTP or HTTPS URL has an empty host or an invalid port.

### Custom detectors, errors, and logging

```python
from io import BytesIO
from vdiskprobe import FormatDetector, build_default_registry, detect

class ExampleDetector(FormatDetector):
    format_name = "example"
    description = "Example image"
    priority = 5

    def detect(self, source):
        if source.read(0, 4) == b"EXMP":
            return self.build_info(source)
        return None

registry = build_default_registry()
registry.register(ExampleDetector())
info = detect(BytesIO(b"EXMP"), registry=registry)
assert info.format == "example"
```

`FormatDetector.build_info(...)` obtains `file_size` and `disk_size` from the source unless the detector supplies them. Pass `virtual_size` and `cluster_size` explicitly when the detector can determine them.

Detectors run in ascending order of numeric priority. Ties follow registration order and the first match wins. Only `registry=None` selects the default registry. If no detector matches, the registry raises `RuntimeError` unless it has a deferred range error to report. Keep `raw` last if you need a fallback. See [HTTP and HTTPS](#http-and-https) for range errors.

`InvalidSourceError` and `RemoteSourceError` inherit from `VDiskProbeError`. Reader exceptions such as `OSError` and a `TypeError` raised inside a Python `read(offset, size)` method can propagate directly.

By default, the `vdiskprobe` logger uses `NOTSET`, inherits its effective level from its ancestors and propagates records to ancestor handlers. Its `NullHandler` produces no output and allows propagation. If your application already configures root logging, you normally need no further setup.

For dedicated output in a standalone script, set the package level and attach a stream handler. This disables propagation without changing the application's root logger.

```python
import logging

from vdiskprobe import configure_logging

configure_logging(logging.DEBUG)
```

Repeated calls reuse the package stream handler. Supplying `stream` changes its destination even if the previous stream has closed. Omitting `stream` or passing `None` keeps the current destination. A new handler defaults to stderr. VDiskProbe leaves caller-owned streams open.

Use `configure_logging(logging.DEBUG, propagate=True)` to override the package level while using ancestor handlers. Enabling propagation removes null handlers and the package stream handler, preserves other application handlers and adds no stream handler. Ancestor logger levels do not filter propagated records, but handler levels and filters still apply. Use `configure_logging(logging.NOTSET, propagate=True)` to restore level inheritance.

You can configure the package logger directly with `logging.getLogger("vdiskprobe")`. Package modules use `get_logger(name)` for child loggers such as `vdiskprobe.detectors`. Use `logging.getLogger(__name__)` for your own application's messages.

## Development

Run commands from the repository root with a supported Python interpreter. Use `venv/` as the project's development environment and configure your IDE to use its interpreter. Reuse it if it already exists; otherwise, create it before activating it and installing the development tools:

```bash
python -m venv venv
source venv/bin/activate
python -m pip install -e '.[dev]'
```

Use the activation command appropriate for your shell. Keep one primary development environment; separate temporary environments are still needed for compatibility and clean-install checks. Test, formatting, and build dependencies belong in the `dev` extra in `pyproject.toml`; upload tooling is installed separately as described under [Releasing](#releasing).

### Required checks

After every Python change, check Black formatting, the line limit for each Python file, the default test suite with 100% statement and branch coverage, and Git whitespace. All four checks must pass. See [Builds and compatibility](#builds-and-compatibility) for the separate packaging checks.

Black reads its settings from `pyproject.toml`. Format the Python files, then check them:

```bash
python -m black vdiskprobe tests
python -m black --check vdiskprobe tests
```

Check every tracked or unignored Python file, including tests and scripts. This prints files with 1000 or more lines and exits with a non-zero status if any exist:

```bash
python - <<'PYTHON'
from pathlib import Path
import subprocess

paths = subprocess.check_output([
    "git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "*.py"
]).decode().split("\0")
failures = []
for name in sorted(set(paths)):
    if name and Path(name).is_file():
        count = len(Path(name).read_text(encoding="utf-8").splitlines())
        if count >= 1000:
            failures.append(f"{name}: {count} lines")
print("\n".join(failures), end="\n" if failures else "")
raise SystemExit(bool(failures))
PYTHON
```

The default pytest command enforces the coverage gate from `pyproject.toml`, measuring only `vdiskprobe`. Tests use synthetic disk headers, injected readers, and a loopback HTTP server. Keep assertions meaningful; coverage alone does not prove correctness.

```bash
python -m pytest
git diff --check
```

For an optional comparison with `qemu-img info`, run the following command with `qemu-img` on `PATH`. Use a QEMU build with the listed image drivers and LUKS support. The tests create temporary images, including a sparse VMDK spanning two extents, and build small Bochs and cloop fixtures. The DMG case uses `hdiutil` on macOS and is skipped elsewhere.

```bash
python -m pytest --no-cov tests/qemu_images.py
```

The comparison uses `-f vpc` for fixed VHDs because automatic probing can report raw when the only VHD footer is at the end.

For a focused test run without the whole-package coverage gate:

```bash
python -m pytest --no-cov tests/test_detection.py
python -m pytest --no-cov tests/test_detection.py -k qcow2
```

Focused runs do not replace the required full-suite check. When coverage fails, inspect the missing paths in HTML or export XML for tooling:

```bash
python -m coverage html
python -m coverage xml
```

Open `htmlcov/index.html` for the HTML report. Both report commands retain the configured 100% threshold and can exit with a non-zero status while still writing their reports.

### Builds and compatibility

Run the default build and the explicit packaging checks. The default build creates the wheel from the new source archive, keeping stale modules in `build/lib/` out of the wheel.

```bash
python -m build
python -m pytest -m packaging -o addopts='' tests/test_packaging.py
```

Packaging tests are excluded from the default suite. They inspect distribution contents and metadata, check test collection from the extracted source archive, install both artefacts in separate clean environments, and exercise imports and both CLI entry points outside the checkout. pip must be able to obtain the build dependencies, either from a package index or a local wheel cache.

Repeat the full suite and packaging checks on each supported Python minor version when changing compatibility or packaging. Support tracks stable Python releases that have not reached end of life; check the Python release lifecycle when updating the supported range. Keep syntax and dependencies compatible with the minimum version listed above.

Testing currently covers standard CPython builds. Other Python implementations and free-threaded builds remain unverified.

#### Import compatibility

Keep import syntax compatible with Python 3.11. To make selected imports lazy under PEP 810, define a `__lazy_modules__` set containing fully qualified module names before the relevant ordinary imports. Do not use the Python 3.15-only `lazy import` syntax. The declaration applies only within the module that defines it. Accessing an imported name during module initialisation can load the dependency immediately, so verify loading behaviour in a fresh interpreter. Leave global lazy-import settings and filters to the application.

Changes to import behaviour require the full suite and packaging checks on every supported Python minor version. `tests/test_imports.py` checks eager imports on older Python versions, deferred loading, first use, public exports, CLI behaviour, and annotation resolution in fresh subprocesses. Measure startup and first-use performance against the unchanged revision. Also check byte reads, parsing, and detector dispatch after initialisation for regressions. Alternate repeated measurements of the original and changed code using the same interpreter and inputs, and report the environment and variability with any performance claim.

### Versioning

Versions must follow PEP 440, for example `0.1.0`, `1.0.0a1`, or `1.0.0.dev1`. The single source of truth is `[project].version` in `pyproject.toml`. `vdiskprobe/version.py` reads the installed distribution metadata using `importlib.metadata`, and the package re-exports that value as `__version__`. Install the package before importing it; an editable development install is sufficient. After changing the version, rerun `python -m pip install -e '.[dev]'` to refresh editable-install metadata, or rebuild and reinstall the distribution.

### Releasing

To publish with a token, you need [Owner or Maintainer access](https://docs.pypi.org/project-management/managing-collaborators/#collaborator-roles) to `vdiskprobe` on the destination index and an API token whose scope includes the project. GitHub access does not grant publishing rights. Contributors can build and test locally without publishing access.

Record release changes in [CHANGELOG.md](https://github.com/ArvinZJC/VDiskProbe/blob/main/CHANGELOG.md) and validation results in the release PR. Keep account-specific setup notes outside the repository and credentials in a password manager or credential store.

#### Prepare and validate

1. Set the intended version in `pyproject.toml` and finalise its dated changelog entry. For an early TestPyPI rehearsal, use a development version such as `1.1.0.dev1`; prepare and validate the final version separately.
2. Refresh the editable installation as described under [Versioning](#versioning). Run all [required checks](#required-checks) and the [packaging checks](#builds-and-compatibility). Repeat the full suite and packaging checks on every supported Python minor version when changing compatibility or packaging. Run builds, editable installs, and tests sequentially: builds can refresh local package metadata while tests are reading it.
3. Merge the release PR from `dev` into `main`. Check out the clean release commit, confirm its version and changelog, and create and push the matching `v<version>` tag. A tag or GitHub Release does not upload anything to PyPI.
4. Build the final artefacts from that commit into a new directory. Run the following commands together from the repository root in a POSIX shell with the development environment activated.

```bash
python -m pip install --upgrade twine &&
release_version=$(python -c 'import tomllib; from pathlib import Path; print(tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])') &&
release_dir="$PWD/dist/release-$release_version" &&
test ! -e "$release_dir" &&
python -m build --outdir "$release_dir" &&
python -m twine check --strict "$release_dir"/*
```

Stop if a command fails. The directory check prevents an existing build from passing validation in place of a fresh one. Inspect any existing directory before proceeding. Twine is an upload tool installed separately from the development extra. Install the final wheel and source archive in separate clean environments and exercise imports and both CLI entry points outside the checkout, as the packaging checks do. Retain these exact files for both uploads. Rebuild and revalidate if the release contents change.

#### Local artefact retention

Keep only the latest final release build locally, in `dist/release-<version>/`. After that build succeeds, remove older release artefacts and superseded development, rehearsal, and validation builds from `dist/` and repository-local scratch directories. Keep validation records separately from the artefacts. Preserve the latest wheel and source archive unchanged through validation and both uploads. This cleanup applies only to local build files, not Git tags, GitHub Releases, or files published to package indexes.

#### Rehearse on TestPyPI

TestPyPI and PyPI have separate accounts, permissions and API tokens. Use the token for the destination index with `__token__` as the username. Enter the token at the password prompt or use a credential store. Keep tokens out of commands, documentation and Git. See the [TestPyPI guide](https://packaging.python.org/en/latest/guides/using-testpypi/) and [PyPI's API token instructions](https://docs.pypi.org/publishing/publishing-to-pypi/#using-an-api-token).

```bash
python -m twine upload --repository-url https://test.pypi.org/legacy/ \
  --username __token__ "$release_dir"/*
```

Install the uploaded version in a fresh environment outside the checkout. This example requires the wheel. Local packaging checks also cover installation from source. `--no-deps` is appropriate because VDiskProbe has no runtime dependencies.

```bash
smoke_dir=$(mktemp -d) &&
python -m venv "$smoke_dir/venv" &&
(
  set -e
  cd "$smoke_dir"
  unset PYTHONPATH
  "$smoke_dir/venv/bin/python" -m pip install --no-cache-dir \
    --index-url https://test.pypi.org/simple/ --only-binary=:all: --no-deps "vdiskprobe==$release_version"
  "$smoke_dir/venv/bin/vdiskprobe" --version
  "$smoke_dir/venv/bin/python" -m vdiskprobe --list-formats
  "$smoke_dir/venv/bin/python" -c 'from io import BytesIO; from vdiskprobe import detect; assert detect(BytesIO(b"QFI\xfb\x00\x00\x00\x03")).format == "qcow2"'
)
```

Check that the version matches, all 13 formats are listed, and detection succeeds. Inspect the TestPyPI project description and uploaded files. Compare the files' SHA-256 digests from the index's release JSON endpoint (`https://test.pypi.org/pypi/vdiskprobe/<version>/json`) with the retained local artefacts.

#### Publish and verify

After the final version passes the TestPyPI rehearsal, upload those same artefacts to PyPI using the production token:

```bash
python -m twine upload --repository-url https://upload.pypi.org/legacy/ \
  --username __token__ "$release_dir"/*
```

Repeat the smoke-test block with a new temporary environment and `https://pypi.org/simple/` as the index. Verify the description, version, wheel, source archive, and SHA-256 digests against `https://pypi.org/pypi/vdiskprobe/<version>/json`. Publication is complete once these checks pass.

PyPI [does not allow filename reuse](https://docs.pypi.org/publishing/troubleshooting/#why-am-i-getting-a-filename-or-contents-already-exists-or-filename-has-been-previously-used-error), even after deletion. Corrections to a published release need a new version. If an upload is interrupted, inspect the index and compare hashes before uploading only the missing files. Do not use `--skip-existing` to hide an unexplained mismatch.
