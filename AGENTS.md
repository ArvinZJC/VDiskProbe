# Agent Instructions

## Read first

- Read [README.md](README.md) for the product scope, architecture, public contracts, supported runtimes, and development workflow. Preserve those contracts when changing implementation details.
- Follow the README guidance on [required checks](README.md#required-checks), [builds and compatibility](README.md#builds-and-compatibility), [versioning](README.md#versioning), and [releasing](README.md#releasing). Keep the README and `pyproject.toml` consistent.
- Keep each topic in one place: README covers usage and development; this file sets out agent working rules and editing conventions. Link to existing guidance instead of repeating it.

## Coding conventions

- Write documentation, docstrings, and comments in clear, natural English. Preserve API names, external identifiers, and quoted text.
- Use `bytes` for binary data and `str` for text; encode and decode explicitly at defined boundaries.
- Use modern type annotations supported by the minimum Python version and numpydoc-style docstrings for public APIs.
- Prefer explicit imports. Combine imports from the same module when readable; use aliases only to clarify ambiguous names. Do not use wildcard imports.
- Follow the README's [import compatibility](README.md#import-compatibility) guidance when changing import timing or adopting lazy imports.
- Prioritise correctness over performance, and measured performance improvements over cosmetic refactoring.
- Avoid unnecessary duplication and excessive branching, particularly in byte parsing and detector dispatch.

## Working rules

- Inspect existing virtual environments and the IDE interpreter before creating an environment. Reuse the primary environment described in [Development](README.md#development); do not create a second one alongside it.
- Keep module boundaries stable and reuse parsing helpers and `FormatDetector.build_info(...)`. Add recognition, metadata, short-read, failure-path, and precedence tests when extending detection.
- Use local fixtures for transport tests. Add meaningful assertions for missing behaviour; do not lower quality thresholds, omit runtime modules, or add coverage exclusions merely to pass checks.
- Treat demonstrated regressions in byte reads, detector dispatch, and parsing hot paths as release blockers. Substantiate performance claims with measurements.
- After Python changes, run every required check linked above before handing over the work. For documentation-only changes, check whitespace and links; also validate affected examples or developer commands. A failed or unavailable check blocks a completion claim: report the failure and remaining work explicitly.
- Keep public files, examples, fixtures, package metadata, and Git messages free of internal project names, paths, URLs, and operational data. Store any private cross-repository mapping outside this repository.
- Keep working specifications in `docs/superpowers/specs/` and implementation plans in `docs/superpowers/plans/`. These directories are ignored; never commit or force-add their contents.
- Treat release preparation, Git tagging, and package publication as separate actions. Upload only when authorised, and follow the README release verification steps before reporting that publication is complete.
- Apply the README's [local artefact retention](README.md#local-artefact-retention) policy after a successful final release build.

## Changelog policy

- Maintain [CHANGELOG.md](CHANGELOG.md) for readers of the release notes. Follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) for structure and PEP 440 for versions.
- Collect user-visible and runtime changes under an undated `## Unreleased` heading. Omit internal test, coverage, formatting, ignore-file and workflow changes unless they materially affect users.
- List releases newest first. At release time, replace `## Unreleased` with `## <version> - YYYY-MM-DD`. Omit empty sections and add a new Unreleased section when the next change lands.
- Use the applicable level-three headings in the order `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` and `Security`. Group related changes and describe each effect once. Highlight breaking changes and any action users need to take.
- Describe only changes since the preceding release. The first release may describe the initial features and public API. Check the actual changes between revisions, including any pre-releases.
- Verify release boundaries against the Git tags and the [version source](README.md#versioning). Use the release date. If a tag points to a later commit, check the published files on PyPI and the version history before changing a date.
- Link Unreleased to the GitHub comparison from the latest tag to `dev`. Replace the branch with the release tag when finalising the entry. Link the first release to its PyPI page.
- If the active file becomes unwieldy, move complete major-series sections to linked `changelogs/*.md` archives. Preserve the text and order. Each release must appear exactly once across the active changelog and its archives.

## Commit style

- Use exactly one subject prefix: `feat:`, `fix:`, `docs:`, `style:`, `build:`, `refactor:`, `revert:`, `test:`, `perf:`, `ci:`, or `chore:`.
- Keep the subject concise: use a short phrase with no trailing punctuation.
- Use a subject line only; do not add a commit body.

## File headers

- Every Python file starts with the project copyright header, followed by a blank line before its module docstring or code.
- Do not add an encoding declaration or a Python interpreter shebang.
- Copyright years are managed by the PyCharm copyright profile. Preserve existing generated year ranges rather than changing them by hand.
- The PyCharm copyright template is:

```text
Copyright (c) $originalComment.match("Copyright \\(c\\) (\d+)", 1, "-", "$today.year")$today.year IsArvin.
This file is part of $project.name. Please refer to the LICENCE file for licence information.
```
