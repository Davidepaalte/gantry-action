# Changelog

## v0.3.0 — 2026-12-19

### Changed

- Template: keep the build for deploys (#4)

### Other

- Pin the template's action to its commit
- Test the template's pins: every action by commit, noted version matches
- Collect an SBOM with Syft (#5)

## v0.2.0 — 2026-12-16

### Other

- Turn the Action into a collector

## Unreleased

- The Action is now a collector: it runs gitleaks, shellcheck, semgrep and osv-scanner from pinned images and uploads their raw output, with a manifest of each tool's exit code, for Gantry to analyze. It no longer installs or runs the engine, so the engine can stay private. The `engine-version`, `command` inputs and `exit-code` output are gone.
- Added a workflow template (`templates/gantry.yml`).

## v0.1.0 — 2026-12-16

- First tagged release.
