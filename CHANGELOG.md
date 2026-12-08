# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

First tagged release. It covers everything done since the initial import on 2026-10-16.

### Added
- Desktop app for encrypting files and text notes with a master password (AES-256-GCM, key from scrypt),
  Tkinter GUI, works fully offline (initial import, 2026-10-16).
- Bilingual (Russian/English) README and MIT license.
- Tests for the crypto core (round trips, wrong password, tampering, file format) and a GitHub Actions
  workflow that runs them.
- Ruff lint job in CI.
- `SECURITY.md` with the cipher description, threat model and private vulnerability reporting.

### Changed
- Semicolon-separated statements in `sejf.py` split onto separate lines (lint fix, no behaviour change).

[1.0.0]: https://github.com/Vobank/SafeVault/releases/tag/v1.0.0
