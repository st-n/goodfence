"""The build backend of the source package. pip and uv come here only when no wheel fits.

Without this package they would quietly install the newest older version that fits everywhere, and with it another engine.
pipx shows only the lines of a failed installation that begin with "error:".
"""
raise SystemExit(
    "error: goodfence was not installed: there is no program for this system.\n"
    "It runs on Linux (x86_64, arm64) with glibc 2.28 or later, macOS 13 or later on Apple silicon, and Windows x64.\n"
    "If yours is one of these, update pip or uv and allow wheels (no `--no-binary`)."
)
