"""Module entrypoint for `python -m goodfence`."""

from __future__ import annotations

from goodfence.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
