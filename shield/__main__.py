"""Allow running the package via `python -m shield`."""

import sys

from shield.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
