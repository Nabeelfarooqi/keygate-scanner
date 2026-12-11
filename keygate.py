#!/usr/bin/env python3
"""Run from the trusted Keygate checkout, including under Python isolated mode."""
from pathlib import Path
import sys

if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Keygate requires Python 3.11 or newer.")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from keygate.cli import main
    sys.exit(main())
