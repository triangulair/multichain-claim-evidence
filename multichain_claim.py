#!/usr/bin/env python3
"""Entry point kept parsable on Python 3.9 so older interpreters exit cleanly."""
import os
import sys

if sys.version_info < (3, 10):
    sys.stderr.write(
        "multichain-claim-evidence requires Python 3.10 or later (found %d.%d).\n"
        % sys.version_info[:2]
    )
    raise SystemExit(2)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from multichain_claim.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
