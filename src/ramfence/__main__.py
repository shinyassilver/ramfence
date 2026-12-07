"""Allow `python3 -m ramfence ...`."""
from __future__ import annotations

import sys

from ramfence.cli import main

if __name__ == "__main__":
    sys.exit(main())
