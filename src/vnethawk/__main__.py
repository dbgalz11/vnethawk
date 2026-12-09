"""Allows `python -m vnethawk`, e.g. in Cloud Shell without installing."""

import sys

from vnethawk.cli import main

sys.exit(main())
