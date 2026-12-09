"""
Tests must never reach a real Azure tenant.

Import this first in every test module that can reach the CLI. It points the Azure CLI
at an empty, fresh config folder for the whole test process. If a test ever calls the
real `az` (as one did on 2026-12-08, when a command stopped being a stub), az finds no
login and fails with "please run az login": loud, fast, and nothing gets read.

The collector tests use a fake ARM and a fake token source; they never need `az`.
"""

import os
import tempfile

EMPTY_AZURE_CONFIG = tempfile.mkdtemp(prefix="vnethawk-test-no-azure-")
os.environ["AZURE_CONFIG_DIR"] = EMPTY_AZURE_CONFIG
