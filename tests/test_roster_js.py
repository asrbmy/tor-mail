"""Federated-group roster statements (app/static/js/roster.js) under Node with the vendored OpenPGP.js: real signatures, chain rules, rollback and fork detection."""
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def test_roster_statement_library():
    r = subprocess.run(["node", str(Path(__file__).parent / "js" / "roster_test.js")], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "roster ok" in r.stdout
