"""Tests for the FortiGate audit MCP server (app/fgt_mcp).

Kept apart from tests/ because that suite's conftest needs the full API stack (database, ClickHouse), while the MCP
server runs in its own virtualenv: `.venv-mcp/bin/python -m pytest tests_mcp` from the backend directory.
"""
import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# a bare `pytest` in the API virtualenv collects this folder too: skip it there instead of failing on `import mcp`
if importlib.util.find_spec("mcp") is None:
    collect_ignore_glob = ["test_*.py"]
