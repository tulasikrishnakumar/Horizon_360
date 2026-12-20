"""Pytest configuration: isolate test database from live dev horizon_soc.db."""

import os
from pathlib import Path

TEST_DB_PATH = Path(__file__).resolve().parent / "test_horizon_soc.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"


def pytest_configure(config):
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except OSError:
            pass


def pytest_sessionfinish(session, exitstatus):
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except OSError:
            pass
