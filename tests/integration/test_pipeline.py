"""J7 verification: lab -> collector -> MongoDB, against running services.

Runs only when ``PIPELINE_LAB_URL`` and ``PIPELINE_COLLECTOR_URL`` are set
(CI job "stack", after ``docker compose up``), with the dashboard credentials
in ``DASHBOARD_USER`` / ``DASHBOARD_PASSWORD``.
"""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta

import pytest
import requests

from a09_logging.exploit import run as bruteforce_a09

LAB = os.environ.get("PIPELINE_LAB_URL")
COLLECTOR = os.environ.get("PIPELINE_COLLECTOR_URL")

pytestmark = pytest.mark.skipif(not (LAB and COLLECTOR), reason="services non démarrés")


def test_bruteforce_produces_an_alert_in_mongodb() -> None:
    session = requests.Session()
    login = session.post(
        f"{COLLECTOR}/auth/login",
        json={
            "username": os.environ.get("DASHBOARD_USER", "analyste"),
            "password": os.environ["DASHBOARD_PASSWORD"],
        },
        timeout=10,
    )
    assert login.status_code == 200
    # The rule has a 60 s cooldown per IP: an alert raised just before also counts.
    since = datetime.now(UTC) - timedelta(seconds=90)

    bruteforce_a09(f"{LAB}/a09/fixed")

    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        params = {"rule": "bruteforce", "since": since.isoformat()}
        page = session.get(f"{COLLECTOR}/alerts", params=params, timeout=10).json()
        if page["total"] > 0:
            # rate_limited events carry no username ("?"), so only require "admin" to be there.
            assert "admin" in page["items"][0]["evidence"]["targetedUsers"]
            return
        time.sleep(1)
    pytest.fail("aucune alerte bruteforce reçue en 20 s")
