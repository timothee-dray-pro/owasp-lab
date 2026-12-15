"""Run the lab: ``python -m lab`` (listens on 127.0.0.1:5000 by default).

The internal metadata service used by the A10 SSRF scenario is started on
127.0.0.1:8169 in a background thread and is never exposed outside the host
(or the container).
"""

from __future__ import annotations

import os
import threading

from werkzeug.serving import make_server, run_simple

from lab.internal_service import create_app as create_internal_app
from lab.server import build_lab
from shared.config import LabConfig
from shared.events import configure_emitter


def main() -> None:
    config = LabConfig.from_env()
    configure_emitter(config.collector_url, config.collector_api_key)
    internal = make_server(
        "127.0.0.1",
        int(os.environ.get("INTERNAL_SERVICE_PORT", "8169")),
        create_internal_app(),
        threaded=True,
    )
    threading.Thread(target=internal.serve_forever, daemon=True).start()

    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", "5000"))
    print(f"OWASP Lab — http://{host}:{port}  (LAB VULNÉRABLE — NE PAS EXPOSER)")
    run_simple(host, port, build_lab(config), threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
