"""Install the outdated PyYAML used by the vulnerable A06 app into ``vuln_vendor/``.

The legacy package lives in its own folder so that the rest of the lab keeps the
patched PyYAML 6 from ``requirements.txt``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VENDOR = HERE / "vuln_vendor"


def main() -> int:
    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--quiet",
        "--no-deps",
        "--target",
        str(VENDOR),
        "-r",
        str(HERE / "requirements-vuln.txt"),
    ]
    print("Installation de la dépendance obsolète :", " ".join(command[3:]))
    return subprocess.call(command)


if __name__ == "__main__":
    sys.exit(main())
