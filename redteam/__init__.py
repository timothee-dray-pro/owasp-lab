"""Offensive tooling of the lab (command line: ``python -m redteam``).

Every sub-command refuses targets outside :data:`shared.targets.ALLOWED_TARGETS`
unless ``--i-own-this-target`` is given.
"""

__version__ = "1.0.0"
