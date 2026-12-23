"""Command-line interface for batch PII scanning, masking and risk reporting.

Provides the ``readi`` console entry point with three subcommands:

- ``readi scan <path>`` — detect PII/PHI in files and folders, report findings
- ``readi mask <path>`` — apply masking actions to detected entities
- ``readi report <path>`` — emit a machine-readable compliance report

All commands operate on plain-text files (``.txt``, ``.md``, ``.csv``, ``.json``)
and produce output to stdout or a specified file.
"""

from risk_assessment.cli.main import main

__all__ = ["main"]
