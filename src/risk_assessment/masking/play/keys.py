"""Key loading helpers for Play-based entry points."""

from __future__ import annotations

import base64
import binascii
import os

from risk_assessment.masking.play.errors import PlayConfigurationError


def key_from_env(env_var: str) -> bytes:
    """Read a base64-encoded 256-bit key from ``env_var``."""
    value = os.environ.get(env_var)
    if value is None or not value.strip():
        raise PlayConfigurationError(f"Environment variable {env_var} must contain a base64-encoded key")
    try:
        key = base64.b64decode(value.strip(), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as err:
        raise PlayConfigurationError(f"Environment variable {env_var} is not valid base64") from err
    if len(key) != 32:
        raise PlayConfigurationError(f"Environment variable {env_var} must decode to exactly 32 bytes")
    return key
