"""Audit events for the privacy gateway.

Events are emitted as structured JSON log records on the
``readi.gateway.audit`` logger.  They never contain request/response text or
pseudonym mappings.
"""

from __future__ import annotations

import json
import logging
from typing import Any

_LOGGER = logging.getLogger("readi.gateway.audit")


def record_event(event: str, **fields: Any) -> None:
    """Emit one structured audit event."""
    _LOGGER.info(json.dumps({"event": event, **fields}, sort_keys=True, default=str))
