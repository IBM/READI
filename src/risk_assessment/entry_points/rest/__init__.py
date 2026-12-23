"""REST API entry point for READI.

Provides the FastAPI application referenced by the README::

    uvicorn risk_assessment.entry_points.rest.api:app
"""

from risk_assessment.entry_points.rest.api import app

__all__ = ["app"]
