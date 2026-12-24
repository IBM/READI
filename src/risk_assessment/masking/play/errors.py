"""Exceptions raised by the Play masking engine."""

from __future__ import annotations


class PlayError(Exception):
    """Base class for Play engine errors."""


class PlayConfigurationError(PlayError):
    """Raised when a Play policy is invalid or cannot be bound."""


class PlayExecutionError(PlayError):
    """Raised when a payload cannot be processed."""


class RoleError(PlayError):
    """Raised when a Role cannot perform a requested operation."""


class NotReversibleError(PlayError):
    """Raised when a disguise does not support reversing a value."""
