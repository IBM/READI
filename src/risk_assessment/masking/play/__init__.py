"""Play masking engine primitives.

This module exposes the value-domain and transformation layer.  The
policy compiler and scene graph are added on top of these primitives.
"""

from risk_assessment.masking.play.directions import Direction
from risk_assessment.masking.play.disguises import (
    ActionDisguise,
    Capabilities,
    Disguise,
    DisguiseRegistry,
)
from risk_assessment.masking.play.errors import (
    NotReversibleError,
    PlayConfigurationError,
    PlayError,
    PlayExecutionError,
    RoleError,
)
from risk_assessment.masking.play.keys import key_from_env
from risk_assessment.masking.play.roles import (
    CompositeRole,
    FixedRole,
    FixedStringRole,
    IdentifierRole,
    IntegerRole,
    RegexRole,
    RestrictedRole,
    Role,
    StringSetRole,
    UnionRole,
)
from risk_assessment.masking.play.runtime import PlayRuntime, PlayStorage
from risk_assessment.masking.play.state import PlayState, RunContext, Selection, Span

__all__ = [
    "ActionDisguise",
    "Capabilities",
    "CompositeRole",
    "Direction",
    "Disguise",
    "DisguiseRegistry",
    "FixedRole",
    "FixedStringRole",
    "IdentifierRole",
    "IntegerRole",
    "NotReversibleError",
    "PlayConfigurationError",
    "PlayError",
    "PlayExecutionError",
    "PlayRuntime",
    "PlayState",
    "PlayStorage",
    "RegexRole",
    "RestrictedRole",
    "Role",
    "RoleError",
    "RunContext",
    "Selection",
    "Span",
    "StringSetRole",
    "UnionRole",
    "key_from_env",
]
