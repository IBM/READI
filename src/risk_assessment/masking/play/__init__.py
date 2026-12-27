"""Play: policy-driven masking for structured and unstructured payloads.

A Play is a JSON policy compiled into a graph of Scenes.  Cues select
fragments, Directions guard execution, Roles describe value domains,
and Disguises transform the selected values.

Typical usage::

    from risk_assessment.masking.play import Play, PlayState

    play = Play.from_file("policy.json")
    masked = play.run(
        payload,
        metadata={"environment": "prod"},
        state=PlayState(key=key_bytes, tweak=b"tenant-42"),
    )
"""

from risk_assessment.masking.play.cues import SecretsCue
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
from risk_assessment.masking.play.play import Play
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
    "Play",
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
    "SecretsCue",
    "Selection",
    "Span",
    "StringSetRole",
    "UnionRole",
    "key_from_env",
]
