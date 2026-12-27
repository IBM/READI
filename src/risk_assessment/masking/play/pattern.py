"""Compilation of Play policy documents into executable scene graphs."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from risk_assessment.masking.play.cues import (
    CellCue,
    CssCue,
    Cue,
    DetectedCue,
    JPathCue,
    RegexCue,
    RoleCue,
    SecretsCue,
    XPathCue,
)
from risk_assessment.masking.play.directions import Direction, optional_direction
from risk_assessment.masking.play.disguises import DisguiseRegistry
from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.roles import Role, builtin_roles, role_from_spec
from risk_assessment.masking.play.runtime import PlayRuntime
from risk_assessment.masking.play.scenes import (
    CsvScene,
    CueBinding,
    HtmlScene,
    JsonScene,
    MaskScene,
    Scene,
    TextScene,
    XmlScene,
)

_SCENE_CUES = {
    "text": {"regex", "role", "detected", "secrets"},
    "json": {"jpath"},
    "csv": {"cell"},
    "xml": {"xpath"},
    "html": {"css"},
}


class _RoleNamespace(Mapping[str, Role]):
    """Lazily resolve policy-defined Roles, including forward references."""

    def __init__(self, raw: Mapping[str, Any], roles: dict[str, Role]) -> None:
        self.raw = raw
        self.roles = roles
        self.resolving: set[str] = set()

    def __getitem__(self, name: str) -> Role:
        if name in self.raw:
            if name in self.resolving:
                raise KeyError(name)
            self.resolving.add(name)
            try:
                role = role_from_spec(self.raw[name], self)
            finally:
                self.resolving.discard(name)
            self.roles[name] = role
            return role
        if name in self.roles:
            return self.roles[name]
        raise KeyError(name)

    def __iter__(self) -> Iterator[str]:
        return iter(set(self.roles) | set(self.raw))

    def __len__(self) -> int:
        return len(set(self.roles) | set(self.raw))


def compile_pattern(
    spec: Mapping[str, Any],
    *,
    registry: DisguiseRegistry,
    runtime: PlayRuntime,
) -> Scene:
    """Compile a policy document into a Scene graph."""
    if not isinstance(spec, Mapping):
        raise PlayConfigurationError("A Play policy must be a JSON object")
    version = spec.get("version", 1)
    if version != 1:
        raise PlayConfigurationError(f"Unsupported Play policy version {version!r}")

    raw_roles = spec.get("roles", {})
    if not isinstance(raw_roles, Mapping):
        raise PlayConfigurationError("Play 'roles' must be an object")
    roles = builtin_roles()
    namespace = _RoleNamespace(raw_roles, roles)
    for name in raw_roles:
        try:
            _ = namespace[name]
        except KeyError as err:
            raise PlayConfigurationError(f"Unable to resolve Role {name!r}") from err

    root_spec = spec.get("root")
    if root_spec is None:
        raise PlayConfigurationError("Play policy requires a 'root' scene")
    return _compile_scene(root_spec, namespace, registry, runtime)


def _compile_scene(
    spec: Any,
    roles: Mapping[str, Role],
    registry: DisguiseRegistry,
    runtime: PlayRuntime,
) -> Scene:
    if not isinstance(spec, Mapping):
        raise PlayConfigurationError("A scene must be an object")
    scene_type = spec.get("scene")
    if not isinstance(scene_type, str):
        raise PlayConfigurationError("A scene requires a string 'scene' type")
    when = optional_direction(spec.get("when"))

    if scene_type == "mask":
        if "disguise" not in spec:
            raise PlayConfigurationError("A mask scene requires a 'disguise'")
        disguise = registry.create(spec["disguise"], runtime)
        role = _compile_role_reference(spec["role"], roles) if "role" in spec else None
        if disguise.capabilities.requires_role and role is None:
            raise PlayConfigurationError("This disguise requires a Role on its mask scene")
        if role is not None and disguise.capabilities.requires_role and not role.rankable:
            raise PlayConfigurationError(f"Role {role.name!r} has no finite integer domain for this disguise")
        default_on_invalid = "fabricate" if role is not None and disguise.capabilities.requires_role else "skip"
        redact = spec.get("redact", {})
        if not isinstance(redact, Mapping):
            raise PlayConfigurationError("mask scene 'redact' must be an object")
        return MaskScene(
            disguise,
            role=role,
            entity_type=spec.get("entity_type"),
            on_invalid=str(spec.get("on_invalid", default_on_invalid)),
            when=when,
            after=optional_direction(spec.get("after")),
            redact_symbol=str(redact.get("symbol", "X")),
            redact_size=int(redact.get("size", 3)),
        )

    if scene_type not in _SCENE_CUES:
        raise PlayConfigurationError(f"Unknown scene type {scene_type!r}")
    cue_specs = spec.get("cues", [])
    if not isinstance(cue_specs, list):
        raise PlayConfigurationError(f"{scene_type} scene 'cues' must be a list")
    bindings = [_compile_cue_binding(cue_spec, scene_type, roles, registry, runtime) for cue_spec in cue_specs]

    if scene_type == "text":
        return TextScene(bindings, when=when)
    if scene_type == "json":
        return JsonScene(bindings, when=when)
    if scene_type == "csv":
        delimiter = str(spec.get("delimiter", ","))
        if len(delimiter) != 1:
            raise PlayConfigurationError("CSV delimiter must be a single character")
        return CsvScene(bindings, delimiter=delimiter, has_header=bool(spec.get("has_header", False)), when=when)
    if scene_type == "xml":
        return XmlScene(bindings, when=when)
    return HtmlScene(bindings, when=when)


def _compile_role_reference(spec: Any, roles: Mapping[str, Role]) -> Role:
    if isinstance(spec, str):
        try:
            return roles[spec]
        except KeyError as err:
            raise PlayConfigurationError(f"Unknown Role {spec!r}") from err
    return role_from_spec(spec, roles)


def _compile_cue_binding(
    spec: Any,
    scene_type: str,
    roles: Mapping[str, Role],
    registry: DisguiseRegistry,
    runtime: PlayRuntime,
) -> CueBinding:
    if not isinstance(spec, Mapping):
        raise PlayConfigurationError("A cue binding must be an object")
    select = spec.get("select")
    if not isinstance(select, Mapping):
        raise PlayConfigurationError("A cue binding requires a 'select' object")
    cue_type = select.get("type")
    if cue_type not in _SCENE_CUES[scene_type]:
        raise PlayConfigurationError(f"Cue type {cue_type!r} is not valid in a {scene_type} scene")
    if "next" not in spec:
        raise PlayConfigurationError("A cue binding requires a 'next' scene")

    cue = _compile_cue(cue_type, select, roles, runtime)
    child = _compile_scene(spec["next"], roles, registry, runtime)
    return CueBinding(cue=cue, scene=child, when=optional_direction(spec.get("when")))


def _compile_cue(
    cue_type: str,
    spec: Mapping[str, Any],
    roles: Mapping[str, Role],
    runtime: PlayRuntime,
) -> Cue:
    entity_type = spec.get("entity_type")
    if cue_type == "regex":
        if "pattern" not in spec:
            raise PlayConfigurationError("regex cue requires a 'pattern'")
        return RegexCue(str(spec["pattern"]), group=int(spec.get("group", 0)), entity_type=entity_type)
    if cue_type == "role":
        if "role" not in spec:
            raise PlayConfigurationError("role cue requires a 'role'")
        return RoleCue(_compile_role_reference(spec["role"], roles))
    if cue_type == "detected":
        entity_types = spec.get("entity_types")
        if entity_types is not None and (
            not isinstance(entity_types, list) or not all(isinstance(value, str) for value in entity_types)
        ):
            raise PlayConfigurationError("detected cue 'entity_types' must be a string list")
        return DetectedCue(
            detection_type=str(spec.get("detection_type", "pii")),
            entity_types=entity_types,
            analyzer=runtime.bindings.get("analyzer"),
        )
    if cue_type == "secrets":
        entity_types = spec.get("entity_types")
        if entity_types is not None and (
            not isinstance(entity_types, list) or not all(isinstance(value, str) for value in entity_types)
        ):
            raise PlayConfigurationError("secrets cue 'entity_types' must be a string list")
        return SecretsCue(entity_types=entity_types)
    if cue_type in {"jpath", "xpath", "css"}:
        if "expression" not in spec:
            raise PlayConfigurationError(f"{cue_type} cue requires an 'expression'")
        expression = str(spec["expression"])
        if cue_type == "jpath":
            return JPathCue(expression, entity_type=entity_type)
        if cue_type == "xpath":
            return XPathCue(expression, entity_type=entity_type)
        return CssCue(expression, entity_type=entity_type)
    if cue_type == "cell":
        if "column" not in spec:
            raise PlayConfigurationError("cell cue requires a 'column'")
        rows = spec.get("rows")
        if rows is not None and (not isinstance(rows, list) or not all(isinstance(row, int) for row in rows)):
            raise PlayConfigurationError("cell cue 'rows' must be an integer list")
        return CellCue(
            spec["column"],
            rows=rows,
            include_header=bool(spec.get("include_header", False)),
            entity_type=entity_type,
        )
    raise PlayConfigurationError(f"Unknown cue type {cue_type!r}")


def ensure_direction(spec: Any) -> Direction | None:
    """Convenience wrapper used by tests."""
    return optional_direction(spec)
