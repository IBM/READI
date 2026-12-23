"""Masking audit trail: every de-identification decision, recorded."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AuditEntry:
    """A single masking decision.

    Attributes:
        row_index: DataFrame row index (or document sequence number).
        entity_type: Type of the masked entity (e.g. ``"Person"``).
        original_text: The sensitive text before masking.
        replacement_text: What it was replaced with.
        reversible: Whether the masking is reversible (always ``False``
            for the built-in actions; reserved for the pseudonymization
            vault).
    """

    row_index: Any
    entity_type: str
    original_text: str
    replacement_text: str
    reversible: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "row_index": self.row_index,
            "entity_type": self.entity_type,
            "original_text": self.original_text,
            "replacement_text": self.replacement_text,
            "reversible": self.reversible,
        }


@dataclass
class MaskingAuditTrail:
    """Records every masking decision for compliance evidence.

    Pass an instance as the ``audit`` parameter of
    :func:`~risk_assessment.masking.cleanse_dataframe_field` to capture
    each entity replacement as it happens.  The trail is the "who did what
    to which value" record that DPIA reviews and data-subject-access
    requests need.

    Attributes:
        entries: All recorded masking decisions, in application order.
    """

    entries: list[AuditEntry] = field(default_factory=list)

    def record(
        self,
        row_index: Any,
        entity_type: str,
        original_text: str,
        replacement_text: str,
        reversible: bool = False,
    ) -> None:
        """Record one masking decision.

        Args:
            row_index: DataFrame row index or document sequence number.
            entity_type: Type of the masked entity.
            original_text: The sensitive text before masking.
            replacement_text: What it was replaced with.
            reversible: Whether the masking can be undone.
        """
        self.entries.append(
            AuditEntry(
                row_index=row_index,
                entity_type=entity_type,
                original_text=original_text,
                replacement_text=replacement_text,
                reversible=reversible,
            )
        )

    @property
    def entity_type_counts(self) -> dict[str, int]:
        """Per-type count of masking decisions."""
        counts: dict[str, int] = {}
        for entry in self.entries:
            counts[entry.entity_type] = counts.get(entry.entity_type, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: -item[1]))

    @property
    def total_decisions(self) -> int:
        """Total number of masking decisions recorded."""
        return len(self.entries)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "total_decisions": self.total_decisions,
            "entity_type_counts": self.entity_type_counts,
            "entries": [e.to_dict() for e in self.entries],
        }
