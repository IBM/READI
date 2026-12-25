"""Text masking utilities for applying de-identification transformations to DataFrames.

This module provides tools for replacing detected entities in free-text fields
of a pandas DataFrame with anonymized substitutes.  The transformation policy
maps entity types (e.g. ``"Email"``, ``"CreditCardNumber"``) to callables
from :mod:`risk_assessment.masking.actions`.

Typical usage::

    from risk_assessment.masking import cleanse_dataframe_field
    from risk_assessment.masking.actions import tagging_factory, format_preserving_redact

    policy = {
        "Email": tagging_factory(),
        "CreditCardNumber": format_preserving_redact,
    }
    cleansed_df = cleanse_dataframe_field(df, "notes", "./nlp_reports/", transformations=policy)

For reversible pseudonymization, use
:func:`~risk_assessment.masking.actions.pseudonymize_factory` with an
:class:`~risk_assessment.masking.vault.EncryptedFileVault`.  Authorized
re-identification is provided by
:class:`~risk_assessment.masking.vault.ReidentificationService`.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pandas import DataFrame

from risk_assessment.masking.actions import (
    format_preserving_redact,
    is_reversible_action,
    no_action,
    pseudonymize_factory,
    tagging_factory,
)
from risk_assessment.masking.partition import (
    CallablePartitionOperation,
    DataFramePartitionOperation,
    Partition,
    PartitionError,
    PartitionExecutionError,
    PartitionJob,
    PartitionOperation,
    PartitionOutput,
    PartitionReport,
    PartitionResult,
    PlayPartitionOperation,
    ensure_partition_safe,
    ensure_picklable,
    map_partitions,
    run_partition,
)

try:
    from risk_assessment.masking.ray_adapter import map_partitions_with_ray
except ImportError:
    map_partitions_with_ray = None  # type: ignore[assignment]

try:
    from risk_assessment.masking.polars_adapter import map_partitions_with_polars
except ImportError:
    map_partitions_with_polars = None  # type: ignore[assignment]
from risk_assessment.masking.vault import (
    AccessAuthorizer,
    AccessDeniedError,
    AccessLog,
    AccessLogError,
    AccessOutcome,
    EncryptedFileVault,
    EnvironmentKeyProvider,
    JsonlAccessLog,
    ReidentificationService,
    UnknownPseudonymError,
    VaultAccessEvent,
    VaultAuthorizationError,
    VaultConfigurationError,
    VaultDecryptionError,
    VaultEntry,
    VaultError,
    VaultIntegrityError,
    VaultKeyProvider,
    VaultStore,
    generate_vault_key,
)
from risk_assessment.reporting.audit import MaskingAuditTrail

logger = logging.getLogger(__file__)

__all__ = [
    "AccessAuthorizer",
    "AccessDeniedError",
    "AccessLog",
    "AccessLogError",
    "AccessOutcome",
    "CallablePartitionOperation",
    "DataFramePartitionOperation",
    "EncryptedFileVault",
    "EnvironmentKeyProvider",
    "JsonlAccessLog",
    "MaskingAuditTrail",
    "NLPReport",
    "Partition",
    "PartitionError",
    "PartitionExecutionError",
    "PartitionJob",
    "PartitionOperation",
    "PartitionOutput",
    "PartitionReport",
    "PartitionResult",
    "PlayPartitionOperation",
    "ReidentificationService",
    "UnknownPseudonymError",
    "VaultAccessEvent",
    "VaultAuthorizationError",
    "VaultConfigurationError",
    "VaultDecryptionError",
    "VaultEntry",
    "VaultError",
    "VaultIntegrityError",
    "VaultKeyProvider",
    "VaultStore",
    "cleanse_dataframe_field",
    "ensure_partition_safe",
    "ensure_picklable",
    "generate_vault_key",
    "map_partitions",
    "map_partitions_with_polars",
    "map_partitions_with_ray",
    "pseudonymize_factory",
    "run_partition",
]


@dataclass
class NLPReport:
    """Parsed NLP report produced by an entity-extraction pipeline.

    Attributes:
        extracted_text: The original text that was analysed.
        entities: List of detected entities, each represented as
            ``[annotation_text, begin, end, entity_type]``.
    """

    extracted_text: str
    entities: list[list[Any]]


def _load_entities(path: str | Path) -> NLPReport:
    with Path(path).open() as input:
        return NLPReport(**json.load(input))


def _default_transformation_policy() -> dict[str, Callable[[str, str], str]]:
    return {
        "IpAddress": format_preserving_redact,
        "Port": format_preserving_redact,
        "DateOfBirth": tagging_factory(),
        "CreditCardNumber": format_preserving_redact,
        "URL": tagging_factory(),
        "ANP": no_action,
    }


def cleanse_dataframe_field(
    data: DataFrame,
    field_name: Any,
    nlp_report_directory: str | Path,
    nlp_report_file_pattern: str = r"mytext-{}.json",
    transformations: dict[str, Callable[[str, str], str]] = _default_transformation_policy(),
    default: Callable[[str, str], str] = tagging_factory(),
    audit: MaskingAuditTrail | None = None,
    report_index_offset: int = 0,
) -> DataFrame:
    """Apply entity masking to a text column of a DataFrame using pre-generated NLP reports.

    For each row, loads the corresponding NLP report from ``nlp_report_directory``,
    verifies the text matches, then replaces every detected entity span using the
    appropriate transformation from ``transformations`` (or ``default`` if the
    entity type is not in the policy).  Replacements are applied in reverse span
    order to preserve character offsets.

    Args:
        data: The DataFrame to modify in-place.
        field_name: Column name of the free-text field to cleanse.
        nlp_report_directory: Directory containing one JSON NLP report per row.
        nlp_report_file_pattern: ``str.format``-style pattern for the report
            filename.  ``{}`` is substituted with the 1-based row position
            plus ``report_index_offset``.  Defaults to ``"mytext-{}.json"``.
        transformations: Mapping from entity type string to a
            ``(entity_type, entity_text) -> replacement_text`` callable.
            Defaults to a built-in policy covering common entity types.
        default: Fallback transformation for entity types not in
            ``transformations``.  Defaults to :func:`~risk_assessment.masking.actions.tagging_factory`.
        audit: Optional :class:`~risk_assessment.reporting.MaskingAuditTrail`;
            when provided, every masking decision (row index, entity type,
            original text, replacement) is recorded for compliance evidence.
            Audit row indices are the DataFrame's original index labels.
        report_index_offset: Offset added to the zero-based row position when
            resolving report filenames.  Partitioned callers pass the
            partition's global row offset here; audit row indices remain the
            DataFrame's original index labels.

    Returns:
        The modified DataFrame (also mutated in-place).

    Raises:
        ValueError: If the NLP report's extracted text does not match the
            DataFrame cell value, or if an entity span does not match the
            annotation text.
    """
    for position, index in enumerate(data.index):
        report_index = position + report_index_offset
        logger.info("Processing %s", index)
        report = _load_entities(Path(nlp_report_directory) / Path(nlp_report_file_pattern.format(report_index + 1)))

        text = data.at[index, field_name]

        if report.extracted_text != text:
            raise ValueError(f"{report.extracted_text} -> {text}")

        for [annotation_text, begin, end, entity_type] in sorted(report.entities, key=lambda t: t[1], reverse=True):
            entity_text = text[begin:end]

            if entity_text != annotation_text:
                raise ValueError("Entity and text span strings do not match")

            transformation = transformations.get(entity_type, default)
            transformed_text = transformation(entity_type, entity_text)

            if audit is not None:
                audit.record(
                    row_index=index,
                    entity_type=entity_type,
                    original_text=entity_text,
                    replacement_text=transformed_text,
                    reversible=is_reversible_action(transformation),
                )

            text = text[0:begin] + transformed_text + text[end:]

        data.at[index, field_name] = text

    return data
