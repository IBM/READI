"""Risk report: quasi-identifier discoveries and re-identification risk estimates."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pandas import DataFrame

from risk_assessment.metrics.informationloss import ColumnInformation, ColumnType
from risk_assessment.metrics.uniqueness_estimation import ZayatzEstimatorOptions, zayatz_estimator
from risk_assessment.reporting.scan import SCHEMA_VERSION
from risk_assessment.vulnerability.ducc.ducc import Ducc


@dataclass
class UniquenessEstimate:
    """Result of a population-uniqueness estimation.

    Attributes:
        method: Estimation method used (e.g. ``"zayatz"``).
        population_size: Assumed total population size.
        estimate: Estimated fraction of records unique in the population.
    """

    method: str
    population_size: int
    estimate: float

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "method": self.method,
            "population_size": self.population_size,
            "estimate": self.estimate,
        }


@dataclass
class RiskReport:
    """Privacy-risk assessment over a DataFrame.

    Combines quasi-identifier discovery (which column combinations
    re-identify individuals) with population-uniqueness estimation (what
    fraction of the population is uniquely identifiable).  Together these
    are the quantitative core of a re-identification risk assessment.

    Attributes:
        quasi_identifiers: Minimal column combinations that act as
            quasi-identifiers (each list is one combination).
        uniqueness: Population-uniqueness estimate, if computed.
    """

    quasi_identifiers: list[list[str]] = field(default_factory=list)
    uniqueness: UniquenessEstimate | None = None

    @classmethod
    def from_dataframe(
        cls,
        data: DataFrame,
        k: int = 5,
        population_size: int | None = None,
    ) -> RiskReport:
        """Assess re-identification risk for a dataset.

        Runs DUCC quasi-identifier discovery (with the given minimum
        equivalence-class size ``k``) and, if a population size is provided,
        the Zayatz population-uniqueness estimator.  Column information is
        inferred: all columns are treated as potential linking attributes.

        Args:
            data: The dataset to assess.
            k: Minimum acceptable equivalence-class size for the
                quasi-identifier search.  Defaults to 5.
            population_size: Total population from which the data was drawn.
                If provided, a Zayatz uniqueness estimate is computed.

        Returns:
            A :class:`RiskReport` with the findings.
        """
        report = cls()
        report.quasi_identifiers = Ducc(k=k).apply(data)
        if population_size is not None:
            column_information = [
                ColumnInformation(column_type=ColumnType.NORMAL, for_linking=True) for _ in data.columns
            ]
            estimate = zayatz_estimator(
                data,
                column_information,
                ZayatzEstimatorOptions(population_size=population_size),
            )
            report.uniqueness = UniquenessEstimate(
                method="zayatz",
                population_size=population_size,
                estimate=estimate,
            )
        return report

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "quasi_identifiers": self.quasi_identifiers,
            "uniqueness": self.uniqueness.to_dict() if self.uniqueness else None,
        }
