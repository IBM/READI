"""Risk report: quasi-identifier discoveries and re-identification risk estimates."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from pandas import DataFrame

from risk_assessment.metrics.informationloss import ColumnInformation, ColumnType
from risk_assessment.metrics.uniqueness_estimation import ZayatzEstimatorOptions, zayatz_estimator
from risk_assessment.reporting.scan import SCHEMA_VERSION
from risk_assessment.vulnerability.ducc.ducc import Ducc
from risk_assessment.vulnerability.ipv import IPVReport, ipv_risk
from risk_assessment.vulnerability.membership_inference import MembershipInferenceReport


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
    fraction of the population is uniquely identifiable), and can carry a
    model-level membership-inference assessment.  Together these are the
    quantitative core of a data- and model-level privacy risk assessment.

    Attributes:
        quasi_identifiers: Minimal column combinations that act as
            quasi-identifiers (each list is one combination).
        uniqueness: Population-uniqueness estimate, if computed.
        membership_inference: Model-level membership-inference assessment,
            if computed.
        ipv: IPV dataset-level identification-risk estimate, if computed.
    """

    quasi_identifiers: list[list[str]] = field(default_factory=list)
    uniqueness: UniquenessEstimate | None = None
    membership_inference: MembershipInferenceReport | None = None
    ipv: IPVReport | None = None

    @classmethod
    def from_dataframe(
        cls,
        data: DataFrame,
        k: int = 5,
        population_size: int | None = None,
        ipv_quasi_identifiers: Sequence[Any] | None = None,
    ) -> RiskReport:
        """Assess re-identification risk for a dataset.

        Runs DUCC quasi-identifier discovery (with the given minimum
        equivalence-class size ``k``), an IPV identification-risk estimate,
        and, if a population size is provided, the Zayatz
        population-uniqueness estimator.  Column information is inferred:
        all columns are treated as potential linking attributes.

        Args:
            data: The dataset to assess.
            k: Minimum acceptable equivalence-class size for the
                quasi-identifier search.  Defaults to 5.
            population_size: Total population from which the data was drawn.
                If provided, a Zayatz uniqueness estimate is computed.
            ipv_quasi_identifiers: Columns for the IPV estimate.  Defaults
                to every column (full-record uniqueness).

        Returns:
            A :class:`RiskReport` with the findings.
        """
        report = cls()
        report.quasi_identifiers = Ducc(k=k).apply(data)
        report.ipv = ipv_risk(data, quasi_identifiers=ipv_quasi_identifiers, k=k)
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

    def add_membership_inference(self, report: MembershipInferenceReport) -> None:
        """Attach a model-level membership-inference assessment.

        Args:
            report: Result of a membership-inference evaluation.
        """
        self.membership_inference = report

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "quasi_identifiers": self.quasi_identifiers,
            "uniqueness": self.uniqueness.to_dict() if self.uniqueness else None,
            "membership_inference": self.membership_inference.to_dict() if self.membership_inference else None,
            "ipv": self.ipv.to_dict() if self.ipv else None,
        }
