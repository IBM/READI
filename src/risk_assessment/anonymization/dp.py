"""Differential-privacy statistics over tabular data.

This module wraps `diffprivlib <https://github.com/IBM/differential-privacy>`_
(IBM Research's differential-privacy library) to answer aggregate questions
about a DataFrame without exposing the individuals in it. It requires the
optional ``dp`` extra::

    pip install "readi-privacy[dp]"

Decision framework - syntactic anonymization vs differential privacy:

- **Syntactic anonymization** (k-anonymity, l-diversity, t-closeness; see the
  constraints in this package) transforms a dataset so it can be *published*
  wholesale while bounding re-identification risk. Use it when the
  deliverable is a de-identified copy of the data.
- **Differential privacy** answers *aggregate queries* - counts, means,
  histograms - about data you cannot publish, with a mathematical guarantee
  that any single individual's presence barely changes the answer. Use it
  when the deliverable is a statistic, not a dataset.

The two are complementary: publish a k-anonymous dataset for exploration,
and serve differentially private statistics for exact questions over the
sensitive original.

Safe defaults built into this module:

- ``epsilon`` defaults to a conservative 1.0 per query; lower values trade
  accuracy for stronger privacy guarantees.
- ``bounds`` are *required* for ``mean`` and ``quantile`` because bounds
  derived from the data itself leak information about the very values the
  guarantee protects. Choose them from domain knowledge (a valid age range,
  a plausible salary range) before looking at the data.
- A shared ``BudgetAccountant`` tracks the total privacy spend across
  queries (sequential composition: budgets add up), and refuses to answer
  once the configured ceiling is reached.
"""

from __future__ import annotations

from typing import ClassVar

from pandas import DataFrame, Series

try:
    from diffprivlib.accountant import BudgetAccountant
    from diffprivlib.mechanisms import Laplace
    from diffprivlib.tools import histogram as _dp_histogram
    from diffprivlib.tools import mean as _dp_mean
    from diffprivlib.tools import quantile as _dp_quantile

    _HAS_DIFFPRIVLIB = True
except ImportError:  # pragma: no cover
    _HAS_DIFFPRIVLIB = False


class DPStatistics:
    """Differentially private statistics over a pandas DataFrame.

    Args:
        epsilon: Privacy budget spent by each query. Defaults to a
            conservative 1.0.
        accountant: Shared budget tracker. When multiple statistics are
            answered over the same data, sequential composition applies and
            the budgets add up; the accountant enforces the configured
            ceiling. A fresh one is created if omitted.

    Raises:
        ImportError: If the optional ``dp`` extra is not installed.
        ValueError: If ``epsilon`` is not positive.

    Example:
        >>> from risk_assessment.anonymization import DPStatistics
        >>> stats = DPStatistics(epsilon=1.0)
        >>> counts = stats.histogram(clinical_df, "diagnosis")  # doctest: +SKIP
        >>> average_age = stats.mean(clinical_df, "age", bounds=(0, 120))  # doctest: +SKIP
    """

    DEFAULT_EPSILON: ClassVar[float] = 1.0

    def __init__(self, epsilon: float = DEFAULT_EPSILON, accountant: BudgetAccountant | None = None) -> None:
        if not _HAS_DIFFPRIVLIB:
            raise ImportError("diffprivlib is not installed; install it with 'pip install readi-privacy[dp]'")
        if epsilon <= 0:
            raise ValueError(f"epsilon must be positive, got {epsilon}")
        self.epsilon = epsilon
        self.accountant = accountant if accountant is not None else BudgetAccountant()

    @property
    def spent(self) -> float:
        """Total epsilon spent so far across all queries answered by this instance."""
        epsilon, _delta = self.accountant.total()
        return epsilon

    def count(self, data: DataFrame) -> int:
        """Return a differentially private row count.

        A Laplace mechanism with sensitivity 1 is used, so the answer is the
        true count plus noise of scale ``1 / epsilon``.
        """
        result = Laplace(epsilon=self.epsilon, sensitivity=1).randomise(len(data))
        self.accountant.spend(self.epsilon, 0.0)
        return int(result)

    def histogram(self, data: DataFrame, column: str) -> Series:
        """Return differentially private per-category counts for a categorical column.

        The whole histogram costs a single ``epsilon`` (counting histograms
        have sensitivity 1 across all bins). Missing values are reported as
        their own ``<missing>`` category.

        Args:
            data: The DataFrame to query.
            column: Name of the categorical column.

        Returns:
            Series mapping each category to its noisy count.
        """
        categorical = data[column].astype("category")
        codes = categorical.cat.codes.to_numpy(dtype=float)
        has_missing = bool((codes < 0).any())
        if has_missing:
            codes[codes < 0] = len(categorical.cat.categories)
        n_bins = max(1, len(categorical.cat.categories) + int(has_missing))
        counts, _ = _dp_histogram(
            codes,
            bins=n_bins,
            range=(-0.5, n_bins - 0.5),
            epsilon=self.epsilon,
            accountant=self.accountant,
        )
        labels = [*categorical.cat.categories, *(["<missing>"] if has_missing else [])]
        return Series(counts[: len(labels)], index=labels, name=column)

    def mean(self, data: DataFrame, column: str, bounds: tuple[float, float] | None = None) -> float:
        """Return a differentially private mean of a numeric column.

        Args:
            data: The DataFrame to query.
            column: Name of the numeric column.
            bounds: Domain-knowledge ``(lower, upper)`` bounds on the values.
                Required: bounds derived from the data itself would leak the
                very values the privacy guarantee protects.

        Returns:
            The noisy mean of the values clipped to ``bounds``.

        Raises:
            ValueError: If ``bounds`` are not provided.
        """
        if bounds is None:
            raise ValueError(
                "bounds are required for mean: deriving them from the data would leak the values the "
                "privacy guarantee protects. Pass domain-knowledge bounds, e.g. (0, 120) for age."
            )
        return float(_dp_mean(data[column].to_numpy(), epsilon=self.epsilon, bounds=bounds, accountant=self.accountant))

    def quantile(
        self,
        data: DataFrame,
        column: str,
        q: float,
        bounds: tuple[float, float] | None = None,
    ) -> float:
        """Return a differentially private quantile of a numeric column.

        Args:
            data: The DataFrame to query.
            column: Name of the numeric column.
            q: Quantile to compute, in [0, 1].
            bounds: Domain-knowledge ``(lower, upper)`` bounds on the values
                (required, see :meth:`mean`).

        Returns:
            The noisy q-quantile of the values clipped to ``bounds``.

        Raises:
            ValueError: If ``bounds`` are not provided or ``q`` is outside [0, 1].
        """
        if bounds is None:
            raise ValueError(
                "bounds are required for quantile: deriving them from the data would leak the values "
                "the privacy guarantee protects. Pass domain-knowledge bounds, e.g. (0, 120) for age."
            )
        if not 0 <= q <= 1:
            raise ValueError(f"q must be in [0, 1], got {q}")
        return float(
            _dp_quantile(data[column].to_numpy(), q, epsilon=self.epsilon, bounds=bounds, accountant=self.accountant)
        )
