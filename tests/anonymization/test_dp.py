"""Tests for the differential-privacy statistics module.

diffprivlib is an optional dependency (the ``dp`` extra); these tests are
skipped when it is not installed.
"""

from functools import partial
from unittest.mock import patch

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("diffprivlib", reason="dp extra not installed")

from diffprivlib.accountant import BudgetAccountant, BudgetError
from diffprivlib.mechanisms import Laplace

from risk_assessment.anonymization.dp import DPStatistics


@pytest.fixture()
def clinical() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "diagnosis": ["flu", "flu", "cancer", "cancer", "cancer", None],
            "age": [34, 52, 61, 45, 38, 29],
        }
    )


def _large_epsilon() -> DPStatistics:
    """At huge epsilon the noise is negligible, so results approximate the truth."""
    return DPStatistics(epsilon=1e9)


def test_epsilon_must_be_positive():
    with pytest.raises(ValueError, match="positive"):
        DPStatistics(epsilon=0)


def test_default_epsilon_is_conservative():
    assert DPStatistics.DEFAULT_EPSILON == 1.0
    assert DPStatistics().epsilon == 1.0


def test_count_is_close_to_truth(clinical):
    np.random.seed(42)
    assert _large_epsilon().count(clinical) == pytest.approx(len(clinical), abs=1)


def test_small_epsilon_perturbs_the_count(clinical):
    # diffprivlib seeds its own RNG from the OS, so numpy's seed cannot make
    # this deterministic; inject a seeded random_state into the mechanism.
    with patch("risk_assessment.anonymization.dp.Laplace", partial(Laplace, random_state=7)):
        assert DPStatistics(epsilon=0.01).count(clinical) != len(clinical)


def test_histogram_counts_are_close(clinical):
    np.random.seed(42)
    counts = _large_epsilon().histogram(clinical, "diagnosis")
    assert counts["flu"] == pytest.approx(2, abs=1)
    assert counts["cancer"] == pytest.approx(3, abs=1)
    assert counts["<missing>"] == pytest.approx(1, abs=1)


def test_histogram_all_missing():
    np.random.seed(42)
    counts = _large_epsilon().histogram(pd.DataFrame({"x": [None, None]}), "x")
    assert list(counts.index) == ["<missing>"]
    assert counts["<missing>"] == pytest.approx(2, abs=1)


def test_histogram_empty_data_does_not_crash():
    counts = _large_epsilon().histogram(pd.DataFrame({"x": pd.Series([], dtype="object")}), "x")
    assert len(counts) == 0


def test_mean_requires_bounds(clinical):
    with pytest.raises(ValueError, match="bounds are required"):
        DPStatistics().mean(clinical, "age")


def test_mean_is_close(clinical):
    np.random.seed(42)
    value = _large_epsilon().mean(clinical, "age", bounds=(0, 120))
    assert value == pytest.approx(clinical["age"].mean(), abs=1)


def test_quantile_requires_bounds(clinical):
    with pytest.raises(ValueError, match="bounds are required"):
        DPStatistics().quantile(clinical, "age", q=0.5)


def test_quantile_validates_q(clinical):
    with pytest.raises(ValueError, match="q must be"):
        DPStatistics().quantile(clinical, "age", q=1.5, bounds=(0, 120))


def test_quantile_is_close(clinical):
    np.random.seed(42)
    value = _large_epsilon().quantile(clinical, "age", q=0.5, bounds=(0, 120))
    assert value == pytest.approx(41.5, abs=2)


def test_budget_accounting_tracks_spend(clinical):
    stats = DPStatistics(epsilon=1.0)
    np.random.seed(42)
    stats.count(clinical)
    assert stats.spent == pytest.approx(1.0)
    stats.mean(clinical, "age", bounds=(0, 120))
    assert stats.spent == pytest.approx(2.0)


def test_budget_ceiling_is_enforced(clinical):
    stats = DPStatistics(epsilon=1.0, accountant=BudgetAccountant(epsilon=1.5))
    np.random.seed(42)
    stats.count(clinical)
    with pytest.raises(BudgetError):
        stats.mean(clinical, "age", bounds=(0, 120))
