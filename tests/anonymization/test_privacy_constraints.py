import importlib.resources
import math

import pandas as pd
import pytest
from pandas import DataFrame

from risk_assessment.anonymization import (
    BetaLikeness,
    DeltaDisclosure,
    DistinctLDiversity,
    EntropyLDiversity,
    KAnonymity,
    RecursiveCLDiversity,
    StratifiedLDiversity,
    TCloseness,
)
from risk_assessment.anonymization.mondrian import Mondrian, MondrianOptions
from risk_assessment.metrics.informationloss import ColumnClass, ColumnInformation, ColumnType
from risk_assessment.utility import extract_histograms
from risk_assessment.utility.hierarchy import MaterializedHierarchy, NumericalRange


def test_privacy_constraint_initialize_is_noop_by_default():
    constraint = KAnonymity(2)
    dataset = DataFrame(data=[[1], [1]])
    column_information = [ColumnInformation(ColumnType.QUASI)]

    assert constraint.initialize(dataset, column_information) is None


def test_kanonymity():
    column_information = [
        ColumnInformation(ColumnType.QUASI),
    ]

    kanonymity = KAnonymity(5)

    assert not kanonymity.check(
        DataFrame(
            data=[
                [1],
                [1],
                [1],
            ],
        ),
        column_information,
    )

    assert kanonymity.check(
        DataFrame(
            data=[
                [1],
                [1],
                [1],
                [1],
                [1],
            ],
        ),
        column_information,
    )


def test_ldiversity():
    column_information = [
        ColumnInformation(ColumnType.QUASI),
        ColumnInformation(ColumnType.SENSITIVE),
    ]

    constraint = DistinctLDiversity(2)

    assert not constraint.check(
        DataFrame(
            data=[
                [1, 1],
                [1, 1],
                [1, 1],
            ],
        ),
        column_information,
    )

    assert constraint.check(
        DataFrame(
            data=[
                [1, 1],
                [1, 2],
                [1, 3],
            ],
        ),
        column_information,
    )


def test_entropy_ldiversity():
    column_information = [
        ColumnInformation(ColumnType.QUASI),
        ColumnInformation(ColumnType.SENSITIVE),
    ]

    constraint = EntropyLDiversity(2)

    assert not constraint.check(
        DataFrame(
            data=[
                [1, 1],
                [1, 1],
                [1, 1],
            ],
        ),
        column_information,
    )

    assert constraint.check(
        DataFrame(
            data=[
                [1, 1],
                [1, 2],
                [1, 3],
            ],
        ),
        column_information,
    )


def test_tcloseness_hierarchical_distance():
    partition_values = ["gastric ulcer", "gastritis", "stomach cancer"]

    total_histogram = extract_histograms(
        pd.Series(
            [
                "gastric ulcer",
                "gastritis",
                "stomach cancer",
                "gastritis",
                "flu",
                "bronchitis",
                "bronchitis",
                "pneumonia",
                "stomach cancer",
            ]
        )
    )
    total_count = 9

    distance = TCloseness.equal_distance(partition_values, total_histogram, total_count)

    assert abs(distance - 0.44444) < 0.00001


def test_tcloseness_hierarchical_distance2():
    partition_values = ["gastric ulcer", "stomach cancer", "pneumonia"]

    total_histogram = extract_histograms(
        pd.Series(
            [
                "gastric ulcer",
                "gastritis",
                "stomach cancer",
                "gastritis",
                "flu",
                "bronchitis",
                "bronchitis",
                "pneumonia",
                "stomach cancer",
            ]
        )
    )
    total_count = 9

    distance = TCloseness.equal_distance(partition_values, total_histogram, total_count)

    assert abs(distance - 0.5555555555) < 0.0000000001


def _check_numeric_tcloseness(t: float, global_values: list[int], partition_values: list[int]) -> bool:
    dataset = DataFrame({"value": global_values})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.NUMERIC)]

    constraint = TCloseness(t)
    constraint.initialize(dataset, column_information)

    return constraint.check(DataFrame({"value": partition_values}), column_information)


def test_tcloseness_numeric_order_is_sorted_and_distinct():
    dataset = DataFrame({"value": [3, 1, 2, 1, 3]})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.NUMERIC)]

    constraint = TCloseness(0.5)
    constraint.initialize(dataset, column_information)

    assert constraint.orders is not None
    assert constraint.orders[0] is not None
    assert constraint.orders[0].tolist() == [1, 2, 3]


def test_tcloseness_numeric_sorted_unique():
    distance = 3 / 7
    global_values = [1, 2, 3, 4, 5, 6, 7, 8]
    partition_values = [1, 2]

    assert _check_numeric_tcloseness(distance + 0.05, global_values, partition_values)
    assert not _check_numeric_tcloseness(distance - 0.05, global_values, partition_values)


def test_tcloseness_numeric_shuffled():
    distance = 3 / 7
    global_values = [5, 1, 8, 3, 7, 2, 6, 4]
    partition_values = [1, 2]

    assert _check_numeric_tcloseness(distance + 0.05, global_values, partition_values)
    assert not _check_numeric_tcloseness(distance - 0.05, global_values, partition_values)


def test_tcloseness_numeric_duplicates():
    distance = 0.5
    global_values = [1, 1, 2, 2, 3, 3, 4, 4]
    partition_values = [1, 1]

    assert _check_numeric_tcloseness(distance + 0.05, global_values, partition_values)
    assert not _check_numeric_tcloseness(distance - 0.05, global_values, partition_values)


def test_tcloseness_numeric_single_distinct_value():
    assert _check_numeric_tcloseness(0.0, [5, 5, 5], [5])


def test_tcloseness_numeric_partition_equal_to_full_dataset():
    values = [1, 1, 2, 2, 3, 3]

    assert _check_numeric_tcloseness(0.0, values, values)


def test_tcloseness_numeric_row_order_does_not_change_result():
    sorted_values = [1, 2, 3, 4, 5, 6, 7, 8]
    shuffled_values = [5, 1, 8, 3, 7, 2, 6, 4]
    partition_values = [1, 2]

    for t in (0.3, 0.4, 3 / 7, 0.5):
        assert _check_numeric_tcloseness(t, sorted_values, partition_values) == _check_numeric_tcloseness(
            t, shuffled_values, partition_values
        )


def test_tcloseness_numeric():
    assert __package__ is not None
    res = importlib.resources.files(__package__).joinpath("data/100_with_row_id.csv")
    with res.open("r") as iostream:
        dataset = pd.read_csv(iostream, header=None)

    column_information: list[ColumnInformation] = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.NUMERIC),
        *(ColumnInformation() for _ in range(1, len(dataset.columns))),
    ]

    constraint = TCloseness(0.5)
    constraint.initialize(dataset, column_information)

    assert constraint.check(dataset, column_information)


def test_tcloseness_categorical():
    assert __package__ is not None
    res = importlib.resources.files(__package__).joinpath("data/100_with_row_id.csv")
    with res.open("r") as iostream:
        dataset = pd.read_csv(iostream, header=None)

    column_information: list[ColumnInformation] = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        *(ColumnInformation() for _ in range(1, len(dataset.columns))),
    ]

    constraint = TCloseness(0.5)
    constraint.initialize(dataset, column_information)

    assert constraint.check(dataset, column_information)


def test_tcloseness_numeric_fail():
    dataset = pd.DataFrame([3, 4, 5, 6, 11, 8, 7, 9, 10])

    column_information: list[ColumnInformation] = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        *(ColumnInformation() for _ in range(1, len(dataset.columns))),
    ]

    constraint = TCloseness(0.1)
    constraint.initialize(dataset, column_information)

    partition = pd.DataFrame([3, 4, 5])

    assert not constraint.check(partition, column_information)


def _mondrian_dataset() -> tuple[DataFrame, list[ColumnInformation]]:
    dataset = DataFrame(
        {
            "age": [20, 21, 22, 23, 40, 41, 42, 43],
            "disease": list("abababab"),
        }
    )
    column_information = [
        ColumnInformation(ColumnType.QUASI, ColumnClass.NUMERIC, range=NumericalRange(dataset["age"])),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]
    return dataset, column_information


def _check_beta_likeness(beta: float, global_values: list[str], partition_values: list[str]) -> bool:
    dataset = DataFrame({"value": global_values})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    constraint = BetaLikeness(beta)
    constraint.initialize(dataset, column_information)

    return constraint.check(DataFrame({"value": partition_values}), column_information)


def _check_delta_disclosure(delta: float, global_values: list[str], partition_values: list[str]) -> bool:
    dataset = DataFrame({"value": global_values})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    constraint = DeltaDisclosure(delta)
    constraint.initialize(dataset, column_information)

    return constraint.check(DataFrame({"value": partition_values}), column_information)


def test_recursive_c_l_diversity_validation():
    with pytest.raises(ValueError, match="c must be positive"):
        RecursiveCLDiversity(c=0, l=2)

    with pytest.raises(ValueError, match="l must be at least 1"):
        RecursiveCLDiversity(c=2, l=0)


def test_recursive_c_l_diversity_l_one_is_always_satisfied():
    constraint = RecursiveCLDiversity(c=1, l=1)
    dataset = DataFrame({"disease": ["cancer"]})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    assert constraint.check(dataset, column_information)


def test_recursive_c_l_diversity_requires_l_distinct_values():
    constraint = RecursiveCLDiversity(c=10, l=3)
    dataset = DataFrame({"disease": ["a", "a", "b"]})
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    assert not constraint.check(dataset, column_information)


def test_recursive_c_l_diversity_boundary():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"disease": ["a"] * 5 + ["b"] * 2 + ["c"] * 2 + ["d"]})

    # r1 = 5, r2..r4 = 2 + 2 + 1 = 5
    assert not RecursiveCLDiversity(c=1, l=2).check(dataset, column_information)
    assert RecursiveCLDiversity(c=2, l=2).check(dataset, column_information)

    # r1 = 5, r3..r4 = 2 + 1 = 3
    assert RecursiveCLDiversity(c=2, l=3).check(dataset, column_information)
    assert not RecursiveCLDiversity(c=5 / 3, l=3).check(dataset, column_information)


def test_recursive_c_l_diversity_checks_each_sensitive_column_independently():
    column_information = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]
    dataset = DataFrame(
        {
            "disease": ["a"] * 5 + ["b"] * 2 + ["c"] * 2 + ["d"],
            "other": ["x"] * 10,
        }
    )

    assert not RecursiveCLDiversity(c=2, l=2).check(dataset, column_information)


def test_recursive_c_l_diversity_without_sensitive_column_is_vacuously_true():
    column_information = [ColumnInformation(ColumnType.QUASI, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"zip": ["1", "2"]})

    assert RecursiveCLDiversity(c=2, l=2).check(dataset, column_information)


def test_recursive_c_l_diversity_mondrian_integration():
    dataset, column_information = _mondrian_dataset()
    constraint = RecursiveCLDiversity(c=2, l=2)
    mondrian = Mondrian(MondrianOptions([KAnonymity(2), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)


def test_beta_likeness_validation():
    with pytest.raises(ValueError, match="beta must be positive"):
        BetaLikeness(beta=0)

    with pytest.raises(ValueError, match="beta must be positive"):
        BetaLikeness(beta=-1)


def test_beta_likeness_requires_initialize():
    constraint = BetaLikeness(beta=0.5)
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    with pytest.raises(RuntimeError, match="expected to be initialized"):
        constraint.check(DataFrame({"value": ["a"]}), column_information)


def test_beta_likeness_identical_distribution():
    values = ["a"] * 50 + ["b"] * 50

    assert _check_beta_likeness(0.1, values, values)


def test_beta_likeness_rare_value_bound():
    # p = 0.5 and -ln(p) ~ 0.69 > beta = 0.5, so q <= (1 + 0.5) * 0.5 = 0.75
    global_values = ["a"] * 100 + ["b"] * 100

    assert _check_beta_likeness(0.5, global_values, ["a"] * 75 + ["b"] * 25)
    assert not _check_beta_likeness(0.5, global_values, ["a"] * 76 + ["b"] * 24)


def test_beta_likeness_frequent_value_bound():
    # p = 0.9 and -ln(p) ~ 0.105 < beta = 1.0, so q <= (1 - ln(p)) * p ~ 0.995
    global_values = ["a"] * 900 + ["b"] * 100

    assert _check_beta_likeness(1.0, global_values, ["a"] * 95 + ["b"] * 5)
    assert not _check_beta_likeness(1.0, global_values, ["a"] * 100)


def test_beta_likeness_value_absent_from_partition_has_negative_gain():
    global_values = ["a"] * 50 + ["b"] * 25 + ["c"] * 25
    partition_values = ["a"] * 50 + ["b"] * 50

    # c is absent from the partition: (0 - 0.25) / 0.25 = -1 <= min(beta, -ln(0.25))
    assert _check_beta_likeness(2.0, global_values, partition_values)


def test_beta_likeness_value_absent_from_global_dataset():
    assert not _check_beta_likeness(0.5, ["a", "b"], ["a", "c"])


def test_beta_likeness_without_sensitive_column_is_vacuously_true():
    dataset = DataFrame({"zip": ["1", "2"]})
    column_information = [ColumnInformation(ColumnType.QUASI, ColumnClass.CATEGORICAL)]

    constraint = BetaLikeness(0.5)
    constraint.initialize(dataset, column_information)

    assert constraint.check(dataset, column_information)


def test_beta_likeness_mondrian_integration():
    dataset, column_information = _mondrian_dataset()
    constraint = BetaLikeness(0.1)
    mondrian = Mondrian(MondrianOptions([KAnonymity(2), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)
    assert constraint.total_count == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)


def test_delta_disclosure_validation():
    with pytest.raises(ValueError, match="delta must be positive"):
        DeltaDisclosure(delta=0)

    with pytest.raises(ValueError, match="delta must be positive"):
        DeltaDisclosure(delta=-1)


def test_delta_disclosure_requires_initialize():
    constraint = DeltaDisclosure(delta=0.5)
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]

    with pytest.raises(RuntimeError, match="expected to be initialized"):
        constraint.check(DataFrame({"value": ["a"]}), column_information)


def test_delta_disclosure_identical_distribution():
    values = ["a"] * 50 + ["b"] * 50

    assert _check_delta_disclosure(0.1, values, values)


def test_delta_disclosure_boundary():
    global_values = ["a"] * 50 + ["b"] * 50

    # ratios q/p = 1.5 and 0.5; |ln 0.5| = ln 2, which is not strictly below delta
    assert _check_delta_disclosure(math.log(2) + 0.01, global_values, ["a"] * 75 + ["b"] * 25)
    assert not _check_delta_disclosure(math.log(2), global_values, ["a"] * 75 + ["b"] * 25)

    # ratios q/p = 1.2 and 0.8 are strictly inside the bound
    assert _check_delta_disclosure(math.log(2), global_values, ["a"] * 60 + ["b"] * 40)


def test_delta_disclosure_value_missing_from_partition():
    global_values = ["a"] * 50 + ["b"] * 50

    assert not _check_delta_disclosure(1.0, global_values, ["a"] * 100)


def test_delta_disclosure_value_absent_from_global_dataset():
    assert not _check_delta_disclosure(1.0, ["a", "b"], ["a", "c"])


def test_delta_disclosure_without_sensitive_column_is_vacuously_true():
    dataset = DataFrame({"zip": ["1", "2"]})
    column_information = [ColumnInformation(ColumnType.QUASI, ColumnClass.CATEGORICAL)]

    constraint = DeltaDisclosure(1.0)
    constraint.initialize(dataset, column_information)

    assert constraint.check(dataset, column_information)


def test_delta_disclosure_mondrian_integration():
    dataset, column_information = _mondrian_dataset()
    constraint = DeltaDisclosure(0.1)
    mondrian = Mondrian(MondrianOptions([KAnonymity(2), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)
    assert constraint.total_count == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)


def test_stratified_ldiversity_validation():
    with pytest.raises(ValueError, match="l-diversity"):
        StratifiedLDiversity(KAnonymity(2))  # ty: ignore[invalid-argument-type]


def test_stratified_ldiversity_blocks_cross_attribute_inference():
    # Machanavajjhala et al., Section 4.3: the block is 3-diverse in S and
    # in V separately, but S != s1 forces V = v3.
    column_information = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]
    dataset = DataFrame(
        {
            "S": ["s1", "s1", "s2", "s3"],
            "V": ["v1", "v2", "v3", "v3"],
        }
    )

    assert DistinctLDiversity(3).check(dataset, column_information)
    assert not StratifiedLDiversity(DistinctLDiversity(3)).check(dataset, column_information)


def test_stratified_ldiversity_passes_when_each_stratum_is_diverse():
    column_information = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]
    dataset = DataFrame(
        {
            "S": ["s1", "s1", "s2", "s2"],
            "V": ["v1", "v2", "v1", "v2"],
        }
    )

    assert StratifiedLDiversity(DistinctLDiversity(2)).check(dataset, column_information)


def test_stratified_ldiversity_with_one_sensitive_column_matches_base():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    base = DistinctLDiversity(2)
    stratified = StratifiedLDiversity(base)

    for values in (["a", "b"], ["a", "a"], ["a", "b", "c"]):
        dataset = DataFrame({"value": values})
        assert stratified.check(dataset, column_information) == base.check(dataset, column_information)


def test_stratified_ldiversity_without_sensitive_column_is_vacuously_true():
    column_information = [ColumnInformation(ColumnType.QUASI, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"zip": ["1", "2"]})

    assert StratifiedLDiversity(DistinctLDiversity(2)).check(dataset, column_information)


def test_stratified_ldiversity_supports_entropy_and_recursive_variants():
    column_information = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]
    dataset = DataFrame(
        {
            "S": ["s1", "s1", "s2", "s2"],
            "V": ["v1", "v2", "v1", "v2"],
        }
    )

    assert StratifiedLDiversity(EntropyLDiversity(2)).check(dataset, column_information)
    assert StratifiedLDiversity(RecursiveCLDiversity(c=2, l=2)).check(dataset, column_information)


def test_stratified_ldiversity_mondrian_integration():
    dataset = DataFrame(
        {
            "age": [20, 21, 22, 23, 40, 41, 42, 43],
            "disease": ["a", "b", "a", "b", "a", "b", "a", "b"],
            "treatment": ["x", "x", "y", "y", "x", "x", "y", "y"],
        }
    )
    column_information = [
        ColumnInformation(ColumnType.QUASI, ColumnClass.NUMERIC, range=NumericalRange(dataset["age"])),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]

    constraint = StratifiedLDiversity(DistinctLDiversity(2))
    mondrian = Mondrian(MondrianOptions([KAnonymity(4), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)


def _disease_hierarchy() -> MaterializedHierarchy:
    return MaterializedHierarchy(
        [
            ["a1", "A", "*"],
            ["a2", "A", "*"],
            ["b1", "B", "*"],
            ["b2", "B", "*"],
        ]
    )


def test_tcloseness_default_categorical_metric_is_equal():
    assert TCloseness(0.2).categorical_metric == "equal"


def test_tcloseness_rejects_unknown_categorical_metric():
    with pytest.raises(ValueError, match="categorical metric"):
        TCloseness(0.2, categorical_metric="bogus")


def test_tcloseness_hierarchical_emd_uses_taxonomy_distance():
    column_information = [
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL, hierarchy=_disease_hierarchy())
    ]
    global_dataset = DataFrame({"disease": ["a1"] * 100 + ["a2"] * 100 + ["b1"] * 100 + ["b2"] * 100})
    partition = DataFrame({"disease": ["a1"] * 25 + ["a2"] * 75 + ["b1"] * 50 + ["b2"] * 50})

    # Equal distance is 0.125, hierarchical EMD is 0.0625: moving mass
    # between a1 and a2 stays inside the A subtree and costs half as much.
    equal = TCloseness(0.1)
    equal.initialize(global_dataset, column_information)
    assert not equal.check(partition, column_information)

    hierarchical = TCloseness(0.1, categorical_metric="hierarchical")
    hierarchical.initialize(global_dataset, column_information)
    assert hierarchical.check(partition, column_information)


def test_tcloseness_hierarchical_emd_matches_equal_distance_for_flat_hierarchy():
    hierarchy = MaterializedHierarchy([["a", "*"], ["b", "*"], ["c", "*"]])
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL, hierarchy=hierarchy)]
    global_dataset = DataFrame({"disease": ["a"] * 2 + ["b"] * 2 + ["c"] * 2})
    partition = DataFrame({"disease": ["a"] * 2 + ["b"] * 2})

    for t in (0.2, 0.3):
        equal = TCloseness(t)
        equal.initialize(global_dataset, column_information)

        hierarchical = TCloseness(t, categorical_metric="hierarchical")
        hierarchical.initialize(global_dataset, column_information)

        assert hierarchical.check(partition, column_information) == equal.check(partition, column_information)


def test_tcloseness_hierarchical_requires_hierarchy():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"disease": ["a", "b"]})

    constraint = TCloseness(0.2, categorical_metric="hierarchical")

    with pytest.raises(ValueError, match="Missing hierarchy"):
        constraint.initialize(dataset, column_information)


def test_tcloseness_hierarchical_rejects_values_outside_hierarchy():
    hierarchy = MaterializedHierarchy([["a", "*"], ["b", "*"]])
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL, hierarchy=hierarchy)]
    dataset = DataFrame({"disease": ["a", "b", "c"]})

    constraint = TCloseness(0.2, categorical_metric="hierarchical")

    with pytest.raises(ValueError, match="not leaves"):
        constraint.initialize(dataset, column_information)


def test_tcloseness_hierarchical_mondrian_integration():
    hierarchy = MaterializedHierarchy([["a", "A", "*"], ["b", "B", "*"]])
    dataset = DataFrame(
        {
            "age": [20, 21, 22, 23, 40, 41, 42, 43],
            "disease": list("abababab"),
        }
    )
    column_information = [
        ColumnInformation(ColumnType.QUASI, ColumnClass.NUMERIC, range=NumericalRange(dataset["age"])),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL, hierarchy=hierarchy),
    ]

    constraint = TCloseness(0.2, categorical_metric="hierarchical")
    mondrian = Mondrian(MondrianOptions([KAnonymity(2), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)
    assert constraint.total_count == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)


def test_positive_disclosure_values_are_stored_as_frozenset():
    constraint = RecursiveCLDiversity(c=2, l=2, positive_disclosure_values=["healthy"])  # ty: ignore[invalid-argument-type]

    assert constraint.positive_disclosure_values == frozenset({"healthy"})


def test_positive_disclosure_allows_whitelisted_value_to_dominate():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"condition": ["healthy"] * 100 + ["cancer"] * 5 + ["diabetes"] * 3 + ["flu"] * 2})

    assert not RecursiveCLDiversity(c=2, l=3).check(dataset, column_information)
    assert RecursiveCLDiversity(c=2, l=3, positive_disclosure_values=frozenset({"healthy"})).check(
        dataset, column_information
    )


def test_positive_disclosure_rejects_dominant_non_whitelisted_value():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"condition": ["healthy"] * 100 + ["cancer"] * 20 + ["diabetes"] * 3 + ["flu"] * 2})

    constraint = RecursiveCLDiversity(c=2, l=3, positive_disclosure_values=frozenset({"healthy"}))

    assert not constraint.check(dataset, column_information)


def test_positive_disclosure_second_condition():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    # y = 2 > l - 1 = 1: the top value is whitelisted, so the runner-up
    # must not dominate the values below it.
    dataset = DataFrame({"condition": ["healthy"] * 10 + ["cancer"] * 9})

    assert not RecursiveCLDiversity(c=0.5, l=2, positive_disclosure_values=frozenset({"healthy"})).check(
        dataset, column_information
    )
    assert RecursiveCLDiversity(c=2, l=2, positive_disclosure_values=frozenset({"healthy"})).check(
        dataset, column_information
    )


def test_positive_disclosure_second_condition_passes_with_support():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"condition": ["healthy"] * 10 + ["cancer"] * 4 + ["diabetes"] * 4 + ["flu"] * 4})

    constraint = RecursiveCLDiversity(c=0.5, l=2, positive_disclosure_values=frozenset({"healthy"}))

    # r_y = 4 < 0.5 * r_1 + 0.5 * (r_3 + r_4) = 0.5 * 10 + 0.5 * 8 = 9
    assert constraint.check(dataset, column_information)


def test_positive_disclosure_all_values_whitelisted_is_satisfied():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    dataset = DataFrame({"condition": ["a", "b"]})

    constraint = RecursiveCLDiversity(c=2, l=2, positive_disclosure_values=frozenset({"a", "b"}))

    assert constraint.check(dataset, column_information)


def test_positive_disclosure_empty_set_matches_standard():
    column_information = [ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL)]
    standard = RecursiveCLDiversity(c=2, l=2)
    with_empty_set = RecursiveCLDiversity(c=2, l=2, positive_disclosure_values=frozenset())

    for values in (["a", "b"], ["a", "a"], ["a", "b", "c"], ["a", "a", "b", "b"]):
        dataset = DataFrame({"value": values})
        assert with_empty_set.check(dataset, column_information) == standard.check(dataset, column_information)


def test_positive_disclosure_mondrian_integration():
    dataset = DataFrame(
        {
            "age": [20, 21, 22, 23, 40, 41, 42, 43],
            "condition": ["healthy", "healthy", "healthy", "sick", "healthy", "healthy", "healthy", "sick"],
        }
    )
    column_information = [
        ColumnInformation(ColumnType.QUASI, ColumnClass.NUMERIC, range=NumericalRange(dataset["age"])),
        ColumnInformation(ColumnType.SENSITIVE, ColumnClass.CATEGORICAL),
    ]

    constraint = RecursiveCLDiversity(c=2, l=2, positive_disclosure_values=frozenset({"healthy"}))
    mondrian = Mondrian(MondrianOptions([KAnonymity(2), constraint]))

    anonymized, report = mondrian.anonymize(dataset, column_information)

    assert report.anonymized
    assert len(anonymized) == len(dataset)

    for _, partition in anonymized.groupby("age"):
        assert constraint.check(partition, column_information)
