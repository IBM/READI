import importlib.resources

import pandas as pd
from pandas import DataFrame

from risk_assessment.anonymization import DistinctLDiversity, EntropyLDiversity, KAnonymity, TCloseness
from risk_assessment.metrics.informationloss import ColumnClass, ColumnInformation, ColumnType
from risk_assessment.utility import extract_histograms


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
