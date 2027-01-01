"""Privacy constraints and base classes for data anonymization algorithms.

This module provides the foundational abstractions for dataset anonymization,
including the abstract base classes for anonymization algorithms and privacy
constraints, as well as concrete implementations of common privacy models:
k-Anonymity, l-Diversity (Distinct, Entropy and Recursive (c,l) variants),
t-Closeness, beta-likeness and delta-disclosure privacy. For aggregate queries
over data you cannot publish, see
:class:`DPStatistics <risk_assessment.anonymization.dp.DPStatistics>`
(differential privacy, optional ``dp`` extra).

Typical usage::

    from risk_assessment.anonymization import KAnonymity, TCloseness
    from risk_assessment.anonymization.mondrian import Mondrian, MondrianOptions

    constraints = [KAnonymity(k=5), TCloseness(t=0.2)]
    options = MondrianOptions(privacy_constraints=constraints)
    mondrian = Mondrian(options)
    anonymized_df, report = mondrian.anonymize(df, column_information)
"""

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import Any

import pandas as pd
from pandas import DataFrame, Series

from risk_assessment.anonymization.dp import DPStatistics
from risk_assessment.metrics.informationloss import ColumnClass, ColumnInformation, ColumnType
from risk_assessment.utility import calculate_entropy, extract_histograms
from risk_assessment.utility.hierarchy import GeneralizationHierarchy, GeneralizationNode


@dataclass
class AnonymizationReport:
    """Result report produced by an anonymization algorithm.

    Attributes:
        anonymized: Whether the dataset was successfully anonymized.
        suppression_rate: Fraction of rows suppressed (0.0–100.0). Defaults to 0.0.
        generalization_levels: Per-column generalization levels applied, if available.
    """

    anonymized: bool
    suppression_rate: float = 0.0
    generalization_levels: list[int] | None = None


class AnonymizationAlgorithm(ABC):
    """Abstract base class for anonymization algorithms.

    Subclasses implement the ``anonymize`` method to transform a dataset so that
    it satisfies the configured privacy constraints.
    """

    @abstractmethod
    def anonymize(
        self, dataset: DataFrame, column_information: list[ColumnInformation]
    ) -> tuple[DataFrame, AnonymizationReport]:
        """Anonymize the dataset.

        Args:
            dataset: The input DataFrame to anonymize.
            column_information: Metadata describing each column's type, class,
                and associated hierarchy or range.

        Returns:
            A tuple of ``(anonymized_dataset, report)`` where ``report``
            summarises whether anonymization succeeded and at what cost.
        """
        pass


class PrivacyConstraint(ABC):
    """Abstract base class for privacy constraints.

    A privacy constraint defines the condition that each equivalence class
    (partition) in an anonymized dataset must satisfy.
    """

    def initialize(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> None:
        """Prepare the constraint using the full dataset before partition checks.

        Anonymization algorithms call this once at the start of ``anonymize()``.
        Constraints that depend on global dataset statistics (for example
        :class:`TCloseness`) override it; the default implementation is a no-op.

        Args:
            dataset: The complete (un-partitioned) dataset.
            column_information: Metadata describing each column.
        """
        return

    @abstractmethod
    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        """Check whether the partition satisfies this constraint.

        Args:
            dataset: A single equivalence-class partition of the full dataset.
            column_information: Metadata describing each column.

        Returns:
            True if the constraint is satisfied, False otherwise.
        """
        pass


@dataclass
class KAnonymity(PrivacyConstraint):
    """k-Anonymity privacy constraint.

    A partition satisfies k-Anonymity when it contains at least *k* records,
    ensuring that each individual is indistinguishable from at least k-1 others
    with respect to the quasi-identifier attributes.

    Attributes:
        k: Minimum required equivalence-class size.
    """

    k: int

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        """Return True if the partition has at least k records."""
        return len(dataset) >= self.k


@dataclass
class DistinctLDiversity(PrivacyConstraint):
    """Distinct l-Diversity privacy constraint.

    A partition satisfies Distinct l-Diversity when every sensitive attribute
    column contains at least *l* distinct values, limiting the ability to infer
    a specific sensitive value for any individual.

    Attributes:
        l: Minimum number of distinct sensitive values required per partition.
    """

    l: int  # noqa: E741

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        for sensitive_column in [
            column_name
            for index, column_name in enumerate(dataset.columns)
            if column_information[index].column_type == ColumnType.SENSITIVE
        ]:
            unique_values = dataset[sensitive_column].unique()

            if len(unique_values) < self.l:
                return False

        return True


@dataclass
class EntropyLDiversity(PrivacyConstraint):
    """Entropy l-Diversity privacy constraint.

    A partition satisfies Entropy l-Diversity when, for every sensitive column,
    the Shannon entropy of the value distribution is at least log(l).  This is
    a stronger guarantee than Distinct l-Diversity because it also requires the
    values to be roughly evenly distributed.

    Attributes:
        l: Minimum entropy threshold expressed as log(l).
    """

    l: int  # noqa: E741

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        for sensitive_column in [
            column_name
            for index, column_name in enumerate(dataset.columns)
            if column_information[index].column_type == ColumnType.SENSITIVE
        ]:
            if not self._check_entropy(dataset, sensitive_column):
                return False

        return True

    def _check_entropy(self, dataset: DataFrame, column: str) -> bool:
        if len(dataset) < self.l:
            return False

        return self._check_histogram_entropy(dataset[column].value_counts(), len(dataset))

    def _check_histogram_entropy(self, histogram: Series, number_record: int) -> bool:
        entropy: float = calculate_entropy(histogram, number_record)

        return math.log(self.l) <= entropy


def _histogram_and_order(values: Series) -> tuple[Series, Series]:
    return (
        values.value_counts(),
        values.drop_duplicates().sort_values(),
    )


def _initialize_histograms_and_order(
    dataset: DataFrame, column_information: list[ColumnInformation]
) -> tuple[list[Series | None], list[Series | None]]:
    histograms: list[Series | None] = []
    orders: list[Series | None] = []

    for index, c_i in enumerate(column_information):
        if c_i.column_type == ColumnType.SENSITIVE:
            if c_i.column_class in (ColumnClass.NUMERIC, ColumnClass.CATEGORICAL):
                (histogram, order) = _histogram_and_order(dataset[dataset.columns[index]])
            else:
                raise ValueError(f"Unsupported column class {c_i.column_class} for {dataset.columns[index]}")

            histograms.append(histogram)
            orders.append(order)
        else:
            histograms.append(None)
            orders.append(None)

    return (histograms, orders)


def _initialize_sensitive_histograms(
    dataset: DataFrame, column_information: list[ColumnInformation]
) -> list[Series | None]:
    histograms: list[Series | None] = []

    for index, c_i in enumerate(column_information):
        if c_i.column_type == ColumnType.SENSITIVE:
            histograms.append(dataset[dataset.columns[index]].value_counts())
        else:
            histograms.append(None)

    return histograms


@dataclass
class _HierarchyEMD:
    """Precomputed taxonomy tree used for hierarchy-aware categorical EMD."""

    height: int
    leaves: list[Any]
    leaf_set: set[Any]
    internal_nodes: list[Any]
    children: dict[Any, list[Any]]
    node_height: dict[Any, int]


def _build_hierarchy_emd(hierarchy: GeneralizationHierarchy) -> _HierarchyEMD:
    try:
        root_node = hierarchy[hierarchy.top_term]
    except (KeyError, NotImplementedError) as e:
        raise ValueError("Hierarchical t-closeness requires a traversable hierarchy") from e

    children: dict[Any, list[Any]] = {}
    node_height: dict[Any, int] = {}
    leaves: list[Any] = []
    internal_nodes: list[Any] = []
    visited: set[Any] = set()

    def visit(node: GeneralizationNode) -> int:
        if node.value in visited:
            return node_height[node.value]
        visited.add(node.value)

        child_nodes = node.children
        children[node.value] = [child.value for child in child_nodes]

        if not child_nodes:
            node_height[node.value] = 0
            leaves.append(node.value)
            return 0

        height = 1 + max(visit(child) for child in child_nodes)
        node_height[node.value] = height
        internal_nodes.append(node.value)
        return height

    height = visit(root_node)

    return _HierarchyEMD(
        height=height,
        leaves=leaves,
        leaf_set=set(leaves),
        internal_nodes=internal_nodes,
        children=children,
        node_height=node_height,
    )


def _hierarchical_emd(values: Series, histogram: Series, total_count: int, tree: _HierarchyEMD) -> float:
    local_count = len(values)

    if local_count == 0 or tree.height == 0:
        return 0.0

    local_histogram = values.value_counts()

    unknown = set(local_histogram.index) - tree.leaf_set
    if unknown:
        raise ValueError(f"Values {sorted(map(str, unknown))[:5]} are not leaves of the hierarchy")

    extra: dict[Any, float] = dict.fromkeys(tree.children, 0.0)

    for leaf in tree.leaves:
        p = histogram.get(leaf, 0) / total_count
        q = local_histogram.get(leaf, 0) / local_count
        extra[leaf] = p - q

    for node in tree.internal_nodes:
        extra[node] = sum(extra[child] for child in tree.children[node])

    distance = 0.0

    for node in tree.internal_nodes:
        positive = sum(extra[child] for child in tree.children[node] if extra[child] > 0)
        negative = -sum(extra[child] for child in tree.children[node] if extra[child] < 0)
        distance += min(positive, negative) * tree.node_height[node] / tree.height

    return distance


class TCloseness(PrivacyConstraint):
    """t-Closeness privacy constraint.

    A partition satisfies t-Closeness when the distribution of each sensitive
    attribute within the partition is no further than *t* from the distribution
    in the full dataset.

    Categorical sensitive attributes use the Earth Mover's Distance. With
    ``categorical_metric="equal"`` (the default) the ground distance between
    any two distinct values is 1, which reduces to half the L1 distance
    between the distributions. With ``categorical_metric="hierarchical"``
    the ground distance is the taxonomy-tree distance from Li et al.,
    "t-Closeness: Privacy Beyond k-Anonymity and l-Diversity" (ICDE 2007):
    the level of the lowest common ancestor divided by the hierarchy height.
    The hierarchical metric requires every sensitive categorical column to
    have a :attr:`ColumnInformation.hierarchy` whose leaves cover the
    column's values; otherwise :meth:`initialize` raises ``ValueError``.

    Numerical sensitive attributes use the ordered-distance metric.

    Anonymization algorithms call :meth:`initialize` with the full dataset
    automatically; call it manually before using :meth:`check` on its own.

    Attributes:
        t: Maximum allowed distance between the partition and global distributions.
        categorical_metric: ``"equal"`` (default) or ``"hierarchical"``.
    """

    def __init__(self, t: float, categorical_metric: str = "equal"):
        if categorical_metric not in ("equal", "hierarchical"):
            raise ValueError(f"Unknown categorical metric: {categorical_metric}")

        self.t = t
        self.categorical_metric = categorical_metric
        self.histograms: list[Series | None] | None = None
        self.orders: list[Series | None] | None = None
        self.total_count: int | None = None
        self._hierarchy_trees: list[_HierarchyEMD | None] | None = None

    def initialize(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> None:
        """Pre-compute global histograms and value ordering from the full dataset.

        Must be called once before :meth:`check` is used on individual partitions.

        Args:
            dataset: The complete (un-partitioned) dataset.
            column_information: Metadata describing each column.
        """
        (self.histograms, self.orders) = _initialize_histograms_and_order(dataset, column_information)
        self.total_count = len(dataset)
        self._hierarchy_trees = None

        if self.categorical_metric == "hierarchical":
            self._hierarchy_trees = self._build_hierarchy_trees(dataset, column_information)

    def _build_hierarchy_trees(
        self, dataset: DataFrame, column_information: list[ColumnInformation]
    ) -> list[_HierarchyEMD | None]:
        trees: list[_HierarchyEMD | None] = []

        for index, c_i in enumerate(column_information):
            if c_i.column_type == ColumnType.SENSITIVE and c_i.column_class == ColumnClass.CATEGORICAL:
                if c_i.hierarchy is None:
                    raise ValueError(f"Missing hierarchy for sensitive column {dataset.columns[index]}")

                tree = _build_hierarchy_emd(c_i.hierarchy)
                unknown = set(dataset[dataset.columns[index]].unique()) - tree.leaf_set

                if unknown:
                    raise ValueError(
                        f"Values {sorted(map(str, unknown))[:5]} in column {dataset.columns[index]} "
                        "are not leaves of the hierarchy"
                    )

                trees.append(tree)
            else:
                trees.append(None)

        return trees

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        if self.histograms is None or self.orders is None or self.total_count is None:
            raise RuntimeError("TCloseness is expected to be initialized with dataset information")

        for index, c_i in enumerate(column_information):
            if c_i.column_type == ColumnType.SENSITIVE:
                order = self.orders[index]
                histogram = self.histograms[index]

                if order is None or histogram is None:
                    raise RuntimeError("Sensitive column has uninitialized histogram or order")

                if not self._check(dataset[dataset.columns[index]], c_i, histogram, order, index, self.total_count):
                    return False

        return True

    def _check(
        self,
        values: Series,
        column_information: ColumnInformation,
        histogram: Series,
        order: Series,
        index: int,
        total_count: int,
    ) -> bool:
        if column_information.column_class == ColumnClass.CATEGORICAL:
            if self.categorical_metric == "hierarchical":
                if self._hierarchy_trees is None:
                    raise RuntimeError("TCloseness is expected to be initialized with dataset information")

                tree = self._hierarchy_trees[index]

                if tree is None:
                    raise RuntimeError("Sensitive column has uninitialized hierarchy")

                return _hierarchical_emd(values, histogram, total_count, tree) <= self.t

            return self._check_categorical(values, histogram, order)
        if column_information.column_class == ColumnClass.NUMERIC:
            return self._check_numerical(values, histogram, order)

        raise ValueError(f"Unsupported column class {column_information.column_class}")

    def _check_numerical(self, values: Series, histogram: Series, order: Series) -> bool:
        if len(order) <= 1:
            return True

        local_histogram = values.value_counts()

        sum = 0.0
        distance = 0.0

        local_count = len(values)

        for q in order:
            q_frequency = histogram[q] / self.total_count
            p_frequency = (local_histogram.get(q, 0.0)) / local_count

            sum += p_frequency - q_frequency
            distance += abs(sum)

        t_value = distance / (len(order) - 1)

        return t_value <= self.t

    def _check_categorical(self, values: Series, histogram: Series, order: Series) -> bool:
        sum = 0.0

        local_histogram = values.value_counts()

        local_count = len(values)

        for key in histogram.index:
            value = histogram[key]
            q_frequency = value / self.total_count
            p_frequency = (local_histogram.get(key, 0.0)) / local_count

            sum += abs(p_frequency - q_frequency)

        t_value = sum / 2

        return t_value <= self.t

    @staticmethod
    def equal_distance(partition_values: list[str], total_histogram: Series, total_count: int) -> float:
        partition_histogram = extract_histograms(pd.Series(partition_values))

        partition_size = len(partition_values)

        sum = 0.0

        for key in total_histogram.index:
            count = int(total_histogram[key] or 0)
            q_freq = count / total_count
            p_freq = int(partition_histogram.get(key) or 0) / partition_size

            sum += abs(p_freq - q_freq)

        return sum / 2.0


@dataclass
class RecursiveCLDiversity(PrivacyConstraint):
    """Recursive (c,l)-diversity privacy constraint.

    Implements the recursive (c,l)-diversity instantiation of the
    l-diversity principle from Machanavajjhala et al., "l-Diversity:
    Privacy Beyond k-Anonymity" (ICDE 2006; IEEE TKDE 2007),
    Definition 4.2.

    In a partition, let r_1 >= r_2 >= ... >= r_m be the frequencies of
    the sensitive values in descending order. The partition satisfies
    recursive (c,l)-diversity when:

        r_1 < c * (r_l + r_{l+1} + ... + r_m)

    For l = 1 the constraint is always satisfied. For l > 1 it requires
    at least l distinct sensitive values and bounds how dominant the most
    frequent value may be once the l - 1 next most frequent values are
    accounted for.

    When ``positive_disclosure_values`` is non-empty, this implements the
    positive-disclosure variant from Definition 4.3 of the same paper.
    Values in that set (for example ``"healthy"``) may be disclosed
    positively. If the most frequent value outside the set has rank y,
    the partition must satisfy one of:

        y <= l - 1 and r_y < c * (r_l + r_{l+1} + ... + r_m)
        y >  l - 1 and r_y < c * (r_{l-1} + ... + r_{y-1})
                              + c * (r_{y+1} + ... + r_m)

    Each sensitive column is checked independently. A partition with no
    sensitive column satisfies the constraint vacuously.

    This is a risk-reduction technique, not a compliance threshold. Like
    the other l-diversity variants it does not prevent probabilistic
    inference or linkage attacks, and it does not address membership
    disclosure. See Article 29 Working Party Opinion 05/2014 (WP216).

    Attributes:
        c: Positive constant bounding the dominance of the most frequent value.
        l: Number of well-represented values required; must be at least 1.
        positive_disclosure_values: Sensitive values for which positive
            disclosure is allowed. Empty by default.
    """

    c: float
    l: int  # noqa: E741
    positive_disclosure_values: frozenset[Any] = field(default=frozenset())

    def __post_init__(self) -> None:
        if self.c <= 0:
            raise ValueError("c must be positive")
        if self.l < 1:
            raise ValueError("l must be at least 1")

        self.positive_disclosure_values = frozenset(self.positive_disclosure_values)

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        for index, c_i in enumerate(column_information):
            if c_i.column_type != ColumnType.SENSITIVE:
                continue

            if not self._check_sensitive_column(dataset[dataset.columns[index]]):
                return False

        return True

    def _check_sensitive_column(self, values: Series) -> bool:
        if self.l == 1:
            return True

        frequencies = values.value_counts()

        if frequencies.empty:
            return False

        y = next(
            (
                rank
                for rank, value in enumerate(frequencies.index, start=1)
                if value not in self.positive_disclosure_values
            ),
            None,
        )

        if y is None:
            return True

        r_y = frequencies.iloc[y - 1]

        if y <= self.l - 1:
            return bool(r_y < self.c * frequencies.iloc[self.l - 1 :].sum())

        more_frequent = frequencies.iloc[self.l - 2 : y - 1].sum()
        less_frequent = frequencies.iloc[y:].sum()

        return bool(r_y < self.c * more_frequent + self.c * less_frequent)


@dataclass
class BetaLikeness(PrivacyConstraint):
    """Beta-likeness privacy constraint (enhanced form).

    Implements enhanced beta-likeness from Cao and Karras, "Publishing
    Microdata with a Robust Privacy Guarantee" (PVLDB 5(11), 2012),
    Definition 3. The paper's final model is the enhanced form, so
    "beta-likeness" here refers to it.

    For each sensitive value v with global frequency p and frequency q
    in a partition, the relative information gain must satisfy:

        (q - p) / p <= min(beta, -ln(p))

    where ln is the natural logarithm. The bound is beta for rare values
    (p <= e^-beta) and -ln(p) for frequent ones, so a value that is
    already common globally cannot become certain within a partition.
    Values absent from the partition have negative gain and are not
    constrained; a value absent from the global dataset but present in
    the partition violates the constraint.

    Anonymization algorithms call :meth:`initialize` with the full
    dataset automatically; call it manually before using :meth:`check`
    on its own.

    Each sensitive column is checked independently. A partition with no
    sensitive column satisfies the constraint vacuously.

    This is a risk-reduction technique, not a compliance threshold. It
    assumes the global sensitive-value distribution is public knowledge,
    bounds positive information gain only, and does not prevent
    membership disclosure or attacks that use background knowledge
    beyond the global distribution. See Article 29 Working Party Opinion
    05/2014 (WP216).

    Attributes:
        beta: Positive threshold on relative information gain.
    """

    beta: float
    histograms: list[Series | None] | None = field(init=False, default=None)
    total_count: int | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        if self.beta <= 0:
            raise ValueError("beta must be positive")

    def initialize(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> None:
        """Pre-compute global sensitive-value frequencies from the full dataset.

        Args:
            dataset: The complete (un-partitioned) dataset.
            column_information: Metadata describing each column.
        """
        self.histograms = _initialize_sensitive_histograms(dataset, column_information)
        self.total_count = len(dataset)

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        if self.histograms is None or self.total_count is None:
            raise RuntimeError("BetaLikeness is expected to be initialized with dataset information")

        for index, c_i in enumerate(column_information):
            if c_i.column_type != ColumnType.SENSITIVE:
                continue

            histogram = self.histograms[index]

            if histogram is None:
                raise RuntimeError("Sensitive column has uninitialized histogram")

            if not self._check_sensitive_column(dataset[dataset.columns[index]], histogram, self.total_count):
                return False

        return True

    def _check_sensitive_column(self, values: Series, histogram: Series, total_count: int) -> bool:
        local_count = len(values)

        if local_count == 0:
            return True

        local_histogram = values.value_counts()

        for value in local_histogram.index:
            p = histogram.get(value, 0) / total_count
            q = local_histogram[value] / local_count

            if p == 0:
                return False

            if (q - p) / p > min(self.beta, -math.log(p)):
                return False

        return True


@dataclass
class DeltaDisclosure(PrivacyConstraint):
    """Delta-disclosure privacy constraint.

    Implements delta-disclosure privacy from Brickell and Shmatikov,
    "The Cost of Privacy: Destruction of Data-mining Utility in
    Anonymized Data Publishing" (KDD 2008), Definition 1.

    A partition is delta-disclosure-private with respect to a sensitive
    attribute when, for every sensitive value s:

        |ln(q_s / p_s)| < delta

    where p_s is the frequency of s in the full dataset, q_s is its
    frequency in the partition, and ln is the natural logarithm. The
    in-partition frequency must therefore stay within a multiplicative
    factor e^delta of the global one. Because the bound is
    multiplicative, every value that occurs globally must also occur in
    every partition; a value missing from a partition (or present only
    in the partition) violates the constraint.

    Anonymization algorithms call :meth:`initialize` with the full
    dataset automatically; call it manually before using :meth:`check`
    on its own.

    Each sensitive column is checked independently. A partition with no
    sensitive column satisfies the constraint vacuously.

    This is a risk-reduction technique, not a compliance threshold. It
    is very strict in practice (every sensitive value must appear in
    every equivalence class), does not prevent membership disclosure,
    and does not bound what an adversary can learn from background
    knowledge beyond the global distribution. See Article 29 Working
    Party Opinion 05/2014 (WP216).

    Attributes:
        delta: Positive bound on the absolute log-ratio of frequencies.
    """

    delta: float
    histograms: list[Series | None] | None = field(init=False, default=None)
    total_count: int | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        if self.delta <= 0:
            raise ValueError("delta must be positive")

    def initialize(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> None:
        """Pre-compute global sensitive-value frequencies from the full dataset.

        Args:
            dataset: The complete (un-partitioned) dataset.
            column_information: Metadata describing each column.
        """
        self.histograms = _initialize_sensitive_histograms(dataset, column_information)
        self.total_count = len(dataset)

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        if self.histograms is None or self.total_count is None:
            raise RuntimeError("DeltaDisclosure is expected to be initialized with dataset information")

        for index, c_i in enumerate(column_information):
            if c_i.column_type != ColumnType.SENSITIVE:
                continue

            histogram = self.histograms[index]

            if histogram is None:
                raise RuntimeError("Sensitive column has uninitialized histogram")

            if not self._check_sensitive_column(dataset[dataset.columns[index]], histogram, self.total_count):
                return False

        return True

    def _check_sensitive_column(self, values: Series, histogram: Series, total_count: int) -> bool:
        local_count = len(values)

        if local_count == 0:
            return True

        local_histogram = values.value_counts()

        for value in set(histogram.index) | set(local_histogram.index):
            p = histogram.get(value, 0) / total_count
            q = local_histogram.get(value, 0) / local_count

            if p == 0 or q == 0:
                return False

            if abs(math.log(q / p)) >= self.delta:
                return False

        return True


@dataclass
class StratifiedLDiversity(PrivacyConstraint):
    """Stratified l-diversity for datasets with multiple sensitive attributes.

    Implements the multiple-sensitive-attribute treatment from
    Machanavajjhala et al., "l-Diversity: Privacy Beyond k-Anonymity"
    (ICDE 2006; IEEE TKDE 2007), Section 4.3.

    Checking each sensitive attribute independently is not sufficient: a
    partition can be l-diverse in S and in V separately, yet knowing that
    a record's S is not s1 can force its V to a single value. This
    constraint avoids that by checking each sensitive attribute within
    every stratum defined by the other sensitive attributes, treating
    them as part of the quasi-identifier.

    The wrapped constraint must be one of the l-diversity variants
    (:class:`DistinctLDiversity`, :class:`EntropyLDiversity` or
    :class:`RecursiveCLDiversity`) and is applied to each stratum. With
    one sensitive column the constraint reduces to ordinary l-diversity;
    with none it is vacuously satisfied.

    This is a risk-reduction technique, not a compliance threshold. It
    does not prevent probabilistic inference or linkage attacks, and it
    does not address membership disclosure. See Article 29 Working Party
    Opinion 05/2014 (WP216).

    Attributes:
        constraint: The l-diversity variant applied within each stratum.
    """

    constraint: DistinctLDiversity | EntropyLDiversity | RecursiveCLDiversity

    def __post_init__(self) -> None:
        if not isinstance(self.constraint, (DistinctLDiversity, EntropyLDiversity, RecursiveCLDiversity)):
            raise ValueError("constraint must be an l-diversity constraint")

    def initialize(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> None:
        """Initialize the wrapped l-diversity constraint.

        Args:
            dataset: The complete (un-partitioned) dataset.
            column_information: Metadata describing each column.
        """
        self.constraint.initialize(dataset, column_information)

    def check(self, dataset: DataFrame, column_information: list[ColumnInformation]) -> bool:
        sensitive_indices = [
            index for index, c_i in enumerate(column_information) if c_i.column_type == ColumnType.SENSITIVE
        ]

        for index in sensitive_indices:
            other_sensitive = [other for other in sensitive_indices if other != index]
            stratum_information = [
                replace(c_i, column_type=ColumnType.NORMAL) if other in other_sensitive else c_i
                for other, c_i in enumerate(column_information)
            ]

            if not self._check_strata(dataset, other_sensitive, stratum_information):
                return False

        return True

    def _check_strata(
        self,
        dataset: DataFrame,
        other_sensitive: list[int],
        stratum_information: list[ColumnInformation],
    ) -> bool:
        if not other_sensitive:
            return self.constraint.check(dataset, stratum_information)

        stratify_columns = [dataset.columns[index] for index in other_sensitive]

        for _, stratum in dataset.groupby(stratify_columns, sort=False, dropna=False):
            if not self.constraint.check(stratum, stratum_information):
                return False

        return True
